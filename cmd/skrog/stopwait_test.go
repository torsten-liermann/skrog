package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wslkit/skrog/internal/provision"
	"github.com/wslkit/skrog/internal/supervise"
	"github.com/wslkit/skrog/internal/wsl"
)

// stopWaitWSL simulates a distro during dockerd's graceful shutdown: dockerd
// closes its API listener (EngineRunning becomes false) while the WSL distro
// itself stays Running until Terminate completes.
type stopWaitWSL struct {
	wsl.WSL
	mu                  sync.Mutex
	distro              string
	distroRunning       bool
	engineAnswering     bool
	dropEngineAfterPing bool
	lastPingBounded     bool
}

func (w *stopWaitWSL) setState(distroRunning, engineAnswering bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.distroRunning = distroRunning
	w.engineAnswering = engineAnswering
}

func (w *stopWaitWSL) isDistroRunning() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.distroRunning
}

func (w *stopWaitWSL) pingHadDeadline() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lastPingBounded
}

func (w *stopWaitWSL) List(context.Context) ([]wsl.Distro, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	state := "Stopped"
	if w.distroRunning {
		state = "Running"
	}
	return []wsl.Distro{{Name: w.distro, State: state, Version: 2}}, nil
}

func (w *stopWaitWSL) Exec(ctx context.Context, _, _ string, args ...string) (string, error) {
	isPing := strings.Contains(strings.Join(args, " "), "_ping")
	w.mu.Lock()
	answering := w.engineAnswering
	if isPing {
		_, w.lastPingBounded = ctx.Deadline()
		if answering && w.dropEngineAfterPing {
			w.engineAnswering = false
		}
	}
	w.mu.Unlock()
	if isPing {
		if answering {
			return "HTTP/1.1 200 OK\r\n\r\nOK", nil
		}
		return "", errors.New("exit status 1")
	}
	return "", nil
}

func (w *stopWaitWSL) Terminate(_ context.Context, _ string) error {
	w.setState(false, false)
	return nil
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// `skrog stop --supervisor` and `skrog restart --supervisor` must not ask the
// supervisor to exit while dockerd is still stopping containers (API listener
// already closed, distro still Running). Ending the supervisor early would
// cancel StopEngine mid-wait.
func TestStopEngineWaitsForDistroBeforeEndingSupervisor(t *testing.T) {
	dir := t.TempDir()
	w := &stopWaitWSL{
		distro:              "skrog-engine",
		distroRunning:       true,
		engineAnswering:     true,
		dropEngineAfterPing: true,
	}
	p := &provision.Provisioner{WSL: w, Logger: discardLogger()}
	opts := provision.Options{StateDir: dir, Distro: "skrog-engine"}
	if err := p.SaveManifest(opts, &provision.Manifest{Distro: "skrog-engine"}); err != nil {
		t.Fatalf("SaveManifest: %v", err)
	}

	lock, err := supervise.Acquire(dir)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	t.Cleanup(func() { lock.Close() })

	var requestedWhileRunning atomic.Bool
	done := make(chan struct{})
	quit := make(chan struct{})
	go func() {
		defer close(done)
		var stopAt time.Time
		for {
			select {
			case <-quit:
				return
			default:
			}
			if supervise.RestartRequested(dir) {
				if w.isDistroRunning() {
					requestedWhileRunning.Store(true)
				}
				supervise.ClearRestart(dir)
				lock.Close()
				return
			}
			if stopAt.IsZero() && supervise.ReadDesired(dir) == supervise.DesiredStopped {
				stopAt = time.Now().Add(250 * time.Millisecond)
			}
			if !stopAt.IsZero() && time.Now().After(stopAt) && w.isDistroRunning() {
				w.setState(false, false)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	defer func() {
		close(quit)
		<-done
	}()

	if code := stopEngine(p, opts, 5*time.Second, true); code != exitOK {
		t.Fatalf("stopEngine returned %d, want %d", code, exitOK)
	}
	if requestedWhileRunning.Load() {
		t.Error("asked the supervisor to exit while the distro was still running (EngineRunning was false early)")
	}
	if w.isDistroRunning() {
		t.Error("stopEngine returned success while the distro is still running")
	}
	if supervise.Held(dir) {
		t.Error("supervisor claim is still held after stopEngine --supervisor")
	}
}

// Plain `skrog stop` must not report "engine is stopped" while the distro is
// still running, even after dockerd closes its API listener.
func TestStopEngineDoesNotReportStoppedWhileDistroStillRunning(t *testing.T) {
	dir := t.TempDir()
	w := &stopWaitWSL{
		distro:              "skrog-engine",
		distroRunning:       true,
		engineAnswering:     true,
		dropEngineAfterPing: true,
	}
	p := &provision.Provisioner{WSL: w, Logger: discardLogger()}
	opts := provision.Options{StateDir: dir, Distro: "skrog-engine"}
	if err := p.SaveManifest(opts, &provision.Manifest{Distro: "skrog-engine"}); err != nil {
		t.Fatalf("SaveManifest: %v", err)
	}

	lock, err := supervise.Acquire(dir)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer lock.Close()

	if code := stopEngine(p, opts, 300*time.Millisecond, false); code != exitError {
		t.Errorf("stopEngine returned %d while distro stayed Running, want %d", code, exitError)
	}
}

// When a supervisor is running and desired is already stopped, the supervisor
// leaves a non-running engine alone. If something booted the distro without
// starting dockerd (e.g. `skrog config get` or `wsl -d`), `skrog stop` /
// `skrog restart` must terminate the distro directly instead of timing out.
func TestStopEngineTerminatesDistroWhenEngineNotRunningUnderSupervisor(t *testing.T) {
	dir := t.TempDir()
	w := &stopWaitWSL{distro: "skrog-engine", distroRunning: true, engineAnswering: false}
	p := &provision.Provisioner{WSL: w, Logger: discardLogger()}
	opts := provision.Options{StateDir: dir, Distro: "skrog-engine"}
	if err := p.SaveManifest(opts, &provision.Manifest{Distro: "skrog-engine"}); err != nil {
		t.Fatalf("SaveManifest: %v", err)
	}
	if err := supervise.WriteDesired(dir, supervise.DesiredStopped); err != nil {
		t.Fatalf("WriteDesired: %v", err)
	}

	lock, err := supervise.Acquire(dir)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer lock.Close()

	if code := stopEngine(p, opts, 300*time.Millisecond, false); code != exitOK {
		t.Fatalf("stopEngine returned %d when distro was running without dockerd, want %d", code, exitOK)
	}
	if w.isDistroRunning() {
		t.Error("distro is still running after stopEngine")
	}
	if !w.pingHadDeadline() {
		t.Error("EngineRunning probe was not called with a bounded context")
	}
}

// `bounceEngine` (`skrog config set engine.<key>`) under a supervisor must
// wait until the distro has stopped before asking the supervisor to start it
// again.
func TestBounceEngineWaitsForDistroNotJustAPI(t *testing.T) {
	dir := t.TempDir()
	w := &stopWaitWSL{distro: "skrog-engine", distroRunning: true, engineAnswering: true, dropEngineAfterPing: true}
	p := &provision.Provisioner{WSL: w, Logger: discardLogger()}
	opts := provision.Options{StateDir: dir, Distro: "skrog-engine"}

	lock, err := supervise.Acquire(dir)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	t.Cleanup(func() { lock.Close() })

	desiredPath := filepath.Join(dir, "desired-state")
	var restartedEarly atomic.Bool
	done := make(chan struct{})
	quit := make(chan struct{})
	go func() {
		defer close(done)
		var stopAt time.Time
		stopped := false
		for {
			select {
			case <-quit:
				return
			default:
			}
			desired := supervise.ReadDesired(dir)
			if !stopped {
				if stopAt.IsZero() {
					if _, err := os.Stat(desiredPath); err == nil {
						stopAt = time.Now().Add(250 * time.Millisecond)
					}
				}
				if !stopAt.IsZero() {
					if desired == supervise.DesiredRunning {
						restartedEarly.Store(true)
					}
					if time.Now().After(stopAt) {
						w.setState(false, false)
						stopped = true
					}
				}
			} else if desired == supervise.DesiredRunning {
				w.setState(true, true)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	defer func() {
		close(quit)
		<-done
	}()

	if err := bounceEngine(context.Background(), p, opts); err != nil {
		t.Fatalf("bounceEngine: %v", err)
	}
	if restartedEarly.Load() {
		t.Error("bounceEngine requested DesiredRunning while the distro was still running")
	}
}

func TestDefaultStopTimeoutCoversGracefulShutdown(t *testing.T) {
	// dockerdStopTimeout (30s) + terminateReserve (5s) plus pre-terminate overhead.
	if defaultStopTimeout <= 35*time.Second {
		t.Errorf("defaultStopTimeout = %s, must exceed dockerdStopTimeout + terminateReserve (35s)", defaultStopTimeout)
	}
}

// With the engine already down there is nothing for the supervisor to stop,
// so a distro that is up without dockerd (writing daemon.json boots it) must
// not hold up the bounce until the wait times out and the setting is rolled
// back.
func TestBounceEngineDoesNotWaitForADistroWithoutDockerd(t *testing.T) {
	dir := t.TempDir()
	w := &stopWaitWSL{distro: "skrog-engine", distroRunning: true, engineAnswering: false}
	p := &provision.Provisioner{WSL: w, Logger: discardLogger()}
	opts := provision.Options{StateDir: dir, Distro: "skrog-engine"}

	lock, err := supervise.Acquire(dir)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	t.Cleanup(func() { lock.Close() })

	// Stands in for the supervisor: it starts the engine once asked, and
	// leaves the distro alone while the desired state is stopped.
	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-quit:
				return
			case <-time.After(10 * time.Millisecond):
			}
			if _, err := os.Stat(filepath.Join(dir, "desired-state")); err == nil &&
				supervise.ReadDesired(dir) == supervise.DesiredRunning {
				w.setState(true, true)
				return
			}
		}
	}()
	defer func() {
		close(quit)
		<-done
	}()

	started := time.Now()
	if err := bounceEngine(context.Background(), p, opts); err != nil {
		t.Fatalf("bounceEngine: %v", err)
	}
	if took := time.Since(started); took > 20*time.Second {
		t.Errorf("bounceEngine took %s with the engine already down", took)
	}
}
