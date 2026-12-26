package hostaccess

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wslkit/skrog/internal/vsockproto"
)

type levelRecorder struct {
	mu       sync.Mutex
	nonDebug int
	debug    int
}

func (l *levelRecorder) Enabled(_ context.Context, _ slog.Level) bool { return true }
func (l *levelRecorder) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r.Level <= slog.LevelDebug {
		l.debug++
	} else {
		l.nonDebug++
	}
	return nil
}
func (l *levelRecorder) WithAttrs(_ []slog.Attr) slog.Handler { return l }
func (l *levelRecorder) WithGroup(_ string) slog.Handler      { return l }

func TestRunnerReconnectsQuietlyAtDebugLevel(t *testing.T) {
	rec := &levelRecorder{}
	var dials atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())

	r := &Runner{
		Dial: func(ctx context.Context) (io.ReadWriteCloser, error) {
			if dials.Add(1) >= 4 {
				cancel()
			}
			return nil, errors.New("engine idle-stopped")
		},
		Logger:         slog.New(rec),
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     20 * time.Millisecond,
	}

	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Runner.Run did not exit after cancel")
	}

	if dials.Load() < 4 {
		t.Fatalf("dials = %d, want >= 4", dials.Load())
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.nonDebug != 0 {
		t.Errorf("logged %d non-debug records while unreachable, want 0", rec.nonDebug)
	}
	if rec.debug == 0 {
		t.Errorf("expected debug logs while unreachable")
	}
}

func TestRunnerClosesControlOnMalformedLine(t *testing.T) {
	var dials atomic.Int32
	reconnected := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := &Runner{
		Dial: func(ctx context.Context) (io.ReadWriteCloser, error) {
			n := dials.Add(1)
			client, agent := net.Pipe()
			if n == 1 {
				go func() {
					defer agent.Close()
					msg, err := vsockproto.ReadHostAccessMsg(agent)
					if err != nil || msg.Kind != vsockproto.HostAccessCtrl {
						return
					}
					// Send an invalid line; Runner must close the control connection.
					_, _ = agent.Write([]byte("GARBAGE\n"))
					buf := make([]byte, 1)
					_, _ = agent.Read(buf)
				}()
				return client, nil
			}
			// Second dial proves Runner closed the bad control conn and reconnected.
			go func() {
				defer agent.Close()
				_, _ = vsockproto.ReadHostAccessMsg(agent)
				select {
				case reconnected <- struct{}{}:
				default:
				}
				<-ctx.Done()
			}()
			return client, nil
		},
		Logger:         slog.New(slog.DiscardHandler),
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     20 * time.Millisecond,
	}

	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()

	select {
	case <-reconnected:
		cancel()
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("Runner did not close bad control connection and reconnect")
	}
	<-done
}

func TestRunnerConcurrencyLimitFailsExcessImmediately(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ctrlAgent, ctrlHost := net.Pipe()
	defer ctrlAgent.Close()

	// Hold the two allowed target dials open until the test releases them.
	releaseTarget := make(chan struct{})
	started := make(chan struct{}, 2)

	var dialCount atomic.Int32
	r := &Runner{
		Dial: func(ctx context.Context) (io.ReadWriteCloser, error) {
			if dialCount.Add(1) == 1 {
				return ctrlHost, nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		},
		DialTarget: func(ctx context.Context, port uint16) (net.Conn, error) {
			started <- struct{}{}
			select {
			case <-releaseTarget:
				return nil, errors.New("aborted")
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
		MaxConcurrent:  2,
		Logger:         slog.New(slog.DiscardHandler),
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     20 * time.Millisecond,
	}

	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()

	// Read CTRL opening line.
	msg, err := vsockproto.ReadHostAccessMsg(ctrlAgent)
	if err != nil || msg.Kind != vsockproto.HostAccessCtrl {
		t.Fatalf("opening msg = %+v, err = %v", msg, err)
	}

	id1, _ := vsockproto.NewConnID()
	id2, _ := vsockproto.NewConnID()
	id3, _ := vsockproto.NewConnID()

	// Fill both concurrency slots.
	if err := vsockproto.WriteDial(ctrlAgent, id1, 8080); err != nil {
		t.Fatal(err)
	}
	if err := vsockproto.WriteDial(ctrlAgent, id2, 8080); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("first two dials did not start")
		}
	}

	// Third DIAL exceeds MaxConcurrent=2 and must get FAIL id3 immediately.
	if err := vsockproto.WriteDial(ctrlAgent, id3, 8080); err != nil {
		t.Fatal(err)
	}
	ctrlAgent.SetReadDeadline(time.Now().Add(2 * time.Second))
	failMsg, err := vsockproto.ReadHostAccessMsg(ctrlAgent)
	if err != nil {
		t.Fatalf("reading FAIL for excess dial: %v", err)
	}
	if failMsg.Kind != vsockproto.HostAccessFail || failMsg.ID != id3 {
		t.Fatalf("got %+v, want FAIL %s", failMsg, id3)
	}

	close(releaseTarget)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Runner.Run did not exit after cancel")
	}
}

func TestRunnerActiveRelaysDoNotConsumeConcurrencyLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ctrlAgent, ctrlHost := net.Pipe()
	defer ctrlAgent.Close()

	// Collect agent sides of CONN data streams and loopback targets so we can
	// keep more relays open simultaneously than MaxConcurrent.
	const (
		maxEst = 2
		total  = 16
	)
	var (
		mu       sync.Mutex
		agentCon = make(map[string]net.Conn)
		ready    = make(chan string, total)
		targets  = make(chan net.Conn, total)
	)

	var dialCount atomic.Int32
	r := &Runner{
		Dial: func(ctx context.Context) (io.ReadWriteCloser, error) {
			if dialCount.Add(1) == 1 {
				return ctrlHost, nil
			}
			hostSide, agentSide := net.Pipe()
			go func() {
				msg, err := vsockproto.ReadHostAccessMsg(agentSide)
				if err != nil || msg.Kind != vsockproto.HostAccessConn {
					agentSide.Close()
					return
				}
				mu.Lock()
				agentCon[msg.ID] = agentSide
				mu.Unlock()
				ready <- msg.ID
			}()
			return hostSide, nil
		},
		DialTarget: func(ctx context.Context, port uint16) (net.Conn, error) {
			hostSide, srvSide := net.Pipe()
			targets <- srvSide
			return hostSide, nil
		},
		MaxConcurrent:  maxEst,
		Logger:         slog.New(slog.DiscardHandler),
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     20 * time.Millisecond,
	}

	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()

	msg, err := vsockproto.ReadHostAccessMsg(ctrlAgent)
	if err != nil || msg.Kind != vsockproto.HostAccessCtrl {
		t.Fatalf("opening msg = %+v, err = %v", msg, err)
	}

	// Open total > maxEst relays and keep all of them open at once.
	ids := make([]string, total)
	srvs := make([]net.Conn, total)
	for i := range total {
		id, _ := vsockproto.NewConnID()
		ids[i] = id
		if err := vsockproto.WriteDial(ctrlAgent, id, 5432); err != nil {
			t.Fatal(err)
		}
		select {
		case gotID := <-ready:
			if gotID != id {
				t.Fatalf("ready id = %s, want %s", gotID, id)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("relay %d/%d did not establish (limit %d held by active relays?)", i+1, total, maxEst)
		}
		srvs[i] = <-targets
	}

	// Every one of the open relays must still carry traffic simultaneously.
	for i, id := range ids {
		mu.Lock()
		ac := agentCon[id]
		mu.Unlock()
		go func(c net.Conn) {
			_, _ = c.Write([]byte("ping"))
		}(ac)
		buf := make([]byte, 4)
		srvs[i].SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(srvs[i], buf); err != nil {
			t.Fatalf("relay %d read failed: %v", i, err)
		}
		if string(buf) != "ping" {
			t.Fatalf("relay %d got %q, want ping", i, buf)
		}
	}

	// Cleanly close all open relays and stop the runner.
	for i, id := range ids {
		mu.Lock()
		ac := agentCon[id]
		mu.Unlock()
		ac.Close()
		srvs[i].Close()
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Runner.Run did not exit after cancel")
	}
}

func TestRunnerWakeInterruptsBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		ready  atomic.Bool
		dials  atomic.Int32
		failed = make(chan struct{}, 1)
		up     = make(chan struct{}, 1)
	)

	r := &Runner{
		Dial: func(ctx context.Context) (io.ReadWriteCloser, error) {
			dials.Add(1)
			if !ready.Load() {
				select {
				case failed <- struct{}{}:
				default:
				}
				return nil, errors.New("engine down")
			}
			cli, srv := net.Pipe()
			go func() {
				defer srv.Close()
				if msg, err := vsockproto.ReadHostAccessMsg(srv); err == nil && msg.Kind == vsockproto.HostAccessCtrl {
					select {
					case up <- struct{}{}:
					default:
					}
				}
				<-ctx.Done()
			}()
			return cli, nil
		},
		Logger:         slog.New(slog.DiscardHandler),
		InitialBackoff: 10 * time.Second, // long enough that only Wake can finish in time
		MaxBackoff:     10 * time.Second,
	}

	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()

	// Wait until the first dial fails and Runner enters the 10s backoff sleep.
	select {
	case <-failed:
	case <-time.After(2 * time.Second):
		t.Fatal("initial dial did not run")
	}

	// Engine comes up and signals Wake: control connection must come up fast.
	start := time.Now()
	ready.Store(true)
	r.Wake()

	select {
	case <-up:
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Errorf("control connection took %v after Wake, want < 1s", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Runner did not reconnect promptly after Wake")
	}

	cancel()
	<-done
}

func TestRunnerEnabledFalseSkipsDialUntilWoken(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		enabled atomic.Bool
		dials   atomic.Int32
		up      = make(chan struct{}, 1)
	)

	r := &Runner{
		Enabled: func() bool { return enabled.Load() },
		Dial: func(ctx context.Context) (io.ReadWriteCloser, error) {
			dials.Add(1)
			cli, srv := net.Pipe()
			go func() {
				defer srv.Close()
				if msg, err := vsockproto.ReadHostAccessMsg(srv); err == nil && msg.Kind == vsockproto.HostAccessCtrl {
					select {
					case up <- struct{}{}:
					default:
					}
				}
				<-ctx.Done()
			}()
			return cli, nil
		},
		Logger:         slog.New(slog.DiscardHandler),
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     10 * time.Second,
	}

	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()

	time.Sleep(40 * time.Millisecond)
	if n := dials.Load(); n != 0 {
		t.Fatalf("dials = %d while Enabled is false, want 0", n)
	}

	enabled.Store(true)
	r.Wake()
	select {
	case <-up:
	case <-time.After(2 * time.Second):
		t.Fatal("Runner did not connect after Enabled became true and Wake was called")
	}

	cancel()
	<-done
}

func TestDialLoopbackIPv4AndIPv6(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		port := uint16(ln.Addr().(*net.TCPAddr).Port)

		accepted := make(chan net.Conn, 1)
		go func() {
			if c, err := ln.Accept(); err == nil {
				accepted <- c
			}
		}()

		conn, err := dialLoopback(context.Background(), port, time.Second)
		if err != nil {
			t.Fatalf("dialLoopback ipv4: %v", err)
		}
		conn.Close()
		(<-accepted).Close()
	})

	t.Run("ipv6 fallback", func(t *testing.T) {
		ln, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		defer ln.Close()
		port := uint16(ln.Addr().(*net.TCPAddr).Port)

		accepted := make(chan net.Conn, 1)
		go func() {
			if c, err := ln.Accept(); err == nil {
				accepted <- c
			}
		}()

		conn, err := dialLoopback(context.Background(), port, time.Second)
		if err != nil {
			t.Fatalf("dialLoopback ipv6 fallback: %v", err)
		}
		conn.Close()
		(<-accepted).Close()
	})
}
