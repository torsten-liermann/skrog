package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wslkit/skrog/internal/config"
	"github.com/wslkit/skrog/internal/hostaccess"
	"github.com/wslkit/skrog/internal/pipeproxy"
	"github.com/wslkit/skrog/internal/provision"
	"github.com/wslkit/skrog/internal/vsockproto"
	"github.com/wslkit/skrog/internal/wsl"
)

type fakeEngineWSL struct {
	mu               sync.Mutex
	running          bool
	agentVersion     string
	hostAccessMarker bool
}

func (f *fakeEngineWSL) Status(context.Context) (wsl.Status, error) {
	return wsl.Status{Installed: true, DefaultVersion: 2}, nil
}
func (f *fakeEngineWSL) Import(context.Context, string, string, string) error { return nil }
func (f *fakeEngineWSL) Export(context.Context, string, string) error         { return nil }
func (f *fakeEngineWSL) Unregister(context.Context, string) error             { return nil }
func (f *fakeEngineWSL) Terminate(context.Context, string) error {
	f.mu.Lock()
	f.running = false
	f.hostAccessMarker = false
	f.mu.Unlock()
	return nil
}
func (f *fakeEngineWSL) List(context.Context) ([]wsl.Distro, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	state := "Stopped"
	if f.running {
		state = "Running"
	}
	return []wsl.Distro{{Name: provision.DefaultDistro, State: state, Version: 2}}, nil
}
func (f *fakeEngineWSL) Start(_ context.Context, _, _ string, args ...string) (func(), error) {
	f.mu.Lock()
	f.running = true
	joined := strings.Join(args, " ")
	if strings.Contains(joined, ": > /run/skrog/host-access") {
		f.hostAccessMarker = true
	} else if strings.Contains(joined, "rm -f /run/skrog/host-access") {
		f.hostAccessMarker = false
	}
	f.mu.Unlock()
	return func() {}, nil
}
func (f *fakeEngineWSL) Exec(_ context.Context, _, _ string, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(args) >= 3 && args[0] == "sh" {
		cmd := args[2]
		switch {
		case strings.Contains(cmd, "_ping"):
			if f.running {
				return "HTTP/1.1 200 OK\r\n\r\nOK", nil
			}
		case strings.Contains(cmd, "skrog-agent -version"):
			if strings.Contains(cmd, "/run/skrog/host-access") && f.hostAccessMarker {
				return f.agentVersion + "\nhost-access-engine=1\n", nil
			}
			return f.agentVersion, nil
		case strings.Contains(cmd, "agent-secret"):
			return "0123456789abcdef", nil
		case strings.Contains(cmd, "dockerd --validate"):
			return "configuration OK", nil
		}
	}
	return "", nil
}

// Verifies the supervisor's host-access wiring: while the engine is down the
// runner does not dial; once engineAdapter.Start brings up a v3 engine, the
// runner is woken and establishes CTRL within a second.
func TestEngineAdapterWakesHostAccessRunner(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	w := &fakeEngineWSL{agentVersion: "skrog-agent/3"}
	p := &provision.Provisioner{WSL: w, Logger: log}
	cfg := config.NewWatcher(dir)

	var (
		dials atomic.Int32
		ctrl  = make(chan struct{}, 1)
	)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	haRunner := &hostaccess.Runner{
		Enabled: p.HostAccessActive,
		Dial: func(ctx context.Context) (io.ReadWriteCloser, error) {
			dials.Add(1)
			cli, srv := net.Pipe()
			go func() {
				defer srv.Close()
				if msg, err := vsockproto.ReadHostAccessMsg(srv); err == nil && msg.Kind == vsockproto.HostAccessCtrl {
					select {
					case ctrl <- struct{}{}:
					default:
					}
				}
				<-ctx.Done()
			}()
			return cli, nil
		},
		Logger:         log,
		InitialBackoff: 5 * time.Second,
		MaxBackoff:     5 * time.Second,
	}

	ea := &engineAdapter{
		p:    p,
		opts: provision.Options{Distro: provision.DefaultDistro, StateDir: dir, StartTimeout: 5 * time.Second},
		cfg:  cfg,
		log:  log,
		onEngineReady: func() {
			if p.HostAccessActive() {
				haRunner.Wake()
			}
		},
	}

	done := make(chan struct{})
	go func() {
		haRunner.Run(ctx)
		close(done)
	}()

	// Before engine start: no dials.
	time.Sleep(30 * time.Millisecond)
	if n := dials.Load(); n != 0 {
		t.Fatalf("runner dialed %d times while engine was down, want 0", n)
	}

	// Start the engine; control connection must be up within a second.
	start := time.Now()
	if err := ea.Start(ctx); err != nil {
		t.Fatalf("engineAdapter.Start: %v", err)
	}
	select {
	case <-ctrl:
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Errorf("CTRL took %v after Start, want <= 1s", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("hostaccess.Runner did not establish CTRL after engineAdapter.Start")
	}

	cancel()
	<-done
}

type memAddr struct{}

func (memAddr) Network() string { return "mem" }
func (memAddr) String() string  { return "mem" }

type memListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newMemListener() *memListener {
	return &memListener{ch: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *memListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *memListener) Addr() net.Addr { return memAddr{} }

func (l *memListener) dial() (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case l.ch <- c2:
		return c1, nil
	case <-l.closed:
		c1.Close()
		c2.Close()
		return nil, net.ErrClosed
	}
}

// Verifies that adopting an already-running engine activates host.docker.internal
// injection and the reverse-channel runner only when the running dockerd was
// started with host-gateway-ips.
func TestEngineAdapterReapplyGatesHostAccessOnEngineMarker(t *testing.T) {
	cases := []struct {
		name           string
		marker         bool
		wantActive     bool
		wantInjected   bool
		wantRunnerCtrl bool
	}{
		{
			name:           "adopted without startup marker: no injection and no runner",
			marker:         false,
			wantActive:     false,
			wantInjected:   false,
			wantRunnerCtrl: false,
		},
		{
			name:           "adopted with startup marker: injects name and wakes runner",
			marker:         true,
			wantActive:     true,
			wantInjected:   true,
			wantRunnerCtrl: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			w := &fakeEngineWSL{running: true, agentVersion: "skrog-agent/3", hostAccessMarker: tc.marker}
			p := &provision.Provisioner{WSL: w, Logger: log}
			cfg := config.NewWatcher(dir)

			var (
				dials    atomic.Int32
				ctrl     = make(chan struct{}, 1)
				lastBody atomic.Value
			)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			haRunner := &hostaccess.Runner{
				Enabled: p.HostAccessActive,
				Dial: func(ctx context.Context) (io.ReadWriteCloser, error) {
					dials.Add(1)
					cli, srv := net.Pipe()
					go func() {
						defer srv.Close()
						if msg, err := vsockproto.ReadHostAccessMsg(srv); err == nil && msg.Kind == vsockproto.HostAccessCtrl {
							select {
							case ctrl <- struct{}{}:
							default:
							}
						}
						<-ctx.Done()
					}()
					return cli, nil
				},
				Logger:         log,
				InitialBackoff: 5 * time.Second,
				MaxBackoff:     5 * time.Second,
			}

			ln := newMemListener()
			srv := &pipeproxy.Server{
				Dialer: pipeproxy.DialerFunc(func(context.Context) (io.ReadWriteCloser, error) {
					cli, eng := net.Pipe()
					go func() {
						defer eng.Close()
						req, err := http.ReadRequest(bufio.NewReader(eng))
						if err != nil {
							return
						}
						body, _ := io.ReadAll(req.Body)
						req.Body.Close()
						lastBody.Store(string(body))
						_, _ = io.WriteString(eng,
							"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"Id\":\"abc\"}")
					}()
					return cli, nil
				}),
				Handler:    pipeproxy.RewriteBinds,
				HostAccess: p.HostAccessActive,
				Logger:     log,
			}

			ea := &engineAdapter{
				p:    p,
				opts: provision.Options{Distro: provision.DefaultDistro, StateDir: dir, StartTimeout: 5 * time.Second},
				cfg:  cfg,
				log:  log,
				onEngineReady: func() {
					if p.HostAccessActive() {
						haRunner.Wake()
					}
				},
			}

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				haRunner.Run(ctx)
			}()
			go func() {
				defer wg.Done()
				_ = srv.Serve(ctx, ln)
			}()

			if err := ea.Reapply(ctx); err != nil {
				t.Fatalf("engineAdapter.Reapply: %v", err)
			}
			if p.HostAccessActive() != tc.wantActive {
				t.Fatalf("HostAccessActive() = %v, want %v", p.HostAccessActive(), tc.wantActive)
			}
			if provision.HostAccessActiveFile(dir) != tc.wantActive {
				t.Fatalf("HostAccessActiveFile() = %v, want %v", provision.HostAccessActiveFile(dir), tc.wantActive)
			}

			if tc.wantRunnerCtrl {
				select {
				case <-ctrl:
				case <-time.After(2 * time.Second):
					t.Fatal("hostaccess.Runner did not establish CTRL after Reapply")
				}
			} else {
				time.Sleep(30 * time.Millisecond)
				if n := dials.Load(); n != 0 {
					t.Fatalf("runner dialed %d times without startup marker, want 0", n)
				}
			}

			conn, err := ln.dial()
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			payload := `{"Image":"alpine"}`
			rawReq := fmt.Sprintf("POST /v1.47/containers/create HTTP/1.1\r\nHost: docker\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
				len(payload), payload)
			if _, err := io.WriteString(conn, rawReq); err != nil {
				t.Fatalf("write request: %v", err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			_, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			conn.Close()

			forwarded, _ := lastBody.Load().(string)
			hasHost := strings.Contains(forwarded, "host.docker.internal:host-gateway")
			if hasHost != tc.wantInjected {
				t.Errorf("forwarded body = %s; injected = %v, want %v", forwarded, hasHost, tc.wantInjected)
			}

			cancel()
			ln.Close()
			wg.Wait()
		})
	}
}
