//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wslkit/skrog/internal/hostaccess"
	"github.com/wslkit/skrog/internal/vsockproto"
	"golang.org/x/sys/unix"
)

func TestParseHostAccessAddr(t *testing.T) {
	ap, err := parseHostAccessAddr("10.255.255.253:48321")
	if err != nil {
		t.Fatalf("valid addr rejected: %v", err)
	}
	if ap.Addr() != netip.MustParseAddr("10.255.255.253") || ap.Port() != 48321 {
		t.Fatalf("parsed = %v", ap)
	}

	for _, bad := range []string{
		"",
		"10.255.255.253:0",
		"10.255.255.253",
		"[::1]:48321",
		"localhost:48321",
		"10.255.255.253:70000",
	} {
		if _, err := parseHostAccessAddr(bad); err == nil {
			t.Errorf("parseHostAccessAddr(%q) succeeded, want error", bad)
		}
	}
}

func TestOriginalDstSmoke(t *testing.T) {
	// Smoke test that the getsockopt(SOL_IP, SO_ORIGINAL_DST) wrapper runs
	// cleanly on a real Linux TCP socket (without iptables it returns either
	// the local endpoint or ENOENT/ENOPROTOOPT).
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvCh := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			srvCh <- c
		}
	}()
	cli, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv := <-srvCh
	defer srv.Close()

	ap, err := originalDst(srv)
	if err == nil {
		want := ln.Addr().(*net.TCPAddr).AddrPort()
		if ap != want {
			t.Fatalf("originalDst = %v, want %v", ap, want)
		}
	} else if !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOPROTOOPT) {
		t.Fatalf("unexpected originalDst error: %v", err)
	}
}

func TestHostAccessRefusesEmptySecret(t *testing.T) {
	listenAddr := netip.MustParseAddrPort("10.255.255.253:48321")
	ha := newHostAccess(Identity, "", listenAddr)
	defer ha.Close()

	client, server := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		ha.handleVsock(server)
		close(done)
	}()

	// Even a v1 client must be rejected immediately without a banner.
	if _, err := vsockproto.ClientHandshake(client, ""); err == nil {
		t.Fatal("agent accepted unauthenticated connection on host-access without secret")
	}
	<-done
}

func TestHostAccessRefusesInvalidOriginalDst(t *testing.T) {
	const secret = "test-secret-0123456789"
	listenAddr := netip.MustParseAddrPort("10.255.255.253:48321")

	cases := []struct {
		name string
		fn   func(net.Conn) (netip.AddrPort, error)
	}{
		{
			name: "wrong ip",
			fn: func(net.Conn) (netip.AddrPort, error) {
				return netip.MustParseAddrPort("127.0.0.1:8080"), nil
			},
		},
		{
			name: "listener own port",
			fn: func(net.Conn) (netip.AddrPort, error) {
				return listenAddr, nil
			},
		},
		{
			name: "zero port",
			fn: func(net.Conn) (netip.AddrPort, error) {
				return netip.MustParseAddrPort("10.255.255.253:0"), nil
			},
		},
		{
			name: "getsockopt error",
			fn: func(net.Conn) (netip.AddrPort, error) {
				return netip.AddrPort{}, unix.ENOENT
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ha := newHostAccess(Identity, secret, listenAddr)
			ha.origDst = tc.fn
			defer func() {
				ha.Close()
				ha.Wait()
			}()

			// Attach a live control connection so any DIAL would be caught.
			ctrlClient, ctrlAgent := net.Pipe()
			defer ctrlClient.Close()
			ha.wg.Add(1)
			go func() {
				defer ha.wg.Done()
				ha.handleVsock(ctrlAgent)
			}()
			if _, err := vsockproto.ClientHandshakeAuth(ctrlClient, secret); err != nil {
				t.Fatal(err)
			}
			if err := vsockproto.WriteCtrl(ctrlClient); err != nil {
				t.Fatal(err)
			}

			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go ha.serveTCP(ln)

			c, err := net.Dial("tcp4", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()

			assertTCPReset(t, c)

			// No DIAL should have been sent on control.
			ctrlClient.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
			buf := make([]byte, 1)
			if n, _ := ctrlClient.Read(buf); n != 0 {
				t.Errorf("agent sent %q on control for refused original dst", buf[:n])
			}
		})
	}
}

func TestHostAccessMaxPendingBound(t *testing.T) {
	const secret = "test-secret-maxpending"
	listenAddr := netip.MustParseAddrPort("10.255.255.253:48321")
	ha := newHostAccess(Identity, secret, listenAddr)
	ha.maxPending = 2
	ha.dialTimeout = 2 * time.Second
	ha.origDst = func(net.Conn) (netip.AddrPort, error) {
		return netip.MustParseAddrPort("10.255.255.253:9999"), nil
	}
	defer func() {
		ha.Close()
		ha.Wait()
	}()

	ctrlClient, ctrlAgent := net.Pipe()
	defer ctrlClient.Close()
	ha.wg.Add(1)
	go func() {
		defer ha.wg.Done()
		ha.handleVsock(ctrlAgent)
	}()
	if _, err := vsockproto.ClientHandshakeAuth(ctrlClient, secret); err != nil {
		t.Fatal(err)
	}
	if err := vsockproto.WriteCtrl(ctrlClient); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go ha.serveTCP(ln)

	// Open 2 connections and read their DIALs without replying (they stay pending).
	c1, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	if _, err := vsockproto.ReadHostAccessMsg(ctrlClient); err != nil {
		t.Fatal(err)
	}

	c2, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if _, err := vsockproto.ReadHostAccessMsg(ctrlClient); err != nil {
		t.Fatal(err)
	}

	// Third connection exceeds maxPending=2 and must be reset immediately.
	c3, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	assertTCPReset(t, c3)
}

// e2eHarness wires the real guest/agent hostAccess logic to the real
// internal/hostaccess.Runner over real loopback TCP connections (which support
// CloseWrite half-close and SO_LINGER=0 resets, matching vsock + TCP in prod).
type e2eHarness struct {
	secret     string
	listenAddr netip.AddrPort
	targetPort atomic.Uint32

	ha      *hostAccess
	tcpLn   net.Listener
	vsockLn net.Listener
	runner  *hostaccess.Runner
	cancel  context.CancelFunc
	runDone chan struct{}
	tcpDone chan struct{}
	vskDone chan struct{}
	mu      sync.Mutex
	onVsock func(net.Conn) // optional hook for tests inspecting/breaking vsock conns
}

func newE2EHarness(t *testing.T, opts ...func(*e2eHarness)) *e2eHarness {
	t.Helper()
	const secret = "e2e-shared-secret-0123456789abcdef"
	listenAddr := netip.MustParseAddrPort("10.255.255.253:48321")

	h := &e2eHarness{
		secret:     secret,
		listenAddr: listenAddr,
		ha:         newHostAccess(Identity, secret, listenAddr),
		runDone:    make(chan struct{}),
		tcpDone:    make(chan struct{}),
		vskDone:    make(chan struct{}),
	}
	h.ha.origDst = func(net.Conn) (netip.AddrPort, error) {
		return netip.AddrPortFrom(listenAddr.Addr(), uint16(h.targetPort.Load())), nil
	}

	var err error
	h.tcpLn, err = net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h.vsockLn, err = net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		h.tcpLn.Close()
		t.Fatal(err)
	}

	h.runner = &hostaccess.Runner{
		Dial:           h.dialVsock,
		Logger:         slog.New(slog.DiscardHandler),
		InitialBackoff: 10 * time.Millisecond,
		MaxBackoff:     50 * time.Millisecond,
		TargetTimeout:  time.Second,
	}

	for _, opt := range opts {
		opt(h)
	}

	go func() {
		defer close(h.vskDone)
		for {
			conn, err := h.vsockLn.Accept()
			if err != nil {
				return
			}
			h.ha.wg.Add(1)
			go func() {
				defer h.ha.wg.Done()
				h.ha.handleVsock(conn)
			}()
		}
	}()
	go func() {
		defer close(h.tcpDone)
		_ = h.ha.serveTCP(h.tcpLn)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	go func() {
		defer close(h.runDone)
		h.runner.Run(ctx)
	}()

	h.waitControlReady(t)
	return h
}

func (h *e2eHarness) dialVsock(ctx context.Context) (io.ReadWriteCloser, error) {
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", h.vsockLn.Addr().String())
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	hook := h.onVsock
	h.mu.Unlock()
	if hook != nil {
		hook(conn)
	}
	if _, err := vsockproto.ClientHandshakeAuth(conn, h.secret); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (h *e2eHarness) waitControlReady(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		h.ha.mu.Lock()
		ready := h.ha.ctrl != nil
		h.ha.mu.Unlock()
		if ready {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("control connection did not become ready in time")
}

func (h *e2eHarness) dialContainer(t *testing.T, port uint16) *net.TCPConn {
	t.Helper()
	h.targetPort.Store(uint32(port))
	conn, err := net.Dial("tcp4", h.tcpLn.Addr().String())
	if err != nil {
		t.Fatalf("dial container listener: %v", err)
	}
	return conn.(*net.TCPConn)
}

func (h *e2eHarness) stop() {
	h.cancel()
	_ = h.tcpLn.Close()
	_ = h.vsockLn.Close()
	h.ha.Close()
	<-h.runDone
	<-h.tcpDone
	<-h.vskDone
	h.ha.Wait()
}

// assertPeerClosed verifies that the peer closed conn promptly, failing if
// data arrives or if the read deadline expires (a timeout would otherwise look
// like a non-nil error).
func assertPeerClosed(t *testing.T, conn net.Conn, what string) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	n, err := conn.Read(buf)
	if err == nil {
		t.Fatalf("%s: expected peer close, read %d byte(s) (%q)", what, n, buf[:n])
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("%s: timed out waiting for peer close: %v", what, err)
	}
	if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) &&
		!errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, unix.ECONNRESET) {
		t.Fatalf("%s: read err = %v, want io.EOF or closed/reset", what, err)
	}
}

// assertTCPReset verifies that a client TCP connection is aborted promptly
// (SO_LINGER=0 sends RST, producing ECONNRESET on read/write).
func assertTCPReset(t *testing.T, conn net.Conn) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	n, err := conn.Read(buf)
	if err == nil {
		t.Fatalf("expected reset/close, got %d bytes (%q)", n, buf[:n])
	}
	if !errors.Is(err, unix.ECONNRESET) {
		// On Linux loopback, SO_LINGER=0 after accept delivers ECONNRESET.
		t.Fatalf("read err = %v, want ECONNRESET", err)
	}
}

func startEchoServer(t *testing.T) (uint16, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestEndToEndBidirectionalAndHalfClose(t *testing.T) {
	h := newE2EHarness(t)
	defer h.stop()

	// 1. Bidirectional data (server sends banner first, then echoes client payload).
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("BANNER\n"))
		req, _ := io.ReadAll(c)
		_, _ = c.Write(append([]byte("ECHO:"), req...))
	}()

	cli := h.dialContainer(t, port)
	defer cli.Close()
	cli.SetDeadline(time.Now().Add(5 * time.Second))

	banner := make([]byte, len("BANNER\n"))
	if _, err := io.ReadFull(cli, banner); err != nil {
		t.Fatalf("reading banner: %v", err)
	}
	if string(banner) != "BANNER\n" {
		t.Fatalf("banner = %q, want BANNER\\n", banner)
	}

	payload := bytes.Repeat([]byte("hello-host-access-"), 2048)
	if _, err := cli.Write(payload); err != nil {
		t.Fatalf("writing payload: %v", err)
	}
	// Client half-closes: server must see EOF on ReadAll and still write back.
	if err := cli.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	got, err := io.ReadAll(cli)
	if err != nil {
		t.Fatalf("ReadAll response: %v", err)
	}
	want := append([]byte("ECHO:"), payload...)
	if !bytes.Equal(got, want) {
		t.Fatalf("response mismatch: got %d bytes, want %d bytes", len(got), len(want))
	}
	srvWG.Wait()

	// 2. Reverse half-close: server half-closes write side first, then still reads client data.
	gotFromClient := make(chan string, 1)
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		tc := c.(*net.TCPConn)
		_, _ = tc.Write([]byte("from-server"))
		_ = tc.CloseWrite()
		data, _ := io.ReadAll(tc)
		gotFromClient <- string(data)
	}()

	cli2 := h.dialContainer(t, port)
	defer cli2.Close()
	cli2.SetDeadline(time.Now().Add(5 * time.Second))

	fromSrv, err := io.ReadAll(cli2)
	if err != nil {
		t.Fatalf("ReadAll from server: %v", err)
	}
	if string(fromSrv) != "from-server" {
		t.Fatalf("fromSrv = %q, want from-server", fromSrv)
	}
	if _, err := cli2.Write([]byte("after-server-eof")); err != nil {
		t.Fatalf("write after server half-close: %v", err)
	}
	_ = cli2.CloseWrite()

	if got := <-gotFromClient; got != "after-server-eof" {
		t.Fatalf("server got %q, want after-server-eof", got)
	}
	srvWG.Wait()
}

func TestEndToEndRefusedPortResetsTCP(t *testing.T) {
	h := newE2EHarness(t)
	defer h.stop()

	// Allocate and immediately close a loopback port so connecting to it fails.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	ln.Close()

	start := time.Now()
	cli := h.dialContainer(t, closedPort)
	defer cli.Close()
	assertTCPReset(t, cli)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("reset took %v, expected immediate reset on refused port", elapsed)
	}
}

func TestEndToEndLostControlConnectionAndReconnect(t *testing.T) {
	blockTarget := make(chan struct{})
	targetEntered := make(chan struct{}, 1)
	var shouldBlock atomic.Bool
	shouldBlock.Store(true)

	h := newE2EHarness(t, func(h *e2eHarness) {
		h.runner.DialTarget = func(ctx context.Context, port uint16) (net.Conn, error) {
			if shouldBlock.Load() {
				select {
				case targetEntered <- struct{}{}:
				default:
				}
				select {
				case <-blockTarget:
					return nil, errors.New("unblocked")
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		}
	})
	defer h.stop()

	// Start a container dial that stays pending while we sever the control connection.
	pendingCli := h.dialContainer(t, 12345)
	defer pendingCli.Close()

	select {
	case <-targetEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("DIAL did not reach host runner")
	}

	// Drop the active control connection on the agent side.
	h.ha.mu.Lock()
	ctrl := h.ha.ctrl
	h.ha.mu.Unlock()
	if ctrl == nil {
		t.Fatal("expected active control connection")
	}
	_ = ctrl.close()

	// The pending container connection must be reset immediately (not wait for 10s timeout).
	assertTCPReset(t, pendingCli)
	close(blockTarget)
	shouldBlock.Store(false)

	// Wait for Runner to reconnect a fresh control connection.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		h.ha.mu.Lock()
		cur := h.ha.ctrl
		h.ha.mu.Unlock()
		if cur != nil && cur != ctrl {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.ha.mu.Lock()
	reconnected := h.ha.ctrl != nil && h.ha.ctrl != ctrl
	h.ha.mu.Unlock()
	if !reconnected {
		t.Fatal("host runner did not reconnect control connection")
	}

	// Verify a fresh connection works over the reconnected control channel.
	echoPort, stopEcho := startEchoServer(t)
	defer stopEcho()

	cli := h.dialContainer(t, echoPort)
	defer cli.Close()
	cli.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := cli.Write([]byte("after-reconnect")); err != nil {
		t.Fatal(err)
	}
	_ = cli.CloseWrite()
	got, err := io.ReadAll(cli)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "after-reconnect" {
		t.Fatalf("got %q, want after-reconnect", got)
	}
}

func TestEndToEndReplacedControlConnection(t *testing.T) {
	const secret = "replace-ctrl-secret"
	listenAddr := netip.MustParseAddrPort("10.255.255.253:48321")
	ha := newHostAccess(Identity, secret, listenAddr)
	ha.origDst = func(net.Conn) (netip.AddrPort, error) {
		return netip.MustParseAddrPort("10.255.255.253:7777"), nil
	}
	defer func() {
		ha.Close()
		ha.Wait()
	}()

	openCtrl := func() net.Conn {
		cli, srv := net.Pipe()
		ha.wg.Add(1)
		go func() {
			defer ha.wg.Done()
			ha.handleVsock(srv)
		}()
		if _, err := vsockproto.ClientHandshakeAuth(cli, secret); err != nil {
			t.Fatal(err)
		}
		if err := vsockproto.WriteCtrl(cli); err != nil {
			t.Fatal(err)
		}
		return cli
	}

	oldCtrl := openCtrl()
	defer oldCtrl.Close()

	// Wait until oldCtrl is registered.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ha.mu.Lock()
		ok := ha.ctrl != nil
		ha.mu.Unlock()
		if ok {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Open a replacement control connection; oldCtrl must be closed by agent.
	newCtrl := openCtrl()
	defer newCtrl.Close()

	assertPeerClosed(t, oldCtrl, "old control connection was not closed when replaced")

	// New container connections must now send DIAL on newCtrl.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go ha.serveTCP(ln)

	cli, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	newCtrl.SetReadDeadline(time.Now().Add(2 * time.Second))
	msg, err := vsockproto.ReadHostAccessMsg(newCtrl)
	if err != nil {
		t.Fatalf("reading DIAL on replacement control: %v", err)
	}
	if msg.Kind != vsockproto.HostAccessDial || msg.Port != 7777 {
		t.Fatalf("got %+v, want DIAL port 7777", msg)
	}
	_ = vsockproto.WriteFail(newCtrl, msg.ID)
	assertTCPReset(t, cli)
}

func TestEndToEndUnknownAndReusedID(t *testing.T) {
	const secret = "id-checks-secret"
	listenAddr := netip.MustParseAddrPort("10.255.255.253:48321")
	ha := newHostAccess(Identity, secret, listenAddr)
	ha.origDst = func(net.Conn) (netip.AddrPort, error) {
		return netip.MustParseAddrPort("10.255.255.253:8080"), nil
	}
	defer func() {
		ha.Close()
		ha.Wait()
	}()

	// Helper to open a CONN <id> stream over net.Pipe.
	openConn := func(id string) net.Conn {
		cli, srv := net.Pipe()
		ha.wg.Add(1)
		go func() {
			defer ha.wg.Done()
			ha.handleVsock(srv)
		}()
		if _, err := vsockproto.ClientHandshakeAuth(cli, secret); err != nil {
			t.Fatal(err)
		}
		if err := vsockproto.WriteConn(cli, id); err != nil {
			t.Fatal(err)
		}
		return cli
	}

	// 1. Unknown ID must be closed immediately.
	unknownID, _ := vsockproto.NewConnID()
	u := openConn(unknownID)
	assertPeerClosed(t, u, "agent kept CONN open for unknown id")
	u.Close()

	// 2. Establish a real control connection and legitimate DIAL, consume ID once,
	// then replay the same ID and verify the second CONN is rejected.
	ctrlCli, ctrlSrv := net.Pipe()
	defer ctrlCli.Close()
	ha.wg.Add(1)
	go func() {
		defer ha.wg.Done()
		ha.handleVsock(ctrlSrv)
	}()
	if _, err := vsockproto.ClientHandshakeAuth(ctrlCli, secret); err != nil {
		t.Fatal(err)
	}
	if err := vsockproto.WriteCtrl(ctrlCli); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go ha.serveTCP(ln)

	// Wait for control registration.
	for {
		ha.mu.Lock()
		ready := ha.ctrl != nil
		ha.mu.Unlock()
		if ready {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	container, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer container.Close()

	dialMsg, err := vsockproto.ReadHostAccessMsg(ctrlCli)
	if err != nil || dialMsg.Kind != vsockproto.HostAccessDial {
		t.Fatalf("expected DIAL, got %+v (%v)", dialMsg, err)
	}

	// First CONN with the valid id succeeds and relays.
	first := openConn(dialMsg.ID)
	go func() {
		_, _ = first.Write([]byte("ok"))
		first.Close()
	}()
	container.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(container)
	if err != nil || string(got) != "ok" {
		t.Fatalf("first relay: got %q, err %v", got, err)
	}

	// Reusing the exact same id must be rejected immediately.
	reused := openConn(dialMsg.ID)
	assertPeerClosed(t, reused, "agent accepted reused CONN id")
	reused.Close()
}

func TestEndToEndPendingTimeout(t *testing.T) {
	const secret = "timeout-secret"
	listenAddr := netip.MustParseAddrPort("10.255.255.253:48321")
	ha := newHostAccess(Identity, secret, listenAddr)
	ha.dialTimeout = 80 * time.Millisecond
	ha.origDst = func(net.Conn) (netip.AddrPort, error) {
		return netip.MustParseAddrPort("10.255.255.253:8080"), nil
	}
	defer func() {
		ha.Close()
		ha.Wait()
	}()

	ctrlCli, ctrlSrv := net.Pipe()
	defer ctrlCli.Close()
	ha.wg.Add(1)
	go func() {
		defer ha.wg.Done()
		ha.handleVsock(ctrlSrv)
	}()
	if _, err := vsockproto.ClientHandshakeAuth(ctrlCli, secret); err != nil {
		t.Fatal(err)
	}
	if err := vsockproto.WriteCtrl(ctrlCli); err != nil {
		t.Fatal(err)
	}
	for {
		ha.mu.Lock()
		ready := ha.ctrl != nil
		ha.mu.Unlock()
		if ready {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go ha.serveTCP(ln)

	cli, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// Read DIAL but intentionally never answer CONN or FAIL.
	dialMsg, err := vsockproto.ReadHostAccessMsg(ctrlCli)
	if err != nil || dialMsg.Kind != vsockproto.HostAccessDial {
		t.Fatalf("expected DIAL, got %+v (%v)", dialMsg, err)
	}

	// Container connection must be reset after dialTimeout.
	assertTCPReset(t, cli)

	// A late CONN arriving after timeout must be rejected and closed cleanly.
	lateCli, lateSrv := net.Pipe()
	defer lateCli.Close()
	ha.wg.Add(1)
	go func() {
		defer ha.wg.Done()
		ha.handleVsock(lateSrv)
	}()
	if _, err := vsockproto.ClientHandshakeAuth(lateCli, secret); err != nil {
		t.Fatal(err)
	}
	if err := vsockproto.WriteConn(lateCli, dialMsg.ID); err != nil {
		t.Fatal(err)
	}
	assertPeerClosed(t, lateCli, "agent accepted late CONN after timeout")
}

func TestEndToEndManyParallelAndNoGoroutineLeak(t *testing.T) {
	// Settle any goroutines from previous tests before capturing baseline.
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseline := runtime.NumGoroutine()

	echoPort, stopEcho := startEchoServer(t)

	// Closed port for interleaved refusal traffic.
	tmpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := uint16(tmpLn.Addr().(*net.TCPAddr).Port)
	tmpLn.Close()

	// Configure per-connection target port via a channel/atomic map? Simpler:
	// alternate echo connections in parallel, then refused connections in parallel.
	h := newE2EHarness(t)

	const numParallel = 64
	h.targetPort.Store(uint32(echoPort))
	var wg sync.WaitGroup
	errs := make(chan error, numParallel)

	for i := range numParallel {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			conn, err := net.Dial("tcp4", h.tcpLn.Addr().String())
			if err != nil {
				errs <- fmt.Errorf("conn %d dial: %w", i, err)
				return
			}
			defer conn.Close()
			tc := conn.(*net.TCPConn)
			_ = tc.SetDeadline(time.Now().Add(10 * time.Second))

			want := fmt.Sprintf("parallel-payload-%03d-%s", i, bytes.Repeat([]byte("x"), 256))
			if _, err := tc.Write([]byte(want)); err != nil {
				errs <- fmt.Errorf("conn %d write: %w", i, err)
				return
			}
			if err := tc.CloseWrite(); err != nil {
				errs <- fmt.Errorf("conn %d CloseWrite: %w", i, err)
				return
			}
			got, err := io.ReadAll(tc)
			if err != nil {
				errs <- fmt.Errorf("conn %d read: %w", i, err)
				return
			}
			if string(got) != want {
				errs <- fmt.Errorf("conn %d payload mismatch", i)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	// Also run parallel refused connections.
	h.targetPort.Store(uint32(closedPort))
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("tcp4", h.tcpLn.Addr().String())
			if err != nil {
				return
			}
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, _ = c.Read(make([]byte, 1))
		}()
	}
	wg.Wait()

	// Shut down everything cleanly and assert no goroutines leaked.
	h.stop()
	stopEcho()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseline {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("goroutine leak: had %d before test, %d remain after shutdown", baseline, runtime.NumGoroutine())
}
