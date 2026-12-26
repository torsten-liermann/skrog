//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/wslkit/skrog/internal/vsockproto"
	"golang.org/x/sys/unix"
)

const (
	defaultHostAccessDialTimeout = 10 * time.Second
	defaultHostAccessMaxPending  = 128
)

// streamConn is the subset of vsockConn and net.Conn needed by hostAccess, so
// the agent logic can be tested directly over net.Pipe and loopback TCP.
type streamConn interface {
	io.ReadWriteCloser
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// parseHostAccessAddr parses an IPv4 address:port for the redirect listener.
func parseHostAccessAddr(raw string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(raw)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if !ap.Addr().Is4() {
		return netip.AddrPort{}, fmt.Errorf("must be an IPv4 address")
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("port must be 1-65535")
	}
	return ap, nil
}

type ctrlConn struct {
	conn    streamConn
	writeMu sync.Mutex
}

func (c *ctrlConn) writeDial(id string, port uint16, timeout time.Duration) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if timeout > 0 {
		_ = c.conn.SetWriteDeadline(time.Now().Add(timeout))
		defer c.conn.SetWriteDeadline(time.Time{})
	}
	return vsockproto.WriteDial(c.conn, id, port)
}

func (c *ctrlConn) close() error {
	return c.conn.Close()
}

type pendingConn struct {
	ctrl *ctrlConn
	// ch has buffer size 1 and receives at most one value: a non-nil stream on
	// CONN <id>, or nil on FAIL <id> / lost control connection. Only the
	// goroutine that deletes the entry from hostAccess.pending sends on ch.
	ch chan streamConn
}

// hostAccess coordinates the guest side of the host.docker.internal reverse
// channel: one active control connection from the host and per-connection CONN
// streams matched to redirected container TCP connections.
type hostAccess struct {
	identity         string
	secret           string
	listenAddr       netip.AddrPort
	origDst          func(net.Conn) (netip.AddrPort, error)
	dialTimeout      time.Duration
	handshakeTimeout time.Duration
	maxPending       int

	mu      sync.Mutex
	ctrl    *ctrlConn
	pending map[string]*pendingConn
	active  map[io.Closer]struct{}
	closed  bool

	done chan struct{}
	wg   sync.WaitGroup
}

func newHostAccess(identity, secret string, listenAddr netip.AddrPort) *hostAccess {
	return &hostAccess{
		identity:         identity,
		secret:           secret,
		listenAddr:       listenAddr,
		origDst:          originalDst,
		dialTimeout:      defaultHostAccessDialTimeout,
		handshakeTimeout: handshakeTimeout,
		maxPending:       defaultHostAccessMaxPending,
		pending:          make(map[string]*pendingConn),
		active:           make(map[io.Closer]struct{}),
		done:             make(chan struct{}),
	}
}

// Close tears down the active control connection, wakes pending container
// connections, and closes active relays. Wait blocks until all handlers exit.
func (h *hostAccess) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	close(h.done)
	ctrl := h.ctrl
	h.ctrl = nil
	closers := make([]io.Closer, 0, len(h.active))
	for c := range h.active {
		closers = append(closers, c)
	}
	h.mu.Unlock()

	if ctrl != nil {
		_ = ctrl.close()
	}
	for _, c := range closers {
		_ = c.Close()
	}
}

func (h *hostAccess) Wait() {
	h.wg.Wait()
}

// serveTCP accepts redirected container TCP connections until ln is closed.
func (h *hostAccess) serveTCP(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			if isTransientAcceptErr(err) {
				log.Printf("host-access tcp accept: %v; backing off", err)
				time.Sleep(100 * time.Millisecond)
				continue
			}
			return err
		}
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			h.handleTCP(conn)
		}()
	}
}

func isTransientAcceptErr(err error) bool {
	return errors.Is(err, unix.EMFILE) || errors.Is(err, unix.ENFILE) ||
		errors.Is(err, unix.ENOBUFS) || errors.Is(err, unix.ENOMEM) ||
		errors.Is(err, unix.EINTR) || errors.Is(err, unix.ECONNABORTED)
}

// handleVsock authenticates one host-access vsock connection and dispatches it
// as either the control channel (CTRL) or a data stream (CONN <id>).
func (h *hostAccess) handleVsock(conn streamConn) {
	handedOff := false
	defer func() {
		if !handedOff {
			_ = conn.Close()
		}
	}()

	if h.secret == "" {
		return
	}

	deadline := time.Now().Add(h.handshakeTimeout)
	_ = conn.SetReadDeadline(deadline)
	_ = conn.SetWriteDeadline(deadline)
	if err := vsockproto.ServerHandshakeAuth(conn, h.identity, h.secret); err != nil {
		log.Printf("host-access handshake refused: %v", err)
		return
	}
	msg, err := vsockproto.ReadHostAccessMsg(conn)
	if err != nil {
		log.Printf("host-access opening message refused: %v", err)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	_ = conn.SetWriteDeadline(time.Time{})

	switch msg.Kind {
	case vsockproto.HostAccessCtrl:
		h.serveCtrl(conn)
	case vsockproto.HostAccessConn:
		handedOff = h.deliverConn(msg.ID, conn)
	default:
		log.Printf("host-access unexpected opening message kind %d", msg.Kind)
	}
}

func (h *hostAccess) serveCtrl(conn streamConn) {
	cc := &ctrlConn{conn: conn}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	old := h.ctrl
	h.ctrl = cc
	h.mu.Unlock()

	if old != nil {
		_ = old.close()
	}

	defer func() {
		_ = cc.close()
		var orphan []*pendingConn
		h.mu.Lock()
		if h.ctrl == cc {
			h.ctrl = nil
		}
		for id, p := range h.pending {
			if p.ctrl == cc {
				delete(h.pending, id)
				orphan = append(orphan, p)
			}
		}
		h.mu.Unlock()
		for _, p := range orphan {
			p.ch <- nil
		}
	}()

	for {
		msg, err := vsockproto.ReadHostAccessMsg(conn)
		if err != nil {
			if !ignorable(err) && !errors.Is(err, io.EOF) {
				log.Printf("host-access control read: %v", err)
			}
			return
		}
		if msg.Kind != vsockproto.HostAccessFail {
			log.Printf("host-access unexpected control message kind %d", msg.Kind)
			return
		}
		h.failPending(msg.ID)
	}
}

func (h *hostAccess) deliverConn(id string, vsock streamConn) bool {
	h.mu.Lock()
	p, ok := h.pending[id]
	if ok {
		delete(h.pending, id)
	}
	h.mu.Unlock()
	if !ok {
		return false
	}
	p.ch <- vsock
	return true
}

func (h *hostAccess) failPending(id string) {
	h.mu.Lock()
	p, ok := h.pending[id]
	if ok {
		delete(h.pending, id)
	}
	h.mu.Unlock()
	if ok {
		p.ch <- nil
	}
}

func (h *hostAccess) cancelPending(id string, p *pendingConn) streamConn {
	h.mu.Lock()
	if h.pending[id] == p {
		delete(h.pending, id)
		h.mu.Unlock()
		return nil
	}
	h.mu.Unlock()
	// Another goroutine already removed id and will send once on p.ch.
	return <-p.ch
}

func (h *hostAccess) handleTCP(conn net.Conn) {
	dst, err := h.origDst(conn)
	if err != nil {
		resetTCP(conn)
		return
	}
	if dst.Addr().Unmap() != h.listenAddr.Addr().Unmap() || dst.Port() == 0 || dst.Port() == h.listenAddr.Port() {
		resetTCP(conn)
		return
	}

	id, err := vsockproto.NewConnID()
	if err != nil {
		resetTCP(conn)
		return
	}

	h.mu.Lock()
	if h.closed || h.ctrl == nil || len(h.pending) >= h.maxPending {
		h.mu.Unlock()
		resetTCP(conn)
		return
	}
	cc := h.ctrl
	p := &pendingConn{ctrl: cc, ch: make(chan streamConn, 1)}
	h.pending[id] = p
	h.mu.Unlock()

	if err := cc.writeDial(id, dst.Port(), h.dialTimeout); err != nil {
		_ = cc.close()
		if vsock := h.cancelPending(id, p); vsock != nil {
			_ = vsock.Close()
		}
		resetTCP(conn)
		return
	}

	timer := time.NewTimer(h.dialTimeout)
	defer timer.Stop()

	var vsock streamConn
	select {
	case vsock = <-p.ch:
		if vsock == nil {
			resetTCP(conn)
			return
		}
	case <-timer.C:
		if raced := h.cancelPending(id, p); raced != nil {
			_ = raced.Close()
		}
		resetTCP(conn)
		return
	case <-h.done:
		if raced := h.cancelPending(id, p); raced != nil {
			_ = raced.Close()
		}
		resetTCP(conn)
		return
	}

	if !h.trackActive(vsock, conn) {
		_ = vsock.Close()
		resetTCP(conn)
		return
	}
	defer h.untrackActive(vsock, conn)

	if err := vsockproto.Relay(vsock, conn); err != nil && !ignorable(err) {
		log.Printf("host-access relay: %v", err)
	}
}

func (h *hostAccess) trackActive(a, b io.Closer) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return false
	}
	h.active[a] = struct{}{}
	h.active[b] = struct{}{}
	return true
}

func (h *hostAccess) untrackActive(a, b io.Closer) {
	h.mu.Lock()
	delete(h.active, a)
	delete(h.active, b)
	h.mu.Unlock()
}

type lingerer interface {
	SetLinger(sec int) error
}

// resetTCP aborts the container's TCP connection with SO_LINGER=0 (TCP RST)
// so a refused/failed host port looks like an immediate connection reset
// rather than an idle hang or clean EOF.
func resetTCP(conn net.Conn) {
	if l, ok := conn.(lingerer); ok {
		_ = l.SetLinger(0)
	}
	_ = conn.Close()
}
