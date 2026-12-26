// Package hostaccess implements the host side of the host.docker.internal
// reverse channel.
//
// Windows cannot listen on AF_HYPERV without an administrator-owned registry
// entry, so the host dials the in-distro agent's HostAccessPort and holds one
// control connection open. When a container connects to host.docker.internal,
// the agent sends DIAL <id> <port> on that control connection; Runner connects
// to the Windows loopback interface (127.0.0.1, then [::1]), opens a fresh
// authenticated vsock connection with CONN <id>, and relays bytes in both
// directions with half-close propagation.
//
// An idle-stopped engine is normal, so Runner backs off quietly at debug level
// when the agent is unreachable, never wakes or starts the engine, and does
// not count as client activity for idle stop.
package hostaccess

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/wslkit/skrog/internal/vsockproto"
)

const (
	defaultMaxConcurrent   = 256
	defaultTargetTimeout   = 2 * time.Second
	defaultConnDialTimeout = 5 * time.Second
	defaultControlWrite    = 5 * time.Second
	defaultInitialBackoff  = 250 * time.Millisecond
	defaultMaxBackoff      = 5 * time.Second
)

// DialFunc opens one already-authenticated vsock connection to the agent's
// host-access port. Production uses NewVsockDialer; tests substitute an
// in-memory or loopback dialer.
type DialFunc func(ctx context.Context) (io.ReadWriteCloser, error)

// Runner maintains the host-side control connection and serves DIAL requests
// until its context is canceled.
type Runner struct {
	// Dial opens one authenticated connection to the agent's host-access port.
	// Required.
	Dial DialFunc

	// Logger receives lifecycle and debug events. Defaults to slog.Default().
	Logger *slog.Logger

	// MaxConcurrent bounds the number of DIAL requests being established
	// concurrently (from receiving DIAL until the relay starts). Once a
	// connection enters the relay phase it releases its slot, so long-lived
	// connection pools are not capped by this limit. Zero uses
	// defaultMaxConcurrent.
	MaxConcurrent int

	// Enabled, when non-nil, reports whether the runner should dial the agent.
	// While it returns false, Run waits quietly without dialing until woken or
	// MaxBackoff elapses. Nil means always enabled.
	Enabled func() bool

	// TargetTimeout bounds dialing each loopback address (127.0.0.1 and [::1]).
	// Zero uses defaultTargetTimeout.
	TargetTimeout time.Duration

	// ConnDialTimeout bounds opening the per-connection CONN stream back to
	// the agent. Zero uses defaultConnDialTimeout.
	ConnDialTimeout time.Duration

	// InitialBackoff and MaxBackoff bound reconnect delays while the agent is
	// unreachable. Zero values use defaults.
	InitialBackoff time.Duration
	MaxBackoff     time.Duration

	// DialTarget overrides dialing the Windows loopback port in tests. When
	// nil, Runner tries 127.0.0.1:<port> and then [::1]:<port>.
	DialTarget func(ctx context.Context, port uint16) (net.Conn, error)

	wakeMu sync.Mutex
	wakeCh chan struct{}
}

func (r *Runner) wakeChan() chan struct{} {
	r.wakeMu.Lock()
	defer r.wakeMu.Unlock()
	if r.wakeCh == nil {
		r.wakeCh = make(chan struct{}, 1)
	}
	return r.wakeCh
}

// Wake interrupts any reconnect backoff and retries the control connection
// immediately, resetting the backoff delay. Safe to call from any goroutine,
// including before Run starts.
func (r *Runner) Wake() {
	ch := r.wakeChan()
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (r *Runner) drainWake(wake <-chan struct{}) {
	select {
	case <-wake:
	default:
	}
}

func (r *Runner) logger() *slog.Logger {
	if r.Logger != nil {
		return r.Logger
	}
	return slog.Default()
}

func (r *Runner) maxConcurrent() int {
	if r.MaxConcurrent > 0 {
		return r.MaxConcurrent
	}
	return defaultMaxConcurrent
}

func (r *Runner) targetTimeout() time.Duration {
	if r.TargetTimeout > 0 {
		return r.TargetTimeout
	}
	return defaultTargetTimeout
}

func (r *Runner) connDialTimeout() time.Duration {
	if r.ConnDialTimeout > 0 {
		return r.ConnDialTimeout
	}
	return defaultConnDialTimeout
}

func (r *Runner) initialBackoff() time.Duration {
	if r.InitialBackoff > 0 {
		return r.InitialBackoff
	}
	return defaultInitialBackoff
}

func (r *Runner) maxBackoff() time.Duration {
	if r.MaxBackoff > 0 {
		return r.MaxBackoff
	}
	return defaultMaxBackoff
}

// Run maintains the reverse channel until ctx is canceled, then closes active
// connections and waits for all worker goroutines to exit.
func (r *Runner) Run(ctx context.Context) {
	if r.Dial == nil {
		return
	}

	sem := make(chan struct{}, r.maxConcurrent())
	var wg sync.WaitGroup
	defer wg.Wait()

	wake := r.wakeChan()
	initBackoff := r.initialBackoff()
	maxBackoff := max(r.maxBackoff(), initBackoff)
	backoff := initBackoff

	for {
		if ctx.Err() != nil {
			return
		}
		if r.Enabled != nil && !r.Enabled() {
			backoff = initBackoff
			ok, _ := sleepOrWake(ctx, wake, maxBackoff)
			if !ok {
				return
			}
			continue
		}

		dialCtx, cancel := context.WithTimeout(ctx, r.connDialTimeout())
		conn, err := r.Dial(dialCtx)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			r.logger().Debug("host-access control dial failed", "error", err, "retry_in", backoff)
			ok, woke := sleepOrWake(ctx, wake, backoff)
			if !ok {
				return
			}
			if woke {
				backoff = initBackoff
			} else {
				backoff = min(backoff*2, maxBackoff)
			}
			continue
		}

		started := time.Now()
		served, err := r.runControl(ctx, conn, sem, &wg, wake)
		if ctx.Err() != nil {
			return
		}
		if served || time.Since(started) >= initBackoff {
			backoff = initBackoff
		}
		r.logger().Debug("host-access control connection closed", "error", err, "retry_in", backoff)
		ok, woke := sleepOrWake(ctx, wake, backoff)
		if !ok {
			return
		}
		if woke {
			backoff = initBackoff
		} else {
			backoff = min(backoff*2, maxBackoff)
		}
	}
}

type writeDeadliner interface {
	SetWriteDeadline(time.Time) error
}

type controlWriter struct {
	mu      sync.Mutex
	conn    io.ReadWriteCloser
	timeout time.Duration
}

func (cw *controlWriter) writeCtrl() error {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	if err := withWriteDeadline(cw.conn, cw.timeout, func() error {
		return vsockproto.WriteCtrl(cw.conn)
	}); err != nil {
		cw.conn.Close()
		return err
	}
	return nil
}

func (cw *controlWriter) writeFail(id string) error {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	if err := withWriteDeadline(cw.conn, cw.timeout, func() error {
		return vsockproto.WriteFail(cw.conn, id)
	}); err != nil {
		cw.conn.Close()
		return err
	}
	return nil
}

func withWriteDeadline(c io.Closer, timeout time.Duration, fn func() error) error {
	if wd, ok := c.(writeDeadliner); ok && timeout > 0 {
		_ = wd.SetWriteDeadline(time.Now().Add(timeout))
		defer wd.SetWriteDeadline(time.Time{})
	}
	return fn()
}

func (r *Runner) runControl(ctx context.Context, conn io.ReadWriteCloser, sem chan struct{}, wg *sync.WaitGroup, wake <-chan struct{}) (bool, error) {
	stop := context.AfterFunc(ctx, func() {
		conn.Close()
	})
	defer stop()
	defer conn.Close()

	cw := &controlWriter{conn: conn, timeout: defaultControlWrite}
	if err := cw.writeCtrl(); err != nil {
		return false, fmt.Errorf("writing CTRL: %w", err)
	}
	r.drainWake(wake)
	r.logger().Debug("host-access control connection established")

	served := false
	for {
		msg, err := vsockproto.ReadHostAccessMsg(conn)
		if err != nil {
			return served, err
		}
		if msg.Kind != vsockproto.HostAccessDial {
			return served, fmt.Errorf("unexpected control message kind %d", msg.Kind)
		}
		served = true

		select {
		case sem <- struct{}{}:
			wg.Add(1)
			go func(id string, port uint16) {
				defer wg.Done()
				r.handleDial(ctx, cw, id, port, sem)
			}(msg.ID, msg.Port)
		default:
			r.logger().Debug("host-access concurrency limit reached; rejecting dial", "port", msg.Port)
			if err := cw.writeFail(msg.ID); err != nil {
				return served, fmt.Errorf("writing FAIL under load: %w", err)
			}
		}
	}
}

func (r *Runner) handleDial(ctx context.Context, cw *controlWriter, id string, port uint16, sem chan struct{}) {
	released := false
	release := func() {
		if !released {
			released = true
			<-sem
		}
	}
	defer release()

	target, err := r.dialTarget(ctx, port)
	if err != nil {
		r.logger().Debug("host-access target dial failed", "port", port, "error", err)
		_ = cw.writeFail(id)
		return
	}

	dialCtx, cancel := context.WithTimeout(ctx, r.connDialTimeout())
	vsockConn, err := r.Dial(dialCtx)
	cancel()
	if err != nil {
		target.Close()
		r.logger().Debug("host-access data dial failed", "port", port, "error", err)
		_ = cw.writeFail(id)
		return
	}

	if err := withWriteDeadline(vsockConn, defaultControlWrite, func() error {
		return vsockproto.WriteConn(vsockConn, id)
	}); err != nil {
		vsockConn.Close()
		target.Close()
		r.logger().Debug("host-access CONN write failed", "port", port, "error", err)
		_ = cw.writeFail(id)
		return
	}

	// Establishment is complete; release the concurrency slot before relaying
	// so long-lived open connections (e.g. a database pool) are not capped.
	release()

	stop := context.AfterFunc(ctx, func() {
		vsockConn.Close()
		target.Close()
	})
	err = vsockproto.Relay(vsockConn, target)
	stop()
	if err != nil && ctx.Err() == nil && !ignorable(err) {
		r.logger().Debug("host-access relay failed", "port", port, "error", err)
	}
}

func (r *Runner) dialTarget(ctx context.Context, port uint16) (net.Conn, error) {
	if r.DialTarget != nil {
		return r.DialTarget(ctx, port)
	}
	return dialLoopback(ctx, port, r.targetTimeout())
}

// dialLoopback tries IPv4 loopback first and falls back to IPv6 loopback, each
// bounded by timeout.
func dialLoopback(ctx context.Context, port uint16, timeout time.Duration) (net.Conn, error) {
	p := strconv.Itoa(int(port))
	d := net.Dialer{Timeout: timeout}
	conn, err4 := d.DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", p))
	if err4 == nil {
		return conn, nil
	}
	if ctx.Err() != nil {
		return nil, err4
	}
	conn, err6 := d.DialContext(ctx, "tcp6", net.JoinHostPort("::1", p))
	if err6 == nil {
		return conn, nil
	}
	return nil, fmt.Errorf("loopback port %d unreachable (ipv4: %v; ipv6: %w)", port, err4, err6)
}

func sleepOrWake(ctx context.Context, wake <-chan struct{}, d time.Duration) (ok, woke bool) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false, false
	case <-wake:
		return true, true
	case <-t.C:
		return true, false
	}
}

func ignorable(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, os.ErrClosed) || errors.Is(err, io.EOF)
}
