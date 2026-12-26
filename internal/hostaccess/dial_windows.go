//go:build windows

package hostaccess

import (
	"github.com/wslkit/skrog/internal/pipeproxy"
	"github.com/wslkit/skrog/internal/vsockproto"
)

// NewVsockDialer returns a DialFunc targeting the agent's host-access vsock
// port with mandatory mutual authentication against secretFile. It never
// starts or wakes the engine distro and does not share cooldown state with the
// engine API dialer.
func NewVsockDialer(secretFile string) DialFunc {
	d := &pipeproxy.VsockDialer{
		Port:        vsockproto.HostAccessPort,
		Cooldown:    -1, // Runner manages its own reconnect backoff.
		SecretFile:  secretFile,
		RequireAuth: true,
	}
	return d.Dial
}
