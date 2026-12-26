package pipeproxy

import (
	"fmt"
	"net"
	"strings"

	"github.com/wslkit/skrog/internal/apibody"
)

const (
	hostDockerInternalName  = "host.docker.internal"
	hostDockerInternalEntry = "host.docker.internal:host-gateway"
)

type hostAccessor interface {
	hostAccessActive() func() bool
}

func hostAccessFuncOf(c any) func() bool {
	if h, ok := c.(hostAccessor); ok {
		return h.hostAccessActive()
	}
	return nil
}

// hostAccessConn attaches Server.HostAccess to a client connection while
// forwarding every wrapper interface (CloseWrite, Origin, distroRoot,
// distroResolve) to the wrapped connection.
type hostAccessConn struct {
	net.Conn
	active func() bool
}

func (c hostAccessConn) hostAccessActive() func() bool { return c.active }

func (c hostAccessConn) CloseWrite() error {
	if hc, ok := c.Conn.(halfCloser); ok {
		return hc.CloseWrite()
	}
	return nil
}

func (c hostAccessConn) Origin() string                     { return OriginOf(c.Conn) }
func (c hostAccessConn) distroRoot() func() (string, error) { return distroRootOf(c.Conn) }
func (c hostAccessConn) distroResolve() func([]string) ([]string, error) {
	return distroResolveOf(c.Conn)
}

// addHostDockerInternal appends "host.docker.internal:host-gateway" to
// HostConfig.ExtraHosts unless an entry for host.docker.internal already
// exists (case-insensitive) or NetworkMode is host, none, or container:<id>.
func addHostDockerInternal(body map[string]any) (bool, error) {
	rawHC, hasHC := apibody.Field(body, "HostConfig")
	var hc map[string]any
	if hasHC && rawHC != nil {
		var ok bool
		hc, ok = rawHC.(map[string]any)
		if !ok {
			return false, nil // malformed HostConfig; let dockerd reject it
		}
	} else {
		hc = map[string]any{"ExtraHosts": []any{hostDockerInternalEntry}}
		apibody.SetField(body, "HostConfig", hc)
		return true, nil
	}

	if skipHostAccessNetworkMode(apibody.String(hc, "NetworkMode")) {
		return false, nil
	}

	rawExtra, hasExtra := apibody.Field(hc, "ExtraHosts")
	var extra []any
	if hasExtra && rawExtra != nil {
		var ok bool
		extra, ok = rawExtra.([]any)
		if !ok {
			return false, nil // malformed ExtraHosts; let dockerd reject it
		}
		for _, item := range extra {
			s, ok := item.(string)
			if !ok {
				return false, fmt.Errorf("HostConfig.ExtraHosts contains a non-string entry")
			}
			if extraHostMatches(s, hostDockerInternalName) {
				return false, nil
			}
		}
	}

	next := make([]any, len(extra)+1)
	copy(next, extra)
	next[len(extra)] = hostDockerInternalEntry
	apibody.SetField(hc, "ExtraHosts", next)
	return true, nil
}

func skipHostAccessNetworkMode(mode string) bool {
	m := strings.ToLower(strings.TrimSpace(mode))
	return m == "host" || m == "none" || strings.HasPrefix(m, "container:")
}

func extraHostMatches(entry, name string) bool {
	i := strings.IndexAny(entry, ":=")
	if i <= 0 {
		return false
	}
	return strings.EqualFold(entry[:i], name)
}
