package provision

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/wslkit/skrog/internal/engineconfig"
)

const (
	// HostAccessIP is the IPv4 address added to lo in the engine distro for
	// host.docker.internal (10.255.255.254 belongs to WSL).
	HostAccessIP = engineconfig.DefaultHostGatewayIP
	// HostAccessCIDR is HostAccessIP as a /32 for `ip addr` and `iptables`.
	HostAccessCIDR = HostAccessIP + "/32"
	// HostAccessAgentPort is the TCP port skrog-agent listens on for DNAT'd
	// container traffic to host.docker.internal. Below Windows' ephemeral
	// range (49152-65535) and clear of common development service ports.
	HostAccessAgentPort = 48321
	// HostAccessListenAddr is the host:port passed to `skrog-agent -host-access`.
	HostAccessListenAddr = "10.255.255.253:48321"
)

// hostAccessNATRule is the nat PREROUTING DNAT rule that steers container TCP
// traffic aimed at HostAccessIP to the in-distro agent while preserving the
// original destination port for SO_ORIGINAL_DST.
//
// DNAT rather than REDIRECT: REDIRECT rewrites the destination to the incoming
// bridge's address, where the agent does not listen.
//
// Does not interfere with loopback.go or mirrored networking: loopback.go
// matches only 127.0.0.0/8 in raw/mangle, and WSL's mirrored table 127 only
// routes 127.0.0.0/8 out loopback0, so 10.255.255.253 falls through to the
// local routing table on lo.
const hostAccessNATRule = `PREROUTING -d ` + HostAccessCIDR + ` -p tcp -m comment --comment "skrog host-access" -j DNAT --to-destination ` + HostAccessListenAddr

// hostAccessEnableScript idempotently adds HostAccessCIDR to lo and inserts
// the DNAT rule at the top of nat PREROUTING so it runs ahead of Docker's own
// PREROUTING -> DOCKER chain (otherwise a published port on another bridge
// would hijack a container's connection to host.docker.internal on that port).
func hostAccessEnableScript() string {
	return strings.Join([]string{
		"set -e",
		"ip addr show dev lo | grep -Fq '" + HostAccessCIDR + "' || ip addr add " + HostAccessCIDR + " dev lo",
		"iptables -t nat -C " + hostAccessNATRule + " 2>/dev/null || " +
			"iptables -t nat -I " + strings.Replace(hostAccessNATRule, "PREROUTING", "PREROUTING 1", 1),
	}, "\n")
}

// distroHostAccessMarker is written in the distro's tmpfs /run when StartEngine
// launches dockerd with host-gateway-ips for host.docker.internal, and removed
// when dockerd is launched without it. Because /run is cleared on distro stop,
// its presence proves the currently running dockerd was started with host
// access enabled.
const distroHostAccessMarker = "/run/skrog/host-access"

func hostAccessMarkerCmd(active bool) string {
	if active {
		return "mkdir -p /run/skrog && : > " + distroHostAccessMarker
	}
	return "rm -f " + distroHostAccessMarker
}

// hostAccessDisableScript removes the DNAT rule and loopback address only when
// no agent is listening on HostAccessListenAddr any more. All WSL2 distros
// share one network namespace, so removing them unconditionally when one engine
// has host-access off would cut off another running engine that still has it on.
//
// Callers must restart this distro's own agent without -host-access first; the
// brief wait lets that asynchronous restart release the socket before ss checks
// the shared network namespace.
func hostAccessDisableScript() string {
	return strings.Join([]string{
		`i=0; while [ "$i" -lt 20 ]; do ` +
			`own=0; ` +
			`for pid in $(pgrep -x skrog-agent 2>/dev/null || true); do ` +
			`case "$(tr '\0' ' ' < /proc/$pid/cmdline 2>/dev/null || true)" in *-host-access*) own=1 ;; esac; ` +
			`done; ` +
			`[ "$own" = 0 ] && break; ` +
			`sleep 0.1 2>/dev/null || sleep 1; i=$((i+1)); ` +
			`done`,
		`out=$(ss -H -lnt src ` + HostAccessListenAddr + ` 2>/dev/null) || exit 0`,
		`[ -n "$out" ] && exit 0`,
		"while iptables -t nat -D " + hostAccessNATRule + " 2>/dev/null; do :; done",
		"ip addr del " + HostAccessCIDR + " dev lo 2>/dev/null || true",
	}, "\n")
}

// applyHostAccess configures or tears down the in-distro loopback address and
// nat PREROUTING DNAT rule for host.docker.internal. Best-effort: failures are
// logged as warnings and never fail an engine start. Reports whether host
// access is provisioned and ready to use.
func (p *Provisioner) applyHostAccess(ctx context.Context, opts Options, enable bool) bool {
	if enable {
		if out, err := p.wsl().Exec(ctx, opts.Distro, "root", "sh", "-c", hostAccessEnableScript()); err != nil {
			p.logger().Warn("could not set up host.docker.internal networking; "+
				"containers will not reach Windows services via host.docker.internal",
				"error", err, "output", strings.TrimSpace(out))
			return false
		}
		return true
	}
	if out, err := p.wsl().Exec(ctx, opts.Distro, "root", "sh", "-c", hostAccessDisableScript()); err != nil {
		p.logger().Warn("could not remove host.docker.internal networking",
			"error", err, "output", strings.TrimSpace(out))
	}
	return false
}

// probeRunningHostAccess reads the agent version and whether the running
// dockerd was started with host-access in one exec for ReapplyRunning.
func (p *Provisioner) probeRunningHostAccess(ctx context.Context, opts Options) (agentVer int, engineStarted bool, err error) {
	out, err := p.wsl().Exec(ctx, opts.Distro, "root", "sh", "-c",
		"skrog-agent -version 2>/dev/null || hawser-agent -version 2>/dev/null || true; "+
			"[ -f "+distroHostAccessMarker+" ] && echo host-access-engine=1 || true")
	if err != nil {
		return 0, false, err
	}
	agentVer = parseAgentVersion(out)
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "host-access-engine=1" {
			engineStarted = true
			break
		}
	}
	return agentVer, engineStarted, nil
}

// HostAccessProbe is the live state of host.docker.internal inside a running
// engine distro, gathered in one exec for `skrog doctor`.
type HostAccessProbe struct {
	AgentVersion  int
	EngineStarted bool
	AddrPresent   bool
	RulePresent   bool
}

func hostAccessProbeScript() string {
	return strings.Join([]string{
		`ver=$(skrog-agent -version 2>/dev/null || hawser-agent -version 2>/dev/null || true)`,
		`printf 'ver=%s\n' "$ver"`,
		`if [ -f ` + distroHostAccessMarker + ` ]; then echo engine=1; else echo engine=0; fi`,
		`if ip addr show dev lo 2>/dev/null | grep -Fq '` + HostAccessCIDR + `'; then echo addr=1; else echo addr=0; fi`,
		`if iptables -t nat -C ` + hostAccessNATRule + ` 2>/dev/null; then echo rule=1; else echo rule=0; fi`,
	}, "\n")
}

func parseHostAccessProbe(out string) HostAccessProbe {
	var st HostAccessProbe
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ver="):
			st.AgentVersion = parseAgentVersion(strings.TrimPrefix(line, "ver="))
		case line == "engine=1":
			st.EngineStarted = true
		case line == "addr=1":
			st.AddrPresent = true
		case line == "rule=1":
			st.RulePresent = true
		}
	}
	return st
}

// ProbeHostAccess checks the running engine distro for the agent version,
// loopback address, and nat PREROUTING DNAT rule. Caller must ensure the
// engine is already running so this never boots an idle-stopped distro.
func (p *Provisioner) ProbeHostAccess(ctx context.Context, opts Options) (HostAccessProbe, error) {
	opts = opts.withDefaults()
	out, err := p.wsl().Exec(ctx, opts.Distro, "root", "sh", "-c", hostAccessProbeScript())
	if err != nil {
		return HostAccessProbe{}, err
	}
	return parseHostAccessProbe(out), nil
}

const hostAccessActiveFileName = "host-access.active"

// HostAccessActive reports whether host.docker.internal was provisioned for
// the currently running engine by this Provisioner.
func (p *Provisioner) HostAccessActive() bool {
	return p.hostAccessActive.Load()
}

// HostAccessActiveFile reports whether the last engine start recorded
// host.docker.internal as active in stateDir, for separate listener processes
// such as `skrog serve`.
func HostAccessActiveFile(stateDir string) bool {
	if stateDir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(stateDir, hostAccessActiveFileName))
	return err == nil
}

func (p *Provisioner) setHostAccessActive(rawStateDir string, active bool) {
	p.hostAccessActive.Store(active)
	if rawStateDir == "" {
		return
	}
	path := filepath.Join(rawStateDir, hostAccessActiveFileName)
	if active {
		if err := os.MkdirAll(rawStateDir, 0o755); err == nil {
			_ = os.WriteFile(path, []byte("1\n"), 0o644)
		}
		return
	}
	_ = os.Remove(path)
}
