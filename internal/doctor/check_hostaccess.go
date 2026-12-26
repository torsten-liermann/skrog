package doctor

import (
	"fmt"

	"github.com/wslkit/skrog/internal/provision"
)

// HostAccessInfo describes host.docker.internal readiness: whether the setting
// is on, and — only when on and the engine is already running, so doctor never
// boots an idle-stopped distro — the in-distro agent version, whether the
// running dockerd was started with host-gateway-ips, and whether the loopback
// address and nat PREROUTING DNAT rule are present.
type HostAccessInfo struct {
	EngineInstalled bool  `json:"engineInstalled"`
	ConfigEnabled   bool  `json:"configEnabled"`
	Probed          bool  `json:"probed"`
	AgentVersion    int   `json:"agentVersion,omitempty"`
	EngineStarted   bool  `json:"engineStarted"`
	AddrPresent     bool  `json:"addrPresent"`
	RulePresent     bool  `json:"rulePresent"`
	ProbeErr        error `json:"-"`
}

// checkHostAccess reports whether containers can reach Windows loopback via
// host.docker.internal: disabled by config, engine rootfs too old for the v3
// agent, or missing in-distro address / iptables DNAT rule.
func checkHostAccess() Check {
	c := Check{Name: "host-access", Title: "host.docker.internal"}
	c.Run = func(f Facts) Result {
		ha := f.HostAccess
		if !ha.EngineInstalled {
			return result(c, Skip, "no engine installed")
		}
		if !ha.ConfigEnabled {
			return result(c, Skip, "host.docker.internal is off (network.host-access is off)")
		}
		if !ha.Probed {
			return result(c, Skip, "engine is not running, so host.docker.internal was not verified")
		}
		if ha.ProbeErr != nil {
			r := result(c, Warn, "host.docker.internal could not be checked in the engine distro")
			r.Detail = []string{"  " + ha.ProbeErr.Error()}
			return r
		}
		if ha.AgentVersion < 3 {
			summary := "engine rootfs has no host.docker.internal agent (needs skrog-agent/3 or newer)"
			if ha.AgentVersion > 0 {
				summary = fmt.Sprintf("engine rootfs is too old for host.docker.internal (skrog-agent/%d; needs 3 or newer)", ha.AgentVersion)
			}
			r := result(c, Warn, summary)
			r.Detail = []string{
				"  containers cannot reach Windows services at host.docker.internal until the rootfs is upgraded",
			}
			r.Remedy = "run `skrog engine upgrade` to update the engine rootfs, then `skrog restart`."
			return r
		}
		if !ha.EngineStarted {
			r := result(c, Warn, "engine was started without host.docker.internal")
			r.Detail = []string{
				"  the running dockerd was not started with host-gateway-ips for host.docker.internal",
			}
			r.Remedy = "run `skrog restart` to activate host.docker.internal."
			return r
		}
		if !ha.AddrPresent || !ha.RulePresent {
			var summary string
			switch {
			case !ha.AddrPresent && !ha.RulePresent:
				summary = fmt.Sprintf("host.docker.internal address (%s) and iptables DNAT rule are missing", provision.HostAccessCIDR)
			case !ha.AddrPresent:
				summary = fmt.Sprintf("host.docker.internal address (%s) is missing from lo", provision.HostAccessCIDR)
			default:
				summary = "host.docker.internal iptables DNAT rule is missing"
			}
			r := result(c, Warn, summary)
			r.Detail = []string{
				"  container traffic to host.docker.internal will not reach the in-distro agent",
			}
			r.Remedy = "run `skrog restart` to re-apply the address and rule, or check `skrog logs` for warnings."
			return r
		}
		return result(c, OK, fmt.Sprintf(
			"host.docker.internal ready (%s on lo, DNAT rule, skrog-agent/%d)",
			provision.HostAccessIP, ha.AgentVersion))
	}
	return c
}
