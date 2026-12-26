package doctor

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckHostAccess(t *testing.T) {
	c := checkHostAccess()

	t.Run("not installed skips", func(t *testing.T) {
		r := c.Run(Facts{})
		if r.Status != Skip {
			t.Fatalf("status = %v, want Skip (%s)", r.Status, r.Summary)
		}
	})

	t.Run("feature off skips", func(t *testing.T) {
		r := c.Run(Facts{HostAccess: HostAccessInfo{EngineInstalled: true, ConfigEnabled: false}})
		if r.Status != Skip || !strings.Contains(r.Summary, "off") {
			t.Fatalf("got %v %q, want Skip mentioning off", r.Status, r.Summary)
		}
	})

	t.Run("engine down skips", func(t *testing.T) {
		r := c.Run(Facts{HostAccess: HostAccessInfo{EngineInstalled: true, ConfigEnabled: true, Probed: false}})
		if r.Status != Skip {
			t.Fatalf("status = %v, want Skip (%s)", r.Status, r.Summary)
		}
	})

	t.Run("probe error warns", func(t *testing.T) {
		r := c.Run(Facts{HostAccess: HostAccessInfo{
			EngineInstalled: true, ConfigEnabled: true, Probed: true, ProbeErr: errors.New("wsl exec failed"),
		}})
		if r.Status != Warn {
			t.Fatalf("status = %v, want Warn (%s)", r.Status, r.Summary)
		}
	})

	t.Run("agent too old warns and suggests engine upgrade", func(t *testing.T) {
		for _, ver := range []int{0, 1, 2} {
			r := c.Run(Facts{HostAccess: HostAccessInfo{
				EngineInstalled: true, ConfigEnabled: true, Probed: true, AgentVersion: ver,
			}})
			if r.Status != Warn {
				t.Fatalf("ver %d: status = %v, want Warn (%s)", ver, r.Status, r.Summary)
			}
			if !strings.Contains(r.Remedy, "skrog engine upgrade") {
				t.Errorf("ver %d: remedy missing engine upgrade: %q", ver, r.Remedy)
			}
		}
	})

	t.Run("engine started without host-access warns and suggests restart", func(t *testing.T) {
		for _, sharedPresent := range []bool{false, true} {
			r := c.Run(Facts{HostAccess: HostAccessInfo{
				EngineInstalled: true,
				ConfigEnabled:   true,
				Probed:          true,
				AgentVersion:    3,
				EngineStarted:   false,
				AddrPresent:     sharedPresent,
				RulePresent:     sharedPresent,
			}})
			if r.Status != Warn {
				t.Fatalf("shared=%v: status = %v, want Warn (%s)", sharedPresent, r.Status, r.Summary)
			}
			if !strings.Contains(r.Remedy, "skrog restart") {
				t.Errorf("shared=%v: remedy = %q, want skrog restart", sharedPresent, r.Remedy)
			}
		}
	})

	t.Run("missing address or rule warns", func(t *testing.T) {
		cases := []struct {
			name string
			addr bool
			rule bool
			want string
		}{
			{"both missing", false, false, "address (10.255.255.253/32) and iptables DNAT rule are missing"},
			{"addr missing", false, true, "address (10.255.255.253/32) is missing"},
			{"rule missing", true, false, "iptables DNAT rule is missing"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := c.Run(Facts{HostAccess: HostAccessInfo{
					EngineInstalled: true,
					ConfigEnabled:   true,
					Probed:          true,
					AgentVersion:    3,
					EngineStarted:   true,
					AddrPresent:     tc.addr,
					RulePresent:     tc.rule,
				}})
				if r.Status != Warn {
					t.Fatalf("status = %v, want Warn (%s)", r.Status, r.Summary)
				}
				if !strings.Contains(r.Summary, tc.want) {
					t.Errorf("summary = %q, want %q", r.Summary, tc.want)
				}
				if !strings.Contains(r.Remedy, "skrog restart") {
					t.Errorf("remedy = %q, want skrog restart", r.Remedy)
				}
				if !strings.Contains(r.Remedy, "`skrog logs`") || strings.Contains(r.Remedy, "--supervisor") {
					t.Errorf("remedy = %q, want `skrog logs` without --supervisor", r.Remedy)
				}
			})
		}
	})

	t.Run("ready is OK", func(t *testing.T) {
		r := c.Run(Facts{HostAccess: HostAccessInfo{
			EngineInstalled: true,
			ConfigEnabled:   true,
			Probed:          true,
			AgentVersion:    3,
			EngineStarted:   true,
			AddrPresent:     true,
			RulePresent:     true,
		}})
		if r.Status != OK {
			t.Fatalf("status = %v, want OK (%s)", r.Status, r.Summary)
		}
	})
}

func TestCheckHostAccessIsRegistered(t *testing.T) {
	for _, c := range Registry() {
		if c.Name == "host-access" {
			return
		}
	}
	t.Fatal("checkHostAccess is not in Registry(), so `skrog doctor` never runs it")
}
