package provision

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wslkit/skrog/internal/wsl"
)

func TestHostAccessEnableScriptIsIdempotentAndUsesDNAT(t *testing.T) {
	s := hostAccessEnableScript()
	for _, want := range []string{
		"ip addr show dev lo | grep -Fq '10.255.255.253/32' || ip addr add 10.255.255.253/32 dev lo",
		"iptables -t nat -C PREROUTING -d 10.255.255.253/32 -p tcp",
		"|| iptables -t nat -I PREROUTING 1 -d 10.255.255.253/32 -p tcp",
		"-j DNAT --to-destination " + HostAccessListenAddr,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("enable script missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "REDIRECT") {
		t.Errorf("enable script must use DNAT, not REDIRECT:\n%s", s)
	}
	if strings.Contains(s, "10.255.255.254") {
		t.Errorf("enable script must not touch WSL's 10.255.255.254:\n%s", s)
	}
}

func TestHostAccessDisableScriptRemovesRuleAndAddress(t *testing.T) {
	s := hostAccessDisableScript()
	for _, want := range []string{
		"ss -H -lnt src " + HostAccessListenAddr,
		"iptables -t nat -D PREROUTING -d 10.255.255.253/32 -p tcp",
		"-j DNAT --to-destination " + HostAccessListenAddr,
		"ip addr del 10.255.255.253/32 dev lo",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("disable script missing %q:\n%s", want, s)
		}
	}
	if strings.Index(s, "ss -H -lnt") > strings.Index(s, "iptables -t nat -D") {
		t.Errorf("disable script must check for a listener before removing the rule:\n%s", s)
	}
}

func TestHostAccessDisableScriptRespectsActiveListener(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script execution test requires POSIX sh")
	}
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not on PATH")
	}

	writeShim := func(t *testing.T, dir, name, body string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	cases := []struct {
		name       string
		ssBody     string
		wantRemove bool
	}{
		{
			name:       "another engine listening keeps address and rule",
			ssBody:     `printf 'LISTEN 0 128 10.255.255.253:48321 0.0.0.0:*\n'`,
			wantRemove: false,
		},
		{
			name:       "no listener removes rule and address",
			ssBody:     `exit 0`,
			wantRemove: true,
		},
		{
			name:       "ss failure keeps address and rule",
			ssBody:     `exit 1`,
			wantRemove: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			binDir := t.TempDir()
			logFile := filepath.Join(t.TempDir(), "calls.log")

			writeShim(t, binDir, "pgrep", `exit 1`)
			writeShim(t, binDir, "ss", tc.ssBody)
			// Return non-zero on the second iptables call so the while loop terminates.
			iptablesState := filepath.Join(t.TempDir(), "ipt.once")
			writeShim(t, binDir, "iptables",
				`echo "iptables $*" >> "`+logFile+`"; `+
					`if [ -f "`+iptablesState+`" ]; then exit 1; fi; `+
					`: > "`+iptablesState+`"; exit 0`)
			writeShim(t, binDir, "ip", `echo "ip $*" >> "`+logFile+`"; exit 0`)

			cmd := exec.Command(shPath, "-c", hostAccessDisableScript())
			cmd.Env = []string{"PATH=" + binDir + ":/usr/bin:/bin"}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("disable script failed: %v\n%s", err, out)
			}

			raw, _ := os.ReadFile(logFile)
			calls := string(raw)
			if tc.wantRemove {
				if !strings.Contains(calls, "iptables -t nat -D") || !strings.Contains(calls, "ip addr del 10.255.255.253/32 dev lo") {
					t.Errorf("expected rule and address removal, got calls:\n%s", calls)
				}
			} else if calls != "" {
				t.Errorf("expected rule and address to be kept, but got calls:\n%s", calls)
			}
		})
	}
}

func TestAgentStartCmdFlagsAndRestartOnMismatch(t *testing.T) {
	on := agentStartCmd(true)
	off := agentStartCmd(false)

	wantFlag := "-host-access " + HostAccessListenAddr
	if !strings.Contains(on, "exec skrog-agent -socket "+EngineSocket+" -secret-file "+DistroAgentSecret+" "+wantFlag) {
		t.Errorf("agentStartCmd(true) missing -host-access:\n%s", on)
	}
	if strings.Contains(off, "-host-access") {
		t.Errorf("agentStartCmd(false) unexpectedly passes -host-access:\n%s", off)
	}
	// Both commands inspect /proc/$pid/cmdline and kill a running agent whose
	// flags do not match the desired ones.
	for name, cmd := range map[string]string{"on": on, "off": off} {
		for _, want := range []string{"/proc/$pid/cmdline", "kill $pids", "pkill -9 -x skrog-agent"} {
			if !strings.Contains(cmd, want) {
				t.Errorf("agentStartCmd(%s) missing %q:\n%s", name, want, cmd)
			}
		}
	}
}

func TestParseHostAccessProbe(t *testing.T) {
	got := parseHostAccessProbe("ver=skrog-agent/3\nengine=1\naddr=1\nrule=1\n")
	if got.AgentVersion != 3 || !got.EngineStarted || !got.AddrPresent || !got.RulePresent {
		t.Fatalf("got = %+v, want {3 true true true}", got)
	}

	got = parseHostAccessProbe("ver=skrog-agent/3\nengine=0\naddr=1\nrule=1\n")
	if got.AgentVersion != 3 || got.EngineStarted || !got.AddrPresent || !got.RulePresent {
		t.Fatalf("got = %+v, want {3 false true true}", got)
	}

	got = parseHostAccessProbe("ver=skrog-agent/2\nengine=0\naddr=0\nrule=0\n")
	if got.AgentVersion != 2 || got.EngineStarted || got.AddrPresent || got.RulePresent {
		t.Fatalf("got = %+v, want {2 false false false}", got)
	}

	got = parseHostAccessProbe("ver=\nengine=0\naddr=1\nrule=0\n")
	if got.AgentVersion != 0 || got.EngineStarted || !got.AddrPresent || got.RulePresent {
		t.Fatalf("got = %+v, want {0 false true false}", got)
	}
}

// haFakeWSL models just enough of a distro for host-access StartEngine /
// ReapplyRunning tests: agent version, daemon.json reads/writes, iptables
// errors, the /run startup marker, and recorded Exec/Start commands.
type haFakeWSL struct {
	mu               sync.Mutex
	running          bool
	agentVersion     string
	daemonJSON       string
	hostAccessOK     bool
	hostAccessMarker bool
	probeOut         string

	execs  []string
	starts []string
	events []string
}

func (f *haFakeWSL) Status(context.Context) (wsl.Status, error) {
	return wsl.Status{Installed: true, DefaultVersion: 2}, nil
}
func (f *haFakeWSL) Import(context.Context, string, string, string) error { return nil }
func (f *haFakeWSL) Export(context.Context, string, string) error         { return nil }
func (f *haFakeWSL) Unregister(context.Context, string) error             { return nil }
func (f *haFakeWSL) Terminate(context.Context, string) error {
	f.mu.Lock()
	f.running = false
	f.hostAccessMarker = false
	f.mu.Unlock()
	return nil
}
func (f *haFakeWSL) List(context.Context) ([]wsl.Distro, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	state := "Stopped"
	if f.running {
		state = "Running"
	}
	return []wsl.Distro{{Name: DefaultDistro, State: state, Version: 2}}, nil
}
func (f *haFakeWSL) Start(_ context.Context, _, _ string, args ...string) (func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running = true
	joined := strings.Join(args, " ")
	f.starts = append(f.starts, joined)
	f.events = append(f.events, "start: "+joined)
	if strings.Contains(joined, ": > "+distroHostAccessMarker) {
		f.hostAccessMarker = true
	} else if strings.Contains(joined, "rm -f "+distroHostAccessMarker) {
		f.hostAccessMarker = false
	}
	return func() {}, nil
}
func (f *haFakeWSL) Exec(_ context.Context, _, _ string, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	joined := strings.Join(args, " ")
	f.execs = append(f.execs, joined)
	f.events = append(f.events, "exec: "+joined)

	if len(args) >= 3 && args[0] == "sh" {
		cmd := args[2]
		switch {
		case strings.Contains(cmd, "_ping"):
			if f.running {
				return "HTTP/1.1 200 OK\r\n\r\nOK", nil
			}
			return "", nil
		case strings.Contains(cmd, "addr=1"):
			return f.probeOut, nil
		case strings.Contains(cmd, "skrog-agent -version"):
			if strings.Contains(cmd, distroHostAccessMarker) && f.hostAccessMarker {
				return f.agentVersion + "\nhost-access-engine=1\n", nil
			}
			return f.agentVersion, nil
		case strings.Contains(cmd, "agent-secret"):
			return "0123456789abcdef", nil
		case strings.Contains(cmd, "10.255.255.253/32"):
			if !f.hostAccessOK {
				return "iptables: permission denied", errors.New("exit 1")
			}
			return "", nil
		case strings.HasPrefix(cmd, "cat /etc/docker/daemon.json"):
			return f.daemonJSON, nil
		case strings.Contains(cmd, "dockerd --validate"):
			return "configuration OK", nil
		case strings.Contains(cmd, "base64 -d > /etc/docker/daemon.json"):
			rest := cmd[strings.Index(cmd, "printf %s ")+len("printf %s "):]
			b64 := strings.Fields(rest)[0]
			raw, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				return "", err
			}
			if !strings.Contains(cmd, ".candidate") {
				f.daemonJSON = string(raw)
			}
			return "", nil
		}
	}
	return "", nil
}

func TestStartEngineHostAccessLifecycle(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("on with agent v3 enables address, rule, host-gateway-ips and flag", func(t *testing.T) {
		w := &haFakeWSL{agentVersion: "skrog-agent/3", hostAccessOK: true}
		p := &Provisioner{WSL: w, Logger: quiet}
		dir := t.TempDir()

		err := p.StartEngine(context.Background(), Options{
			StateDir:     dir,
			StartTimeout: 5 * time.Second,
			HostAccess:   true,
		})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		if !p.HostAccessActive() || !HostAccessActiveFile(dir) {
			t.Fatalf("HostAccessActive = %v, file = %v; want true, true", p.HostAccessActive(), HostAccessActiveFile(dir))
		}
		if !strings.Contains(w.daemonJSON, `"host-gateway-ips"`) || !strings.Contains(w.daemonJSON, HostAccessIP) {
			t.Errorf("daemon.json missing host-gateway-ips: %s", w.daemonJSON)
		}
		foundAdd := false
		for _, e := range w.execs {
			if strings.Contains(e, "ip addr add 10.255.255.253/32 dev lo") && strings.Contains(e, "-j DNAT --to-destination "+HostAccessListenAddr) {
				foundAdd = true
			}
		}
		if !foundAdd {
			t.Errorf("enable script did not run; execs = %q", w.execs)
		}
		foundAgent := false
		for _, s := range w.starts {
			if strings.Contains(s, "exec skrog-agent") && strings.Contains(s, "-host-access "+HostAccessListenAddr) {
				foundAgent = true
			}
		}
		if !foundAgent {
			t.Errorf("skrog-agent was not started with -host-access; starts = %q", w.starts)
		}
		if !w.hostAccessMarker {
			t.Errorf("StartEngine(on) did not write %s before launching dockerd", distroHostAccessMarker)
		}

		// StopEngine clears active state and marker file.
		if err := p.StopEngine(context.Background(), Options{StateDir: dir}); err != nil {
			t.Fatalf("StopEngine: %v", err)
		}
		if p.HostAccessActive() || HostAccessActiveFile(dir) {
			t.Errorf("after StopEngine: active=%v file=%v, want false", p.HostAccessActive(), HostAccessActiveFile(dir))
		}

		// Restart with HostAccess off removes rule, address, host-gateway-ips, and flag.
		w.execs = nil
		w.starts = nil
		w.events = nil
		if err := p.StartEngine(context.Background(), Options{
			StateDir:     dir,
			StartTimeout: 5 * time.Second,
			HostAccess:   false,
		}); err != nil {
			t.Fatalf("StartEngine(off): %v", err)
		}
		if p.HostAccessActive() || HostAccessActiveFile(dir) {
			t.Errorf("with HostAccess off: active=%v file=%v, want false", p.HostAccessActive(), HostAccessActiveFile(dir))
		}
		if w.hostAccessMarker {
			t.Errorf("StartEngine(off) left %s set", distroHostAccessMarker)
		}
		if strings.Contains(w.daemonJSON, "host-gateway-ips") {
			t.Errorf("daemon.json still has host-gateway-ips after switching off: %s", w.daemonJSON)
		}
		agentIdx, delIdx := -1, -1
		for i, ev := range w.events {
			if strings.HasPrefix(ev, "start: ") && strings.Contains(ev, "exec skrog-agent") && !strings.Contains(ev, "-host-access") {
				agentIdx = i
			}
			if strings.HasPrefix(ev, "exec: ") && strings.Contains(ev, "iptables -t nat -D") && strings.Contains(ev, "ip addr del 10.255.255.253/32 dev lo") {
				delIdx = i
			}
		}
		if agentIdx < 0 || delIdx < 0 || agentIdx > delIdx {
			t.Errorf("want agent restarted without -host-access before disable script (agent=%d, disable=%d); events = %q", agentIdx, delIdx, w.events)
		}
		for _, s := range w.starts {
			if strings.Contains(s, "-host-access") {
				t.Errorf("skrog-agent started with -host-access while feature is off: %s", s)
			}
		}
	})

	t.Run("on with agent v2 stays off cleanly", func(t *testing.T) {
		w := &haFakeWSL{agentVersion: "skrog-agent/2", hostAccessOK: true}
		p := &Provisioner{WSL: w, Logger: quiet}
		dir := t.TempDir()

		if err := p.StartEngine(context.Background(), Options{
			StateDir:     dir,
			StartTimeout: 5 * time.Second,
			HostAccess:   true,
		}); err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		if p.HostAccessActive() || HostAccessActiveFile(dir) {
			t.Errorf("v2 agent should not activate host-access")
		}
		if strings.Contains(w.daemonJSON, "host-gateway-ips") {
			t.Errorf("v2 agent must not set host-gateway-ips: %s", w.daemonJSON)
		}
		for _, s := range w.starts {
			if strings.Contains(s, "-host-access") {
				t.Errorf("v2 agent must not receive -host-access: %s", s)
			}
		}
	})

	t.Run("network setup failure is a warning, never fatal", func(t *testing.T) {
		w := &haFakeWSL{agentVersion: "skrog-agent/3", hostAccessOK: false}
		p := &Provisioner{WSL: w, Logger: quiet}
		dir := t.TempDir()

		if err := p.StartEngine(context.Background(), Options{
			StateDir:     dir,
			StartTimeout: 5 * time.Second,
			HostAccess:   true,
		}); err != nil {
			t.Fatalf("host-access failure must not fail StartEngine: %v", err)
		}
		if p.HostAccessActive() {
			t.Errorf("HostAccessActive = true despite setup failure")
		}
		if strings.Contains(w.daemonJSON, "host-gateway-ips") {
			t.Errorf("daemon.json should not set host-gateway-ips when setup failed: %s", w.daemonJSON)
		}
	})

	t.Run("ReapplyRunning enables host-access when adopted engine was started with it", func(t *testing.T) {
		w := &haFakeWSL{running: true, agentVersion: "skrog-agent/3", hostAccessOK: true, hostAccessMarker: true}
		p := &Provisioner{WSL: w, Logger: quiet}
		dir := t.TempDir()

		if err := p.ReapplyRunning(context.Background(), Options{
			StateDir:   dir,
			HostAccess: true,
		}); err != nil {
			t.Fatalf("ReapplyRunning: %v", err)
		}
		if !p.HostAccessActive() || !HostAccessActiveFile(dir) {
			t.Errorf("ReapplyRunning did not activate host-access")
		}
		foundFlag := false
		for _, s := range w.starts {
			if strings.Contains(s, "-host-access "+HostAccessListenAddr) {
				foundFlag = true
			}
		}
		if !foundFlag {
			t.Errorf("ReapplyRunning did not start/restart agent with -host-access: %q", w.starts)
		}
	})

	t.Run("ReapplyRunning stays off when adopted engine was started without host-access", func(t *testing.T) {
		w := &haFakeWSL{running: true, agentVersion: "skrog-agent/3", hostAccessOK: true, hostAccessMarker: false}
		p := &Provisioner{WSL: w, Logger: quiet}
		dir := t.TempDir()

		if err := p.ReapplyRunning(context.Background(), Options{
			StateDir:   dir,
			HostAccess: true,
		}); err != nil {
			t.Fatalf("ReapplyRunning: %v", err)
		}
		if p.HostAccessActive() || HostAccessActiveFile(dir) {
			t.Errorf("ReapplyRunning activated host-access without startup marker: active=%v file=%v",
				p.HostAccessActive(), HostAccessActiveFile(dir))
		}
		for _, e := range w.execs {
			if strings.Contains(e, "ip addr add 10.255.255.253/32 dev lo") {
				t.Errorf("ReapplyRunning ran enable script without startup marker: %s", e)
			}
		}
		for _, s := range w.starts {
			if strings.Contains(s, "-host-access") {
				t.Errorf("ReapplyRunning started agent with -host-access without startup marker: %s", s)
			}
		}
		agentIdx, delIdx := -1, -1
		for i, ev := range w.events {
			if strings.HasPrefix(ev, "start: ") && strings.Contains(ev, "exec skrog-agent") {
				agentIdx = i
			}
			if strings.HasPrefix(ev, "exec: ") && strings.Contains(ev, "iptables -t nat -D") {
				delIdx = i
			}
		}
		if agentIdx < 0 || delIdx < 0 || agentIdx > delIdx {
			t.Errorf("want agent restarted without -host-access before disable script (agent=%d, disable=%d); events = %q",
				agentIdx, delIdx, w.events)
		}
	})

	t.Run("ProbeHostAccess parses distro output", func(t *testing.T) {
		w := &haFakeWSL{probeOut: "ver=skrog-agent/3\nengine=1\naddr=1\nrule=0\n"}
		p := &Provisioner{WSL: w, Logger: quiet}
		got, err := p.ProbeHostAccess(context.Background(), Options{})
		if err != nil {
			t.Fatalf("ProbeHostAccess: %v", err)
		}
		if got.AgentVersion != 3 || !got.EngineStarted || !got.AddrPresent || got.RulePresent {
			t.Errorf("ProbeHostAccess = %+v, want {3 true true false}", got)
		}
	})
}
