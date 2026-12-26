package provision

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wslkit/skrog/internal/wsl"
)

// capWSL records the shell commands applyNetwork runs in the distro.
type capWSL struct {
	execs  []string
	onExec func(args []string)
}

func (c *capWSL) Status(context.Context) (wsl.Status, error)           { return wsl.Status{}, nil }
func (c *capWSL) Import(context.Context, string, string, string) error { return nil }
func (c *capWSL) Export(context.Context, string, string) error         { return nil }
func (c *capWSL) Unregister(context.Context, string) error             { return nil }
func (c *capWSL) Terminate(context.Context, string) error              { return nil }
func (c *capWSL) List(context.Context) ([]wsl.Distro, error)           { return nil, nil }
func (c *capWSL) Exec(_ context.Context, _, _ string, args ...string) (string, error) {
	c.execs = append(c.execs, strings.Join(args, " "))
	if c.onExec != nil {
		c.onExec(args)
	}
	return "", nil
}
func (c *capWSL) Start(context.Context, string, string, ...string) (func(), error) {
	return func() {}, nil
}

func TestProxyEnv(t *testing.T) {
	if env, err := proxyEnv("", ""); err != nil || env != "" {
		t.Errorf("empty proxy = (%q, %v), want empty", env, err)
	}
	if env, err := proxyEnv("   ", "internal.corp"); err != nil || env != "" {
		t.Errorf("whitespace proxy = (%q, %v), want empty", env, err)
	}

	env, err := proxyEnv("http://px:8080", "")
	if err != nil {
		t.Fatalf("proxyEnv default noProxy: %v", err)
	}
	for _, want := range []string{
		"export HTTP_PROXY='http://px:8080'\n",
		"export HTTPS_PROXY='http://px:8080'\n",
		"export http_proxy='http://px:8080'\n",
		"export https_proxy='http://px:8080'\n",
		"export NO_PROXY='localhost,127.0.0.1'\n",
		"export no_proxy='localhost,127.0.0.1'\n",
	} {
		if !strings.Contains(env, want) {
			t.Errorf("proxy env missing %q:\n%s", want, env)
		}
	}

	env, err = proxyEnv("http://px:8080", "internal.corp")
	if err != nil {
		t.Fatalf("proxyEnv with noProxy: %v", err)
	}
	for _, want := range []string{
		"export HTTP_PROXY='http://px:8080'\n",
		"export https_proxy='http://px:8080'\n",
		"export NO_PROXY='localhost,127.0.0.1,internal.corp'\n",
		"export no_proxy='localhost,127.0.0.1,internal.corp'\n",
	} {
		if !strings.Contains(env, want) {
			t.Errorf("proxy env missing %q:\n%s", want, env)
		}
	}
}

func TestProxyEnvQuoting(t *testing.T) {
	cases := []struct {
		name         string
		proxy        string
		noProxy      string
		wantProxyQ   string
		wantNoProxyQ string
	}{
		{
			name:         "dollar expansion",
			proxy:        "http://u:p$SKROG_SENTINEL${HOME}@px:8080",
			noProxy:      "$SKROG_SENTINEL,${HOME}",
			wantProxyQ:   "'http://u:p$SKROG_SENTINEL${HOME}@px:8080'",
			wantNoProxyQ: "'localhost,127.0.0.1,$SKROG_SENTINEL,${HOME}'",
		},
		{
			name:         "backticks",
			proxy:        "http://u:`echo PWNED`@px:8080",
			noProxy:      "`echo PWNED`",
			wantProxyQ:   "'http://u:`echo PWNED`@px:8080'",
			wantNoProxyQ: "'localhost,127.0.0.1,`echo PWNED`'",
		},
		{
			name:         "command substitution",
			proxy:        "http://u:$(echo PWNED)@px:8080",
			noProxy:      "$(echo PWNED)",
			wantProxyQ:   "'http://u:$(echo PWNED)@px:8080'",
			wantNoProxyQ: "'localhost,127.0.0.1,$(echo PWNED)'",
		},
		{
			name:         "backslashes",
			proxy:        `http://u:a\b\"c\'d\ne@px:8080`,
			noProxy:      `a\b\c`,
			wantProxyQ:   `'http://u:a\b\"c\'\''d\ne@px:8080'`,
			wantNoProxyQ: `'localhost,127.0.0.1,a\b\c'`,
		},
		{
			name:         "single and double quotes",
			proxy:        `http://u:a'b''c"d"@px:8080`,
			noProxy:      `a'b"c`,
			wantProxyQ:   `'http://u:a'\''b'\'''\''c"d"@px:8080'`,
			wantNoProxyQ: `'localhost,127.0.0.1,a'\''b"c'`,
		},
		{
			name:         "percent-encoded and spaces",
			proxy:        "http://u:p%24%20%27%40 two@px:8080",
			noProxy:      ".corp, %20host name",
			wantProxyQ:   "'http://u:p%24%20%27%40 two@px:8080'",
			wantNoProxyQ: "'localhost,127.0.0.1,.corp, %20host name'",
		},
		{
			name:         "combined metacharacters",
			proxy:        `http://u:p$SKROG_SENTINEL` + "`id`" + `$(id)\'"%24 s@px:8080`,
			noProxy:      `$SKROG_SENTINEL,` + "`id`" + `,$(id),a\b'c"d %20`,
			wantProxyQ:   `'http://u:p$SKROG_SENTINEL` + "`id`" + `$(id)\'\''"%24 s@px:8080'`,
			wantNoProxyQ: `'localhost,127.0.0.1,$SKROG_SENTINEL,` + "`id`" + `,$(id),a\b'\''c"d %20'`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, err := proxyEnv(tc.proxy, tc.noProxy)
			if err != nil {
				t.Fatalf("proxyEnv: %v", err)
			}
			for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
				want := "export " + k + "=" + tc.wantProxyQ + "\n"
				if !strings.Contains(env, want) {
					t.Errorf("env missing %q:\n%s", want, env)
				}
			}
			for _, k := range []string{"NO_PROXY", "no_proxy"} {
				want := "export " + k + "=" + tc.wantNoProxyQ + "\n"
				if !strings.Contains(env, want) {
					t.Errorf("env missing %q:\n%s", want, env)
				}
			}
		})
	}

	t.Run("sh round-trip", func(t *testing.T) {
		sh, err := exec.LookPath("sh")
		if err != nil {
			t.Skip("no sh")
		}
		dir := t.TempDir()
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env, err := proxyEnv(tc.proxy, tc.noProxy)
				if err != nil {
					t.Fatalf("proxyEnv: %v", err)
				}
				envPath := filepath.Join(dir, "network.env")
				if err := os.WriteFile(envPath, []byte(env), 0o600); err != nil {
					t.Fatal(err)
				}
				// Source the file the same way StartEngine does, then print each
				// exported variable verbatim. Sentinel variables in the shell's
				// environment ensure $VAR expansion would visibly corrupt values.
				cmd := exec.Command(sh, "-c",
					`. "$1" && printf '%s\n' "$HTTP_PROXY" "$HTTPS_PROXY" "$http_proxy" "$https_proxy" "$NO_PROXY" "$no_proxy"`,
					"sh", filepath.ToSlash(envPath))
				cmd.Env = append(os.Environ(),
					"SKROG_SENTINEL=EXPANDED",
					"HOME=/expanded",
				)
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("sh sourcing network.env: %v\noutput:\n%s\nenv:\n%s", err, out, env)
				}
				lines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n"), "\n")
				if len(lines) != 6 {
					t.Fatalf("got %d lines (%q), want 6", len(lines), lines)
				}
				wantNP := "localhost,127.0.0.1," + tc.noProxy
				wants := []struct {
					name string
					want string
				}{
					{"HTTP_PROXY", tc.proxy},
					{"HTTPS_PROXY", tc.proxy},
					{"http_proxy", tc.proxy},
					{"https_proxy", tc.proxy},
					{"NO_PROXY", wantNP},
					{"no_proxy", wantNP},
				}
				for i, w := range wants {
					if lines[i] != w.want {
						t.Errorf("%s = %q, want %q", w.name, lines[i], w.want)
					}
				}
			})
		}
	})
}

func TestProxyEnvRejectsNewlineAndNUL(t *testing.T) {
	bad := []struct {
		name, proxy, noProxy string
	}{
		{"proxy LF", "http://px:8080\nexport EVIL=1", ""},
		{"proxy trailing LF", "http://px:8080\n", ""},
		{"proxy CR", "http://px:8080\r", ""},
		{"proxy NUL", "http://px:8080\x00", ""},
		{"noProxy LF", "http://px:8080", "a\nb"},
		{"noProxy CR", "http://px:8080", "a\rb"},
		{"noProxy NUL", "http://px:8080", "a\x00b"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := proxyEnv(tc.proxy, tc.noProxy); err == nil {
				t.Errorf("proxyEnv(%q, %q) = %q, want error", tc.proxy, tc.noProxy, got)
			}
		})
	}

	// applyNetwork treats an invalid proxy value as empty rather than writing a
	// broken env file or blocking engine start.
	stateDir := t.TempDir()
	var staged []byte
	var sawWrite bool
	w := &capWSL{
		onExec: func(args []string) {
			if len(args) > 0 && args[len(args)-1] == "/etc/skrog/network.env" {
				sawWrite = true
				matches, _ := filepath.Glob(filepath.Join(stateDir, ".distrowrite-*"))
				if len(matches) == 1 {
					staged, _ = os.ReadFile(matches[0])
				}
			}
		},
	}
	p := &Provisioner{WSL: w}
	opts := Options{
		Distro:   "d",
		StateDir: stateDir,
		Network:  NetConfig{Proxy: "http://px:8080\x00bad"},
	}
	if err := p.applyNetwork(context.Background(), opts.withDefaults()); err != nil {
		t.Fatalf("applyNetwork: %v", err)
	}
	if !sawWrite {
		t.Fatal("network.env was not written")
	}
	if len(staged) != 0 {
		t.Errorf("invalid proxy wrote %q to network.env, want empty", staged)
	}
}

func TestApplyNetworkWritesProxyAndCA(t *testing.T) {
	w := &capWSL{}
	p := &Provisioner{WSL: w}
	opts := Options{Distro: "d", StateDir: t.TempDir(), Network: NetConfig{
		Proxy:     "http://px:8080",
		HostCAPEM: []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
	}}
	p.applyNetwork(context.Background(), opts.withDefaults())

	joined := strings.Join(w.execs, "\n")
	if !strings.Contains(joined, "/etc/skrog/network.env") {
		t.Errorf("network.env not written; execs=%v", w.execs)
	}
	if !strings.Contains(joined, hostCABundle) {
		t.Errorf("host CA not written; execs=%v", w.execs)
	}
	if !strings.Contains(joined, "update-ca-certificates") {
		t.Errorf("update-ca-certificates not run; execs=%v", w.execs)
	}
}

func TestApplyNetworkEmptyClearsCA(t *testing.T) {
	w := &capWSL{}
	p := &Provisioner{WSL: w}
	p.applyNetwork(context.Background(), Options{Distro: "d", StateDir: t.TempDir()}.withDefaults())

	joined := strings.Join(w.execs, "\n")
	if !strings.Contains(joined, "/etc/skrog/network.env") {
		t.Errorf("network.env should still be written; execs=%v", w.execs)
	}
	if !strings.Contains(joined, "rm -f "+hostCAGlob) {
		t.Errorf("host CA should be removed when off; execs=%v", w.execs)
	}
}
