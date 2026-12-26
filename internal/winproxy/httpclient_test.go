package winproxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wslkit/skrog/internal/config"
	"github.com/wslkit/skrog/internal/redact"
)

func mustReq(t *testing.T, rawURL string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("NewRequest(%q): %v", rawURL, err)
	}
	return req
}

func mapEnv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func fixedConfig(c config.Config) func() (config.Config, error) {
	return func() (config.Config, error) { return c, nil }
}

func fixedEnvProxy(raw string) func(*http.Request) (*url.URL, error) {
	if raw == "" {
		return func(*http.Request) (*url.URL, error) { return nil, nil }
	}
	u, err := url.Parse(raw)
	if err != nil {
		panic(err)
	}
	return func(*http.Request) (*url.URL, error) { return u, nil }
}

func TestDownloadProxyPrecedence(t *testing.T) {
	winProxy := func(_ context.Context, _ string) (Resolved, error) {
		return Resolved{Proxy: "http://win.corp:8080", Source: "manual"}, nil
	}
	mustNotAskWin := func(_ context.Context, target string) (Resolved, error) {
		t.Errorf("Windows resolver must not be called for %s", target)
		return Resolved{}, nil
	}
	mustNotAskEnv := func(req *http.Request) (*url.URL, error) {
		t.Errorf("proxyFromEnv must not be called for %s", req.URL)
		return nil, nil
	}

	cases := []struct {
		name    string
		url     string
		env     map[string]string
		envFn   func(*http.Request) (*url.URL, error)
		cfg     config.Config
		win     func(context.Context, string) (Resolved, error)
		want    string // empty means direct (nil)
		wantErr bool
	}{
		{
			name:  "HTTPS_PROXY beats config and Windows",
			url:   "https://github.com/wslkit/skrog",
			env:   map[string]string{"HTTPS_PROXY": "http://env.corp:8080"},
			envFn: fixedEnvProxy("http://env.corp:8080"),
			cfg:   config.Config{Proxy: "http://cfg.corp:8080"},
			win:   mustNotAskWin,
			want:  "http://env.corp:8080",
		},
		{
			name:  "HTTP_PROXY beats config and Windows for http",
			url:   "http://example.com/file",
			env:   map[string]string{"HTTP_PROXY": "http://env.corp:8080"},
			envFn: fixedEnvProxy("http://env.corp:8080"),
			cfg:   config.Config{Proxy: "http://cfg.corp:8080"},
			win:   mustNotAskWin,
			want:  "http://env.corp:8080",
		},
		{
			name:  "lowercase https_proxy honored when uppercase unset",
			url:   "https://github.com/wslkit/skrog",
			env:   map[string]string{"https_proxy": "http://lower.corp:8080"},
			envFn: fixedEnvProxy("http://lower.corp:8080"),
			win:   mustNotAskWin,
			want:  "http://lower.corp:8080",
		},
		{
			name:  "bare host:port in env passes validation and delegates to proxyFromEnv",
			url:   "https://github.com/wslkit/skrog",
			env:   map[string]string{"HTTPS_PROXY": "env.corp:3128"},
			envFn: fixedEnvProxy("http://env.corp:3128"),
			win:   mustNotAskWin,
			want:  "http://env.corp:3128",
		},
		{
			name:  "env NO_PROXY bypasses without falling through to config or Windows",
			url:   "https://internal.corp/file",
			env:   map[string]string{"HTTPS_PROXY": "http://env.corp:8080", "NO_PROXY": "internal.corp"},
			envFn: fixedEnvProxy(""),
			cfg:   config.Config{Proxy: "http://cfg.corp:8080"},
			win:   mustNotAskWin,
			want:  "",
		},
		{
			name:  "HTTP_PROXY does not apply to https and falls through to config",
			url:   "https://github.com/wslkit/skrog",
			env:   map[string]string{"HTTP_PROXY": "http://env.corp:8080"},
			envFn: mustNotAskEnv,
			cfg:   config.Config{Proxy: "http://cfg.corp:8080"},
			win:   mustNotAskWin,
			want:  "http://cfg.corp:8080",
		},
		{
			name:  "HTTP_PROXY does not apply to https and falls through to Windows when config unset",
			url:   "https://github.com/wslkit/skrog",
			env:   map[string]string{"HTTP_PROXY": "http://env.corp:8080"},
			envFn: mustNotAskEnv,
			win:   winProxy,
			want:  "http://win.corp:8080",
		},
		{
			name:  "NO_PROXY alone without matching proxy var falls through to config",
			url:   "https://github.com/wslkit/skrog",
			env:   map[string]string{"NO_PROXY": "*"},
			envFn: mustNotAskEnv,
			cfg:   config.Config{Proxy: "http://cfg.corp:8080"},
			win:   mustNotAskWin,
			want:  "http://cfg.corp:8080",
		},
		{
			name:  "explicit network.proxy beats Windows",
			url:   "https://github.com/wslkit/skrog",
			envFn: mustNotAskEnv,
			cfg:   config.Config{Proxy: "http://cfg.corp:8080"},
			win:   mustNotAskWin,
			want:  "http://cfg.corp:8080",
		},
		{
			name:  "explicit network.proxy with matching network.no-proxy goes direct without consulting Windows",
			url:   "https://internal.corp/file",
			envFn: mustNotAskEnv,
			cfg:   config.Config{Proxy: "http://cfg.corp:8080", NoProxy: "internal.corp"},
			win:   mustNotAskWin,
			want:  "",
		},
		{
			name:  "unset network.proxy uses Windows proxy",
			url:   "https://github.com/wslkit/skrog",
			envFn: mustNotAskEnv,
			win:   winProxy,
			want:  "http://win.corp:8080",
		},
		{
			name:  "network.proxy system uses Windows proxy",
			url:   "https://github.com/wslkit/skrog",
			envFn: mustNotAskEnv,
			cfg:   config.Config{Proxy: config.ProxySystem},
			win:   winProxy,
			want:  "http://win.corp:8080",
		},
		{
			name:  "network.proxy SYSTEM (case-insensitive) uses Windows proxy",
			url:   "https://github.com/wslkit/skrog",
			envFn: mustNotAskEnv,
			cfg:   config.Config{Proxy: "SYSTEM"},
			win:   winProxy,
			want:  "http://win.corp:8080",
		},
		{
			name:    "proxyFromEnv error is propagated",
			url:     "http://example.com/file",
			env:     map[string]string{"HTTP_PROXY": "http://env.corp:8080"},
			envFn:   func(*http.Request) (*url.URL, error) { return nil, errors.New("cgi refused") },
			win:     mustNotAskWin,
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newDownloadProxy(proxyDeps{
				getenv:         mapEnv(tc.env),
				proxyFromEnv:   tc.envFn,
				loadConfig:     fixedConfig(tc.cfg),
				resolveWindows: tc.win,
				logger:         slog.New(slog.DiscardHandler),
			})
			got, err := p.proxyForRequest(mustReq(t, tc.url))
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			gotStr := ""
			if got != nil {
				gotStr = got.String()
			}
			if gotStr != tc.want {
				t.Errorf("proxy = %q, want %q", gotStr, tc.want)
			}
		})
	}
}

// TestDownloadProxyEnvHelper runs in a child process so real
// http.ProxyFromEnvironment reads fresh environment variables once per case.
func TestDownloadProxyEnvHelper(t *testing.T) {
	mode := os.Getenv("GO_WINPROXY_ENV_HELPER")
	if mode == "" {
		return
	}
	p := newDownloadProxy(proxyDeps{
		loadConfig: fixedConfig(config.Config{Proxy: "http://cfg.corp:8080"}),
		resolveWindows: func(_ context.Context, target string) (Resolved, error) {
			t.Fatalf("Windows resolver must not be called for %s", target)
			return Resolved{}, nil
		},
		logger: slog.New(slog.DiscardHandler),
	})
	switch mode {
	case "idna":
		// NO_PROXY=münchen.de must match punycode xn--mnchen-3ya.de via
		// http.ProxyFromEnvironment without falling through to network.proxy.
		if got, err := p.proxyForRequest(mustReq(t, "https://xn--mnchen-3ya.de/file")); err != nil || got != nil {
			t.Fatalf("IDNA bypassed host got (%v, %v), want (nil, nil)", got, err)
		}
		got, err := p.proxyForRequest(mustReq(t, "https://github.com/file"))
		if err != nil || got == nil || got.String() != "http://env.corp:8080" {
			t.Fatalf("non-bypassed host got (%v, %v), want http://env.corp:8080", got, err)
		}
	case "cgi":
		if _, err := p.proxyForRequest(mustReq(t, "http://example.com/file")); err == nil {
			t.Fatal("expected CGI error for HTTP_PROXY")
		}
		got, err := p.proxyForRequest(mustReq(t, "https://example.com/file"))
		if err != nil || got == nil || got.String() != "http://cfg.corp:8080" {
			t.Fatalf("https without HTTPS_PROXY got (%v, %v), want http://cfg.corp:8080", got, err)
		}
	case "bare":
		got, err := p.proxyForRequest(mustReq(t, "https://github.com/file"))
		if err != nil || got == nil || got.String() != "http://env.corp:3128" {
			t.Fatalf("bare host:port got (%v, %v), want http://env.corp:3128", got, err)
		}
	default:
		t.Fatalf("unknown helper mode %q", mode)
	}
}

func TestDownloadProxyUsesHTTPProxyFromEnvironment(t *testing.T) {
	baseEnv := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "REQUEST_METHOD":
			continue
		}
		baseEnv = append(baseEnv, kv)
	}

	cases := []struct {
		name string
		mode string
		env  []string
	}{
		{
			name: "IDNA NO_PROXY via http.ProxyFromEnvironment",
			mode: "idna",
			env:  []string{"HTTPS_PROXY=http://env.corp:8080", "NO_PROXY=münchen.de"},
		},
		{
			name: "CGI refuses HTTP_PROXY via http.ProxyFromEnvironment",
			mode: "cgi",
			env:  []string{"HTTP_PROXY=http://env.corp:8080", "REQUEST_METHOD=GET"},
		},
		{
			name: "bare host:port via http.ProxyFromEnvironment",
			mode: "bare",
			env:  []string{"HTTPS_PROXY=env.corp:3128"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestDownloadProxyEnvHelper$")
			cmd.Env = append(append([]string{}, baseEnv...), "GO_WINPROXY_ENV_HELPER="+tc.mode)
			cmd.Env = append(cmd.Env, tc.env...)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("helper %s failed: %v\n%s", tc.mode, err, out)
			}
		})
	}
}

func TestDownloadProxyNoProxy(t *testing.T) {
	cases := []struct {
		name    string
		noProxy string
		url     string
		direct  bool
	}{
		{"localhost always bypassed", "", "https://localhost/x", true},
		{"localhost with port always bypassed", "", "http://localhost:8080/x", true},
		{"127.0.0.1 always bypassed", "", "http://127.0.0.1:9999/x", true},
		{"127.x always bypassed", "", "http://127.10.20.30/x", true},
		{"ipv6 loopback always bypassed", "", "http://[::1]:8080/x", true},
		{"wildcard bypasses all", "*", "https://github.com/x", true},
		{"exact domain matches itself", "corp.example", "https://corp.example/x", true},
		{"exact domain matches subdomain", "corp.example", "https://git.corp.example/x", true},
		{"exact domain does not match suffix", "corp.example", "https://notcorp.example/x", false},
		{"leading dot matches subdomain", ".corp.example", "https://git.corp.example/x", true},
		{"leading dot does not match bare domain", ".corp.example", "https://corp.example/x", false},
		{"star dot matches subdomain", "*.corp.example", "https://git.corp.example/x", true},
		{"star dot does not match bare domain", "*.corp.example", "https://corp.example/x", false},
		{"domain with default https port matches", "corp.example:443", "https://corp.example/x", true},
		{"domain with port does not match other port", "corp.example:443", "https://corp.example:8443/x", false},
		{"CIDR matches IP in range", "10.0.0.0/8", "https://10.1.2.3/x", true},
		{"CIDR does not match IP outside range", "10.0.0.0/8", "https://192.168.1.1/x", false},
		{"exact IP matches", "192.168.1.5", "http://192.168.1.5/x", true},
		{"IP with port matches", "192.168.1.5:8080", "http://192.168.1.5:8080/x", true},
		{"IP with port misses other port", "192.168.1.5:8080", "http://192.168.1.5:9090/x", false},
		{"IPv6 matches", "2001:db8::1", "https://[2001:db8::1]/x", true},
		{"IPv6 with port matches", "[2001:db8::1]:443", "https://[2001:db8::1]/x", true},
		{"comma separated list with spaces", "a.example, .corp.example , 10.0.0.0/8", "https://s.corp.example/x", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newDownloadProxy(proxyDeps{
				getenv:     mapEnv(nil),
				loadConfig: fixedConfig(config.Config{Proxy: "http://proxy.corp:8080", NoProxy: tc.noProxy}),
				logger:     slog.New(slog.DiscardHandler),
			})
			got, err := p.proxyForRequest(mustReq(t, tc.url))
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			isDirect := got == nil
			if isDirect != tc.direct {
				t.Errorf("noProxy=%q url=%q: proxy=%v (direct=%v), want direct=%v",
					tc.noProxy, tc.url, got, isDirect, tc.direct)
			}
		})
	}

	t.Run("Windows bypass list is respected", func(t *testing.T) {
		p := newDownloadProxy(proxyDeps{
			getenv:     mapEnv(nil),
			loadConfig: fixedConfig(config.Config{Proxy: config.ProxySystem}),
			resolveWindows: func(context.Context, string) (Resolved, error) {
				return Resolved{Proxy: "http://win.corp:8080", NoProxy: ".internal.corp,10.0.0.0/8", Source: "manual"}, nil
			},
			logger: slog.New(slog.DiscardHandler),
		})
		if got, err := p.proxyForRequest(mustReq(t, "https://git.internal.corp/x")); err != nil || got != nil {
			t.Errorf("bypassed host got (%v, %v), want (nil, nil)", got, err)
		}
		if got, err := p.proxyForRequest(mustReq(t, "https://github.com/x")); err != nil || got == nil || got.String() != "http://win.corp:8080" {
			t.Errorf("non-bypassed host got (%v, %v), want http://win.corp:8080", got, err)
		}
	})

	t.Run("network.no-proxy bypasses before consulting Windows", func(t *testing.T) {
		called := false
		p := newDownloadProxy(proxyDeps{
			getenv:     mapEnv(nil),
			loadConfig: fixedConfig(config.Config{Proxy: config.ProxySystem, NoProxy: "internal.corp"}),
			resolveWindows: func(context.Context, string) (Resolved, error) {
				called = true
				return Resolved{Proxy: "http://win.corp:8080"}, nil
			},
			logger: slog.New(slog.DiscardHandler),
		})
		if got, err := p.proxyForRequest(mustReq(t, "https://internal.corp/x")); err != nil || got != nil {
			t.Fatalf("got (%v, %v), want (nil, nil)", got, err)
		}
		if called {
			t.Error("Windows resolver should not be called for a host in network.no-proxy")
		}
	})
}

func TestDownloadProxyPerURLResolutionAndCaching(t *testing.T) {
	var calls atomic.Int32
	var seenTargets []string

	p := newDownloadProxy(proxyDeps{
		getenv:     mapEnv(nil),
		loadConfig: fixedConfig(config.Config{}),
		resolveWindows: func(_ context.Context, target string) (Resolved, error) {
			calls.Add(1)
			seenTargets = append(seenTargets, target)
			u, _ := url.Parse(target)
			switch u.Hostname() {
			case "github.com":
				if u.Scheme == "http" {
					return Resolved{Proxy: "http://http-pac.corp:8080", Source: "setup script"}, nil
				}
				return Resolved{Proxy: "http://github-pac.corp:3128", Source: "setup script"}, nil
			case "download.docker.com":
				return Resolved{Proxy: "http://docker-pac.corp:8080", Source: "setup script"}, nil
			case "intranet.corp":
				return Resolved{Source: "setup script (DIRECT)"}, nil
			default:
				return Resolved{}, errors.New("unexpected host")
			}
		},
		logger: slog.New(slog.DiscardHandler),
	})

	// First request to github.com resolves with the actual target URL.
	got, err := p.proxyForRequest(mustReq(t, "https://github.com/wslkit/skrog/releases/download/v1/a.zip"))
	if err != nil || got == nil || got.String() != "http://github-pac.corp:3128" {
		t.Fatalf("github #1: got (%v, %v)", got, err)
	}
	// Second request to a different path on github.com must hit the per-host cache.
	got, err = p.proxyForRequest(mustReq(t, "https://github.com/wslkit/skrog/releases/download/v1/SHA256SUMS"))
	if err != nil || got == nil || got.String() != "http://github-pac.corp:3128" {
		t.Fatalf("github #2: got (%v, %v)", got, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 resolver call for github.com, got %d", calls.Load())
	}
	if seenTargets[0] != "https://github.com/wslkit/skrog/releases/download/v1/a.zip" {
		t.Errorf("resolver did not receive actual target URL: %q", seenTargets[0])
	}

	// Different host resolves separately and gets its own PAC answer.
	got, err = p.proxyForRequest(mustReq(t, "https://download.docker.com/win/static/stable/x86_64/docker.zip"))
	if err != nil || got == nil || got.String() != "http://docker-pac.corp:8080" {
		t.Fatalf("docker.com: got (%v, %v)", got, err)
	}
	// PAC DIRECT returns nil without error.
	got, err = p.proxyForRequest(mustReq(t, "https://intranet.corp/file"))
	if err != nil || got != nil {
		t.Fatalf("intranet.corp: got (%v, %v), want (nil, nil)", got, err)
	}
	// Different scheme on same host resolves separately.
	got, err = p.proxyForRequest(mustReq(t, "http://github.com/plain"))
	if err != nil || got == nil || got.String() != "http://http-pac.corp:8080" {
		t.Fatalf("http github: got (%v, %v)", got, err)
	}
	if calls.Load() != 4 {
		t.Fatalf("total resolver calls = %d, want 4", calls.Load())
	}
}

func TestDownloadProxyBoundedByRequestContext(t *testing.T) {
	var calls atomic.Int32
	p := newDownloadProxy(proxyDeps{
		getenv:     mapEnv(nil),
		loadConfig: fixedConfig(config.Config{}),
		resolveWindows: func(ctx context.Context, _ string) (Resolved, error) {
			if calls.Add(1) == 1 {
				// Simulate a slow PAC lookup that only finishes when ctx expires.
				<-ctx.Done()
				return Resolved{}, ctx.Err()
			}
			return Resolved{Proxy: "http://pac.corp:3128", Source: "setup script"}, nil
		},
		resolveTimeout: 5 * time.Second,
		logger:         slog.New(slog.DiscardHandler),
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://github.com/a", nil)
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	got, err := p.proxyForRequest(req)
	elapsed := time.Since(start)
	if err != nil || got != nil {
		t.Fatalf("timed-out lookup got (%v, %v), want (nil, nil)", got, err)
	}
	if elapsed > time.Second {
		t.Fatalf("lookup was not bounded by request context: took %v", elapsed)
	}

	// A cancelled lookup must not poison the cache for a later request with a live context.
	got, err = p.proxyForRequest(mustReq(t, "https://github.com/b"))
	if err != nil || got == nil || got.String() != "http://pac.corp:3128" {
		t.Fatalf("subsequent request got (%v, %v), want http://pac.corp:3128", got, err)
	}
	if calls.Load() != 2 {
		t.Errorf("calls = %d, want 2", calls.Load())
	}
}

func TestDownloadProxyFallbackToDirect(t *testing.T) {
	var logBuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	var calls atomic.Int32
	p := newDownloadProxy(proxyDeps{
		getenv:     mapEnv(nil),
		loadConfig: fixedConfig(config.Config{Proxy: config.ProxySystem}),
		resolveWindows: func(context.Context, string) (Resolved, error) {
			calls.Add(1)
			return Resolved{}, errors.New("the setup script could not be downloaded")
		},
		logger: log,
	})

	got, err := p.proxyForRequest(mustReq(t, "https://github.com/a"))
	if err != nil || got != nil {
		t.Fatalf("got (%v, %v), want (nil, nil) direct fallback", got, err)
	}
	if !strings.Contains(logBuf.String(), "level=WARN") || !strings.Contains(logBuf.String(), "connecting directly") {
		t.Errorf("expected WARN log on resolution failure, got: %s", logBuf.String())
	}

	// Second request to the same host reuses the cached failure instead of re-blocking.
	got, err = p.proxyForRequest(mustReq(t, "https://github.com/b"))
	if err != nil || got != nil {
		t.Fatalf("second request got (%v, %v), want (nil, nil)", got, err)
	}
	if calls.Load() != 1 {
		t.Errorf("failed lookup should be cached per host: calls = %d, want 1", calls.Load())
	}
}

func TestDownloadProxyWindowsPerSchemeStaticProxy(t *testing.T) {
	origRead := readSettings
	t.Cleanup(func() { readSettings = origRead })

	cases := []struct {
		name      string
		proxy     string
		wantHTTP  string
		wantHTTPS string
		wantEng   string
	}{
		{
			name:      "distinct http and https static proxies",
			proxy:     "http=web.corp:8080;https=secure.corp:8443",
			wantHTTP:  "http://web.corp:8080",
			wantHTTPS: "http://secure.corp:8443",
			wantEng:   "http://secure.corp:8443",
		},
		{
			name:      "only https static proxy falls back for http downloads",
			proxy:     "https=secure.corp:8443",
			wantHTTP:  "http://secure.corp:8443",
			wantHTTPS: "http://secure.corp:8443",
			wantEng:   "http://secure.corp:8443",
		},
		{
			name:      "only http static proxy falls back for https downloads",
			proxy:     "http=web.corp:8080",
			wantHTTP:  "http://web.corp:8080",
			wantHTTPS: "http://web.corp:8080",
			wantEng:   "http://web.corp:8080",
		},
		{
			name:      "unlabeled static proxy applies to both schemes",
			proxy:     "proxy.corp:8080",
			wantHTTP:  "http://proxy.corp:8080",
			wantHTTPS: "http://proxy.corp:8080",
			wantEng:   "http://proxy.corp:8080",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			readSettings = func() (Settings, error) {
				return Settings{Proxy: tc.proxy}, nil
			}
			p := newDownloadProxy(proxyDeps{
				getenv:     mapEnv(nil),
				loadConfig: fixedConfig(config.Config{}),
				logger:     slog.New(slog.DiscardHandler),
			})
			gotHTTP, err := p.proxyForRequest(mustReq(t, "http://downloads.example.test/file"))
			if err != nil || gotHTTP == nil || gotHTTP.String() != tc.wantHTTP {
				t.Errorf("http download got (%v, %v), want %q", gotHTTP, err, tc.wantHTTP)
			}
			gotHTTPS, err := p.proxyForRequest(mustReq(t, "https://downloads.example.test/file"))
			if err != nil || gotHTTPS == nil || gotHTTPS.String() != tc.wantHTTPS {
				t.Errorf("https download got (%v, %v), want %q", gotHTTPS, err, tc.wantHTTPS)
			}

			// dockerd's Resolve keeps preferring https regardless of target scheme.
			for _, target := range []string{DefaultTarget, "http://downloads.example.test/file"} {
				res, err := Resolve(context.Background(), target)
				if err != nil || res.Proxy != tc.wantEng {
					t.Errorf("Resolve(%q) = (%q, %v), want %q", target, res.Proxy, err, tc.wantEng)
				}
			}
		})
	}
}

func TestDownloadProxyNoCredentialsInErrorsOrLogs(t *testing.T) {
	secrets := []string{
		"alice", "s3cr3t", "pa/ss", "s3c", "r3t",
		"Sommer2026", "rest", "foo", "bar", "%ZZ",
	}
	assertNoSecrets := func(t *testing.T, label, text string) {
		t.Helper()
		for _, s := range secrets {
			if strings.Contains(text, s) {
				t.Errorf("%s leaked credential fragment %q: %s", label, s, text)
			}
		}
	}

	t.Run("invalid proxy URL returns fixed error with source only", func(t *testing.T) {
		invalidURLs := []string{
			"http://alice:Sommer2026/rest@proxy.corp:8080",
			"http://alice:s3cr3t@:badport",
			"http://alice:s3c r3t@proxy.corp:8080",
			"http://alice:pa/ss@:badport",
			"http://alice:foo#bar@proxy.corp:8080",
			"http://alice:s3cr3t%ZZ@proxy.corp:8080",
		}
		forbiddenParserText := []string{
			"proxy.corp", "8080", "badport",
			"invalid port", "invalid URL escape", "invalid character", "parse ",
		}

		checkFixedErr := func(t *testing.T, source string, err error) {
			t.Helper()
			if err == nil {
				t.Fatalf("expected error for invalid %s", source)
			}
			msg := err.Error()
			assertNoSecrets(t, source+" error", msg)
			for _, bad := range forbiddenParserText {
				if strings.Contains(msg, bad) {
					t.Errorf("%s error leaked input or parser text %q: %s", source, bad, msg)
				}
			}
			if !strings.Contains(msg, source) {
				t.Errorf("expected source %q in error: %s", source, msg)
			}
			if !strings.Contains(msg, "percent-encode") {
				t.Errorf("expected percent-encode hint in error: %s", msg)
			}
		}

		for _, raw := range invalidURLs {
			p := newDownloadProxy(proxyDeps{
				getenv:     mapEnv(nil),
				loadConfig: fixedConfig(config.Config{Proxy: raw}),
				logger:     slog.New(slog.DiscardHandler),
			})
			_, err := p.proxyForRequest(mustReq(t, "https://github.com/x"))
			checkFixedErr(t, config.KeyProxy, err)

			for _, envCase := range []struct {
				envVar string
				reqURL string
			}{
				{"HTTPS_PROXY", "https://github.com/x"},
				{"https_proxy", "https://github.com/x"},
				{"HTTP_PROXY", "http://example.com/x"},
				{"http_proxy", "http://example.com/x"},
			} {
				pe := newDownloadProxy(proxyDeps{
					getenv: mapEnv(map[string]string{envCase.envVar: raw}),
					proxyFromEnv: func(*http.Request) (*url.URL, error) {
						t.Fatalf("proxyFromEnv must not be called for invalid %s", envCase.envVar)
						return nil, nil
					},
					loadConfig: fixedConfig(config.Config{}),
					logger:     slog.New(slog.DiscardHandler),
				})
				_, err := pe.proxyForRequest(mustReq(t, envCase.reqURL))
				checkFixedErr(t, envCase.envVar, err)
			}
		}
	})

	t.Run("Windows PAC error and debug log redact credentials", func(t *testing.T) {
		var logBuf bytes.Buffer
		log := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

		p := newDownloadProxy(proxyDeps{
			getenv:     mapEnv(nil),
			loadConfig: fixedConfig(config.Config{}),
			resolveWindows: func(_ context.Context, target string) (Resolved, error) {
				if strings.Contains(target, "broken.example") {
					return Resolved{}, errors.New("resolving setup script http://alice:s3cr3t@wpad.corp/proxy.pac: timed out")
				}
				return Resolved{
					Proxy:  "http://alice:s3cr3t@proxy.corp:8080",
					Source: "setup script http://alice:s3cr3t@wpad.corp/proxy.pac",
				}, nil
			},
			logger: log,
		})

		if got, err := p.proxyForRequest(mustReq(t, "https://broken.example/x")); err != nil || got != nil {
			t.Fatalf("broken PAC got (%v, %v), want (nil, nil)", got, err)
		}
		got, err := p.proxyForRequest(mustReq(t, "https://ok.example/x"))
		if err != nil || got == nil {
			t.Fatalf("ok PAC got (%v, %v)", got, err)
		}
		// Credentials must remain on the returned URL so net/http can authenticate.
		if got.User == nil || got.User.Username() != "alice" {
			t.Errorf("returned proxy URL lost credentials: %v", got)
		}
		assertNoSecrets(t, "log", logBuf.String())
		if !strings.Contains(logBuf.String(), redact.Mask) {
			t.Errorf("expected redacted mask in logs: %s", logBuf.String())
		}
	})

	t.Run("unreachable proxy with credentials never leaks them in client.Do error", func(t *testing.T) {
		// Grab a free port and immediately close it so dial fails fast with connection refused.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closedAddr := ln.Addr().String()
		ln.Close()

		p := newDownloadProxy(proxyDeps{
			getenv:     mapEnv(nil),
			loadConfig: fixedConfig(config.Config{Proxy: "http://alice:s3cr3t@" + closedAddr}),
			logger:     slog.New(slog.DiscardHandler),
		})
		_, err = p.httpClient().Do(mustReq(t, "http://downloads.example.test/file"))
		if err == nil {
			t.Fatal("expected error connecting to closed proxy port")
		}
		assertNoSecrets(t, "client.Do error", err.Error())
	})

	t.Run("redactError masks URL credentials while preserving context.Canceled", func(t *testing.T) {
		wrapped := &url.Error{Op: "Get", URL: "http://alice:s3cr3t@proxy.corp:8080", Err: context.Canceled}
		err := redactError(wrapped)
		assertNoSecrets(t, "redacted error", err.Error())
		if !strings.Contains(err.Error(), redact.Mask) {
			t.Errorf("expected mask in %q", err.Error())
		}
		if !errors.Is(err, context.Canceled) {
			t.Error("redacted error must still match errors.Is(err, context.Canceled)")
		}
	})
}

func TestDownloadProxyClientRoutesThroughProxy(t *testing.T) {
	var gotHost, gotAuth string
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		gotAuth = r.Header.Get("Proxy-Authorization")
		w.Write([]byte("proxied-body"))
	}))
	defer proxySrv.Close()

	u, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("alice", "s3cr3t")

	p := newDownloadProxy(proxyDeps{
		getenv:     mapEnv(nil),
		loadConfig: fixedConfig(config.Config{Proxy: u.String()}),
		logger:     slog.New(slog.DiscardHandler),
	})

	resp, err := p.httpClient().Do(mustReq(t, "http://downloads.example.test/asset.tar.gz"))
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "proxied-body" {
		t.Errorf("body = %q, want proxied-body", body)
	}
	if gotHost != "downloads.example.test" {
		t.Errorf("proxy saw Host %q, want downloads.example.test", gotHost)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cr3t"))
	if gotAuth != wantAuth {
		t.Errorf("Proxy-Authorization = %q, want %q", gotAuth, wantAuth)
	}
}

func TestSetStateDirOverridesConfigLocation(t *testing.T) {
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(k, "")
	}
	t.Setenv("ProgramData", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())

	var hit atomic.Bool
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit.Store(true)
		w.Write([]byte("from-custom-statedir"))
	}))
	defer proxySrv.Close()

	customDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(customDir, "config.json"),
		[]byte(`{"network.proxy": "`+proxySrv.URL+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	SetStateDir(customDir)
	t.Cleanup(func() { SetStateDir("") })

	resp, err := HTTPClient().Do(mustReq(t, "http://downloads.example.test/check"))
	if err != nil {
		t.Fatalf("HTTPClient().Do: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if !hit.Load() || string(body) != "from-custom-statedir" {
		t.Errorf("hit=%v body=%q, want proxied response via SetStateDir", hit.Load(), body)
	}
}
