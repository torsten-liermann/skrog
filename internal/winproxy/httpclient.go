package winproxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wslkit/skrog/internal/config"
	"github.com/wslkit/skrog/internal/redact"
)

// defaultResolveTimeout bounds a Windows proxy or PAC lookup when the request
// context does not already carry a shorter deadline.
const defaultResolveTimeout = 15 * time.Second

var (
	stateDirMu sync.RWMutex
	stateDir   string

	defaultClientOnce sync.Once
	defaultClient     *http.Client

	credRedactor = &redact.Redactor{KeepPaths: true}
)

// SetStateDir overrides the state directory from which the shared download
// client reads network.proxy and network.no-proxy. An empty value restores the
// default (%LOCALAPPDATA%\Skrog).
func SetStateDir(dir string) {
	stateDirMu.Lock()
	stateDir = dir
	stateDirMu.Unlock()
}

func currentStateDir() string {
	stateDirMu.RLock()
	dir := stateDir
	stateDirMu.RUnlock()
	if dir != "" {
		return dir
	}
	return defaultStateDir()
}

func defaultStateDir() string {
	if base := os.Getenv("LOCALAPPDATA"); base != "" {
		return filepath.Join(base, "Skrog")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "skrog")
	}
	return filepath.Join(home, ".skrog")
}

// HTTPClient returns the shared HTTP client for Skrog's host-side downloads.
//
// Each request picks its proxy in order:
//  1. Environment variables (HTTP_PROXY/HTTPS_PROXY/NO_PROXY and lowercase),
//     matching http.ProxyFromEnvironment whenever a proxy variable applies to
//     the request scheme.
//  2. An explicit URL in Skrog's network.proxy setting with network.no-proxy.
//  3. Windows' proxy settings via Resolve, resolved for the actual target URL
//     and cached per host within this process, when network.proxy is unset or
//     "system". A Windows lookup failure logs a warning and connects directly.
func HTTPClient() *http.Client {
	defaultClientOnce.Do(func() {
		defaultClient = newDownloadProxy(proxyDeps{}).httpClient()
	})
	return defaultClient
}

type proxyDeps struct {
	getenv         func(string) string
	proxyFromEnv   func(*http.Request) (*url.URL, error)
	loadConfig     func() (config.Config, error)
	resolveWindows func(ctx context.Context, target string) (Resolved, error)
	resolveTimeout time.Duration
	logger         *slog.Logger
}

type winCacheEntry struct {
	resolved Resolved
	failed   bool
}

type downloadProxy struct {
	getenv         func(string) string
	proxyFromEnv   func(*http.Request) (*url.URL, error)
	loadConfig     func() (config.Config, error)
	resolveWindows func(ctx context.Context, target string) (Resolved, error)
	resolveTimeout time.Duration
	log            *slog.Logger

	mu    sync.Mutex
	cache map[string]winCacheEntry
}

func newDownloadProxy(d proxyDeps) *downloadProxy {
	if d.getenv == nil {
		d.getenv = os.Getenv
	}
	if d.proxyFromEnv == nil {
		d.proxyFromEnv = http.ProxyFromEnvironment
	}
	if d.loadConfig == nil {
		d.loadConfig = func() (config.Config, error) {
			return config.Load(currentStateDir())
		}
	}
	if d.resolveWindows == nil {
		d.resolveWindows = resolveForURL
	}
	if d.resolveTimeout <= 0 {
		d.resolveTimeout = defaultResolveTimeout
	}
	return &downloadProxy{
		getenv:         d.getenv,
		proxyFromEnv:   d.proxyFromEnv,
		loadConfig:     d.loadConfig,
		resolveWindows: d.resolveWindows,
		resolveTimeout: d.resolveTimeout,
		log:            d.logger,
		cache:          map[string]winCacheEntry{},
	}
}

func (p *downloadProxy) logger() *slog.Logger {
	if p.log != nil {
		return p.log
	}
	return slog.Default()
}

func (p *downloadProxy) httpClient() *http.Client {
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.Proxy = p.proxyForRequest
	return &http.Client{Transport: &redactingRoundTripper{base: base}}
}

func (p *downloadProxy) envProxyVar(scheme string) (name, val string) {
	var names [2]string
	if scheme == "https" {
		names = [2]string{"HTTPS_PROXY", "https_proxy"}
	} else {
		names = [2]string{"HTTP_PROXY", "http_proxy"}
	}
	for _, n := range names {
		if v := p.getenv(n); v != "" {
			return n, v
		}
	}
	return "", ""
}

func (p *downloadProxy) proxyForRequest(req *http.Request) (*url.URL, error) {
	if req == nil || req.URL == nil {
		return nil, nil
	}
	reqURL := req.URL
	scheme := strings.ToLower(reqURL.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, nil
	}

	// 1. Environment variables: delegate to http.ProxyFromEnvironment whenever
	// a proxy variable applies to this scheme.
	if envName, envVal := p.envProxyVar(scheme); envName != "" {
		if _, err := parseProxyURL(envVal, envName); err != nil {
			return nil, err
		}
		return p.proxyFromEnv(req)
	}

	// Loopback targets never route through a configured or Windows proxy.
	if isLoopbackURL(reqURL) {
		return nil, nil
	}

	// 2. Explicit network.proxy setting with network.no-proxy.
	cfg, err := p.loadConfig()
	if err != nil {
		p.logger().Warn("could not read Skrog config for proxy settings", "error", redactText(err.Error()))
		cfg = config.Config{}
	}
	cfgProxy := strings.TrimSpace(cfg.Proxy)
	if cfgProxy != "" && !strings.EqualFold(cfgProxy, config.ProxySystem) {
		proxyURL, err := parseProxyURL(cfgProxy, config.KeyProxy)
		if err != nil {
			return nil, err
		}
		if matchesNoProxy(reqURL, cfg.NoProxy) {
			return nil, nil
		}
		return proxyURL, nil
	}

	// Honour network.no-proxy before consulting Windows, matching how the
	// engine merges the user's bypass list with Windows'.
	if matchesNoProxy(reqURL, cfg.NoProxy) {
		return nil, nil
	}

	// 3. Windows proxy settings via resolveForURL, resolved per target URL and
	// cached per host within this process.
	return p.resolveForHost(req)
}

func (p *downloadProxy) resolveForHost(req *http.Request) (*url.URL, error) {
	key := cacheKey(req.URL)

	p.mu.Lock()
	entry, ok := p.cache[key]
	p.mu.Unlock()

	if !ok {
		target := targetURLForPAC(req.URL)
		resolveCtx, cancel := context.WithTimeout(req.Context(), p.resolveTimeout)
		res, err := p.resolveWindows(resolveCtx, target)
		cancel()

		if err != nil {
			msg := redactText(err.Error())
			if req.Context().Err() != nil {
				// Do not poison the cache when the caller cancelled or timed out.
				p.logger().Debug("Windows proxy resolution stopped by request context",
					"host", req.URL.Host, "error", msg)
			} else {
				p.logger().Warn("could not resolve Windows proxy, connecting directly",
					"host", req.URL.Host, "error", msg)
				p.mu.Lock()
				p.cache[key] = winCacheEntry{failed: true}
				p.mu.Unlock()
			}
			return nil, nil
		}

		entry = winCacheEntry{resolved: res}
		p.mu.Lock()
		p.cache[key] = entry
		p.mu.Unlock()
	}

	if entry.failed || entry.resolved.Proxy == "" {
		return nil, nil
	}
	if matchesNoProxy(req.URL, entry.resolved.NoProxy) {
		return nil, nil
	}
	proxyURL, err := parseProxyURL(entry.resolved.Proxy, "Windows proxy settings")
	if err != nil {
		p.logger().Warn("ignoring invalid Windows proxy URL, connecting directly",
			"host", req.URL.Host, "error", err.Error())
		return nil, nil
	}
	p.logger().Debug("using Windows proxy for download",
		"host", req.URL.Host,
		"proxy", redactText(proxyURL.String()),
		"source", redactText(entry.resolved.Source))
	return proxyURL, nil
}

func targetURLForPAC(u *url.URL) string {
	if u.User == nil {
		return u.String()
	}
	cp := *u
	cp.User = nil
	return cp.String()
}

func cacheKey(u *url.URL) string {
	return strings.ToLower(u.Scheme) + "://" + canonicalAddr(u)
}

func canonicalAddr(u *url.URL) string {
	return net.JoinHostPort(strings.ToLower(strings.TrimSpace(u.Hostname())), requestPort(u))
}

func requestPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func isLoopbackURL(u *url.URL) bool {
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.Unmap().IsLoopback() {
		return true
	}
	return false
}

// matchesNoProxy reports whether u matches a comma-separated entry in
// network.no-proxy or a Windows bypass list converted by NoProxy: "*",
// CIDRs, IPs (with optional port) and domains (with optional port, leading
// "." or "*." for subdomains only).
func matchesNoProxy(u *url.URL, noProxy string) bool {
	if noProxy == "" {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return false
	}
	addr, addrErr := netip.ParseAddr(host)
	hasIP := addrErr == nil
	if hasIP {
		addr = addr.Unmap()
	}
	port := requestPort(u)

	for _, p := range strings.Split(noProxy, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if p == "*" {
			return true
		}
		if prefix, err := netip.ParsePrefix(p); err == nil {
			if hasIP && prefix.Contains(addr) {
				return true
			}
			continue
		}
		phost, pport, err := net.SplitHostPort(p)
		if err != nil {
			phost = strings.Trim(p, "[]")
			pport = ""
		}
		if phost == "" || (pport != "" && pport != port) {
			continue
		}
		if pip, err := netip.ParseAddr(phost); err == nil {
			if hasIP && pip.Unmap() == addr {
				return true
			}
			continue
		}
		if hasIP {
			continue
		}
		if strings.HasPrefix(phost, "*.") {
			phost = phost[1:]
		}
		if strings.HasPrefix(phost, ".") {
			if strings.HasSuffix(host, phost) {
				return true
			}
		} else if host == phost || strings.HasSuffix(host, "."+phost) {
			return true
		}
	}
	return false
}

func parseProxyURL(raw, source string) (*url.URL, error) {
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		// Match http.ProxyFromEnvironment: a bare "host[:port]" assumes http://.
		if !strings.Contains(raw, "://") {
			if u2, err2 := url.Parse("http://" + raw); err2 == nil && u2.Host != "" {
				return u2, nil
			}
		}
		// Never echo the raw URL or url.Parse's error text: an unescaped
		// character in the password (such as '/') causes url.Parse to report
		// a password fragment as an invalid port.
		return nil, fmt.Errorf("invalid proxy URL in %s (percent-encode special characters in the password)", source)
	}
	return u, nil
}

func redactText(s string) string {
	return credRedactor.String(s)
}

type redactingRoundTripper struct {
	base *http.Transport
}

func (rt *redactingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := rt.base.RoundTrip(req)
	if err != nil {
		return nil, redactError(err)
	}
	return resp, nil
}

type redactedErr struct {
	msg  string
	orig error
}

func (e *redactedErr) Error() string        { return e.msg }
func (e *redactedErr) Is(target error) bool { return errors.Is(e.orig, target) }

func redactError(err error) error {
	if err == nil {
		return nil
	}
	raw := err.Error()
	clean := redactText(raw)
	if clean == raw {
		return err
	}
	return &redactedErr{msg: clean, orig: err}
}
