package provision_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/wslkit/skrog/internal/provision"
)

func TestHTTPFetcherUsesSharedProxyClient(t *testing.T) {
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(k, "")
	}
	t.Setenv("ProgramData", t.TempDir())

	var proxied atomic.Bool
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Store(true)
		w.Write([]byte("proxied-rootfs"))
	}))
	defer proxySrv.Close()

	local := t.TempDir()
	t.Setenv("LOCALAPPDATA", local)
	stateDir := filepath.Join(local, "Skrog")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "config.json"),
		[]byte(`{"network.proxy": "`+proxySrv.URL+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	rc, err := provision.HTTPFetcher{}.Fetch(context.Background(), "http://downloads.example.test/rootfs.tar.gz")
	if err != nil {
		t.Fatalf("HTTPFetcher.Fetch: %v", err)
	}
	defer rc.Close()
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	if !proxied.Load() || string(got) != "proxied-rootfs" {
		t.Errorf("proxied=%v body=%q, want proxied download through shared client", proxied.Load(), got)
	}
}

func TestHTTPFetcherRespectsInjectedClient(t *testing.T) {
	var usedCustom atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("custom"))
	}))
	defer srv.Close()

	base := srv.Client().Transport
	custom := &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		usedCustom.Store(true)
		return base.RoundTrip(r)
	})}

	rc, err := (provision.HTTPFetcher{Client: custom}).Fetch(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	rc.Close()
	if !usedCustom.Load() {
		t.Error("explicit HTTPFetcher.Client was not used")
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
