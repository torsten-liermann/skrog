package pipeproxy_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/wslkit/skrog/internal/pipeproxy"
)

func startHostAccessProxy(t *testing.T, active *atomic.Bool) (addr string, engine *fakeEngine, stop func()) {
	t.Helper()
	eng := newFakeEngine(t, okJSON(`{"Id":"abc"}`))
	srv := &pipeproxy.Server{
		Dialer:     eng.dialer(),
		Handler:    pipeproxy.RewriteBinds,
		Metrics:    &pipeproxy.Metrics{}, // exercises countingConn forwarding too
		HostAccess: active.Load,
	}
	a, s := startProxy(t, srv)
	return a, eng, s
}

func TestHostDockerInternalInjectedWhenActive(t *testing.T) {
	var active atomic.Bool
	active.Store(true)
	addr, eng, stop := startHostAccessProxy(t, &active)
	defer stop()

	cases := []struct {
		name      string
		in        string
		wantHosts []string
	}{
		{
			name:      "no HostConfig at all",
			in:        `{"Image":"alpine"}`,
			wantHosts: []string{"host.docker.internal:host-gateway"},
		},
		{
			name:      "null HostConfig",
			in:        `{"Image":"alpine","HostConfig":null}`,
			wantHosts: []string{"host.docker.internal:host-gateway"},
		},
		{
			name:      "empty HostConfig",
			in:        `{"Image":"alpine","HostConfig":{}}`,
			wantHosts: []string{"host.docker.internal:host-gateway"},
		},
		{
			name:      "bridge network with existing unrelated ExtraHosts",
			in:        `{"Image":"alpine","HostConfig":{"NetworkMode":"bridge","ExtraHosts":["api.local:10.0.0.2"]}}`,
			wantHosts: []string{"api.local:10.0.0.2", "host.docker.internal:host-gateway"},
		},
		{
			name:      "custom user network",
			in:        `{"Image":"alpine","HostConfig":{"NetworkMode":"my-compose-net"}}`,
			wantHosts: []string{"host.docker.internal:host-gateway"},
		},
		{
			name:      "similar suffix hostname is not host.docker.internal",
			in:        `{"Image":"alpine","HostConfig":{"ExtraHosts":["my.host.docker.internal:10.0.0.5"]}}`,
			wantHosts: []string{"my.host.docker.internal:10.0.0.5", "host.docker.internal:host-gateway"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(eng.requests())
			resp := postCreate(t, addr, "/v1.47/containers/create", tc.in)
			if !strings.HasPrefix(resp, "HTTP/1.1 200 OK") {
				t.Fatalf("response = %q, want 200 OK", resp)
			}
			reqs := eng.requests()
			if len(reqs) != before+1 {
				t.Fatalf("engine saw %d requests, want %d", len(reqs), before+1)
			}
			body := reqs[len(reqs)-1].Body
			var parsed struct {
				HostConfig struct {
					ExtraHosts []string `json:"ExtraHosts"`
				} `json:"HostConfig"`
			}
			if err := json.Unmarshal([]byte(body), &parsed); err != nil {
				t.Fatalf("unmarshal forwarded body %q: %v", body, err)
			}
			if len(parsed.HostConfig.ExtraHosts) != len(tc.wantHosts) {
				t.Fatalf("ExtraHosts = %v, want %v (body=%s)", parsed.HostConfig.ExtraHosts, tc.wantHosts, body)
			}
			for i := range tc.wantHosts {
				if parsed.HostConfig.ExtraHosts[i] != tc.wantHosts[i] {
					t.Errorf("ExtraHosts[%d] = %q, want %q", i, parsed.HostConfig.ExtraHosts[i], tc.wantHosts[i])
				}
			}
		})
	}
}

func TestHostDockerInternalCaseInsensitiveFieldAndNumberFidelity(t *testing.T) {
	var active atomic.Bool
	active.Store(true)
	addr, eng, stop := startHostAccessProxy(t, &active)
	defer stop()

	// Lowercase field spellings + 64-bit integer that float64 would round.
	in := `{"Image":"alpine","hostconfig":{"extrahosts":["a:1.2.3.4"],"Memory":9007199254740993}}`
	resp := postCreate(t, addr, "/v1.47/containers/create", in)
	if !strings.HasPrefix(resp, "HTTP/1.1 200 OK") {
		t.Fatalf("response = %q, want 200 OK", resp)
	}
	reqs := eng.requests()
	body := reqs[len(reqs)-1].Body
	if !strings.Contains(body, "9007199254740993") {
		t.Errorf("large integer lost precision in rewritten body: %s", body)
	}
	if !strings.Contains(body, `"host.docker.internal:host-gateway"`) {
		t.Errorf("missing injected entry in body: %s", body)
	}
	if strings.Contains(body, `"ExtraHosts"`) {
		t.Errorf("must update existing lowercase extrahosts in place, not add duplicate ExtraHosts: %s", body)
	}
}

func TestHostDockerInternalSkippedAndByteIdentical(t *testing.T) {
	var active atomic.Bool
	active.Store(true)
	addr, eng, stop := startHostAccessProxy(t, &active)
	defer stop()

	unchanged := []struct {
		name string
		body string
	}{
		{"existing exact", `{"Image":"alpine","HostConfig":{"ExtraHosts":["host.docker.internal:1.2.3.4"]},"Z":1}`},
		{"existing uppercase", `{"Image":"alpine","HostConfig":{"ExtraHosts":["HOST.DOCKER.INTERNAL:1.2.3.4"]},"Z":1}`},
		{"existing equals separator", `{"Image":"alpine","HostConfig":{"ExtraHosts":["Host.Docker.Internal=1.2.3.4"]},"Z":1}`},
		{"network host", `{"Image":"alpine","HostConfig":{"NetworkMode":"host"},"Z":1}`},
		{"network none", `{"Image":"alpine","HostConfig":{"NetworkMode":"none"},"Z":1}`},
		{"network container", `{"Image":"alpine","HostConfig":{"NetworkMode":"container:deadbeef"},"Z":1}`},
		{"network mode case-insensitive field", `{"Image":"alpine","hostconfig":{"networkmode":"HOST"},"Z":1}`},
	}

	for _, tc := range unchanged {
		t.Run(tc.name, func(t *testing.T) {
			resp := postCreate(t, addr, "/v1.47/containers/create", tc.body)
			if !strings.HasPrefix(resp, "HTTP/1.1 200 OK") {
				t.Fatalf("response = %q, want 200 OK", resp)
			}
			reqs := eng.requests()
			got := reqs[len(reqs)-1].Body
			if !bytes.Equal([]byte(got), []byte(tc.body)) {
				t.Errorf("body was modified:\n got: %s\nwant: %s", got, tc.body)
			}
		})
	}

	// When HostAccess is inactive for the running engine, bodies stay byte-identical.
	t.Run("inactive feature leaves body byte-identical", func(t *testing.T) {
		active.Store(false)
		raw := `{"Image":"alpine","HostConfig":{"NetworkMode":"bridge"},"Z":1}`
		resp := postCreate(t, addr, "/v1.47/containers/create", raw)
		if !strings.HasPrefix(resp, "HTTP/1.1 200 OK") {
			t.Fatalf("response = %q, want 200 OK", resp)
		}
		reqs := eng.requests()
		got := reqs[len(reqs)-1].Body
		if got != raw {
			t.Errorf("inactive feature modified body:\n got: %s\nwant: %s", got, raw)
		}
	})
}

func TestHostDockerInternalRejectsAmbiguousExtraHosts(t *testing.T) {
	var active atomic.Bool
	active.Store(true)
	addr, eng, stop := startHostAccessProxy(t, &active)
	defer stop()

	in := `{"Image":"alpine","HostConfig":{"ExtraHosts":[],"extrahosts":["host.docker.internal:1.2.3.4"]}}`
	resp := postCreate(t, addr, "/v1.47/containers/create", in)
	if !strings.HasPrefix(resp, "HTTP/1.1 403 Forbidden") {
		t.Fatalf("response = %q, want 403 Forbidden for ambiguous ExtraHosts", resp)
	}
	if len(eng.requests()) != 0 {
		t.Errorf("ambiguous request was forwarded to engine")
	}
}
