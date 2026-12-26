package dockercli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

var errNotOnPath = errors.New("not found on PATH")

func noHelperOnPath(string) (string, error) { return "", errNotOnPath }

func otherHelperOnPath(name string) (string, error) {
	if name == CredHelperBinary {
		return filepath.Join("other", name+".exe"), nil
	}
	return "", errNotOnPath
}

func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".tmp" {
			t.Errorf("leftover temp file in %s: %s", dir, e.Name())
		}
	}
}

func TestEnsureCredStoreCreatesAbsentFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "docker")
	cfgPath := filepath.Join(dir, "config.json")

	res, err := EnsureCredStore(cfgPath)
	if err != nil {
		t.Fatalf("EnsureCredStore: %v", err)
	}
	if !res.Changed || !res.Created {
		t.Errorf("result = %+v, want Changed=true Created=true", res)
	}
	if res.Path != cfgPath {
		t.Errorf("Path = %q, want %q", res.Path, cfgPath)
	}
	if res.HasPlaintextAuths {
		t.Error("HasPlaintextAuths = true for a brand-new file")
	}

	b, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("invalid JSON written: %v (%q)", err, b)
	}
	if len(doc) != 1 || doc["credsStore"] != CredStoreName {
		t.Errorf("doc = %v, want only credsStore=%q", doc, CredStoreName)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Errorf("new file mode = %04o, want 0600", got)
		}
	}
	assertNoTempFiles(t, dir)
}

func TestEnsureCredStorePreservesUnknownFieldsAndPermissions(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	orig := `{
  "currentContext": "skrog",
  "auths": {
    "https://index.docker.io/v1/": {}
  },
  "credHelpers": {
    "gcr.io": "gcr"
  },
  "experimental": "enabled",
  "customNested": {
    "count": 42,
    "flags": [true, false, null],
    "url": "https://example.com/?a=1&b=2"
  }
}
`
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := EnsureCredStore(cfgPath)
	if err != nil {
		t.Fatalf("EnsureCredStore: %v", err)
	}
	if !res.Changed || res.Created {
		t.Errorf("result = %+v, want Changed=true Created=false", res)
	}
	if res.HasPlaintextAuths {
		t.Error("HasPlaintextAuths = true, want false when auths has no stored credentials")
	}

	b, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("invalid JSON written: %v", err)
	}
	if got["credsStore"] != CredStoreName {
		t.Errorf("credsStore = %v, want %q", got["credsStore"], CredStoreName)
	}
	if got["currentContext"] != "skrog" {
		t.Errorf("currentContext = %v, want skrog", got["currentContext"])
	}
	if got["experimental"] != "enabled" {
		t.Errorf("experimental = %v, want enabled", got["experimental"])
	}
	auths, ok := got["auths"].(map[string]any)
	if !ok {
		t.Fatalf("auths missing or wrong type: %T", got["auths"])
	}
	if _, ok := auths["https://index.docker.io/v1/"].(map[string]any); !ok {
		t.Errorf("auths entry = %v, want preserved empty object", auths)
	}
	helpers, _ := got["credHelpers"].(map[string]any)
	if helpers["gcr.io"] != "gcr" {
		t.Errorf("credHelpers = %v, want gcr.io=gcr", helpers)
	}
	custom, _ := got["customNested"].(map[string]any)
	if custom["count"] != float64(42) || custom["url"] != "https://example.com/?a=1&b=2" {
		t.Errorf("customNested = %v, want preserved", custom)
	}
	if bytes.Contains(b, []byte(`\u0026`)) {
		t.Errorf("ampersand was HTML-escaped in output: %s", b)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("file mode = %04o, want 0600 (must not widen)", perm)
		}
	}
	assertNoTempFiles(t, dir)
}

func TestEnsureCredStoreLeavesPlaintextAuthsUntouched(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			name: "base64 auth",
			body: `{"currentContext":"skrog","auths":{"https://index.docker.io/v1/":{"auth":"dXNlcjpwYXNz"}}}`,
		},
		{
			name: "password",
			body: `{"auths":{"ghcr.io":{"password":"secret"}}}`,
		},
		{
			name: "identitytoken",
			body: `{"auths":{"ghcr.io":{"identitytoken":"tok"}}}`,
		},
		{
			name: "registrytoken",
			body: `{"auths":{"ghcr.io":{"registrytoken":"regtok"}}}`,
		},
		{
			name: "mixed empty and credential entry",
			body: `{"auths":{"ghcr.io":{},"https://index.docker.io/v1/":{"auth":"dXNlcjpwYXNz"}}}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "config.json")
			if err := os.WriteFile(cfgPath, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}

			res, err := EnsureCredStore(cfgPath)
			if err != nil {
				t.Fatalf("EnsureCredStore: %v", err)
			}
			if res.Changed || res.Created {
				t.Errorf("result = %+v, want Changed=false Created=false", res)
			}
			if !res.HasPlaintextAuths {
				t.Errorf("HasPlaintextAuths = false, want true")
			}
			if res.Path != cfgPath {
				t.Errorf("Path = %q, want %q", res.Path, cfgPath)
			}
			got, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.body {
				t.Errorf("config.json was modified: got %q, want %q", got, tc.body)
			}
			assertNoTempFiles(t, dir)
		})
	}
}

func TestEnsureCredStoreEmptyAuthObjectsAreNotPlaintext(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"auths": {"ghcr.io": {}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := EnsureCredStore(cfgPath)
	if err != nil {
		t.Fatalf("EnsureCredStore: %v", err)
	}
	if !res.Changed {
		t.Error("expected Changed=true")
	}
	if res.HasPlaintextAuths {
		t.Error("HasPlaintextAuths = true for empty auth objects")
	}
}

func TestEnsureCredStoreLeavesExistingValueUntouched(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"desktop", `{"credsStore":"desktop","other":1}`},
		{"wincred", `{"credsStore":"wincred","other":1}`},
		{"empty string", `{"credsStore":"","other":1}`},
		{"null", `{"credsStore":null,"other":1}`},
		{"boolean", `{"credsStore":false}`},
		{"number", `{"credsStore":123}`},
		{"desktop with plaintext auths", `{"credsStore":"desktop","auths":{"https://index.docker.io/v1/":{"auth":"dXNlcjpwYXNz"}}}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(cfgPath, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}

			res, err := EnsureCredStore(cfgPath)
			if err != nil {
				t.Fatalf("EnsureCredStore: %v", err)
			}
			if res.Changed {
				t.Errorf("Changed = true for existing credsStore (%s)", tc.name)
			}
			if res.HasPlaintextAuths {
				t.Errorf("HasPlaintextAuths = true for existing credsStore (%s)", tc.name)
			}
			got, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.body {
				t.Errorf("file was modified: got %q, want %q", got, tc.body)
			}
		})
	}
}

func TestEnsureCredStoreLeavesInvalidOrUnreadableUntouched(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"malformed json", `{not json`},
		{"empty file", ``},
		{"top-level null", `null`},
		{"top-level array", `[]`},
		{"trailing garbage", `{}{}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "config.json")
			if err := os.WriteFile(cfgPath, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}

			res, err := EnsureCredStore(cfgPath)
			if err == nil {
				t.Fatalf("EnsureCredStore succeeded on %s, want error", tc.name)
			}
			if res.Changed {
				t.Errorf("Changed = true on %s", tc.name)
			}
			got, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.body {
				t.Errorf("invalid file was modified: got %q, want %q", got, tc.body)
			}
			assertNoTempFiles(t, dir)
		})
	}

	t.Run("unreadable directory at path", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "config.json")
		if err := os.Mkdir(cfgPath, 0o700); err != nil {
			t.Fatal(err)
		}
		res, err := EnsureCredStore(cfgPath)
		if err == nil {
			t.Fatal("EnsureCredStore succeeded when config.json is a directory")
		}
		if res.Changed {
			t.Error("Changed = true for directory")
		}
	})

	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		t.Run("unreadable file permissions", func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "config.json")
			orig := `{"currentContext":"skrog"}`
			if err := os.WriteFile(cfgPath, []byte(orig), 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(cfgPath, 0o600) })

			res, err := EnsureCredStore(cfgPath)
			if err == nil {
				t.Fatal("EnsureCredStore succeeded on unreadable file")
			}
			if res.Changed {
				t.Error("Changed = true on unreadable file")
			}
			os.Chmod(cfgPath, 0o600)
			got, _ := os.ReadFile(cfgPath)
			if string(got) != orig {
				t.Errorf("unreadable file changed: got %q, want %q", got, orig)
			}
			assertNoTempFiles(t, dir)
		})
	}
}

func TestCredStoreRespectsDockerConfigEnv(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "custom-docker-config")
	t.Setenv("DOCKER_CONFIG", dir)

	wantPath := filepath.Join(dir, "config.json")
	gotPath, err := DockerConfigPath()
	if err != nil {
		t.Fatalf("DockerConfigPath: %v", err)
	}
	if gotPath != wantPath {
		t.Fatalf("DockerConfigPath = %q, want %q", gotPath, wantPath)
	}

	res, err := EnsureCredStore("")
	if err != nil {
		t.Fatalf("EnsureCredStore: %v", err)
	}
	if !res.Changed || res.Path != wantPath {
		t.Fatalf("EnsureCredStore = %+v, want Changed=true Path=%q", res, wantPath)
	}
	if _, err := os.Stat(wantPath); err != nil {
		t.Fatalf("config.json not created under DOCKER_CONFIG: %v", err)
	}

	rmRes, err := RemoveCredStore("", noHelperOnPath)
	if err != nil {
		t.Fatalf("RemoveCredStore: %v", err)
	}
	if !rmRes.Changed || rmRes.Path != wantPath {
		t.Fatalf("RemoveCredStore = %+v, want Changed=true Path=%q", rmRes, wantPath)
	}
	b, err := os.ReadFile(wantPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if _, exists := doc["credsStore"]; exists {
		t.Errorf("credsStore still present after removal: %s", b)
	}
}

func TestRemoveCredStore(t *testing.T) {
	t.Run("removes wincred when no other helper on PATH and preserves fields", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.json")
		orig := `{"credsStore":"wincred","currentContext":"skrog","unknown":{"k":"v"}}`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}

		res, err := RemoveCredStore(cfgPath, noHelperOnPath)
		if err != nil {
			t.Fatalf("RemoveCredStore: %v", err)
		}
		if !res.Changed {
			t.Fatal("Changed = false, want true")
		}

		b, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		if _, exists := doc["credsStore"]; exists {
			t.Errorf("credsStore was not removed: %s", b)
		}
		if doc["currentContext"] != "skrog" {
			t.Errorf("currentContext = %v, want skrog", doc["currentContext"])
		}
		unk, _ := doc["unknown"].(map[string]any)
		if unk["k"] != "v" {
			t.Errorf("unknown field = %v, want preserved", unk)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Errorf("file mode = %04o, want 0600", perm)
			}
		}
		assertNoTempFiles(t, dir)
	})

	t.Run("leaves wincred when another helper is on PATH", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "config.json")
		orig := `{"credsStore":"wincred","other":true}`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}

		res, err := RemoveCredStore(cfgPath, otherHelperOnPath)
		if err != nil {
			t.Fatalf("RemoveCredStore: %v", err)
		}
		if res.Changed {
			t.Error("Changed = true when another helper is still on PATH")
		}
		got, _ := os.ReadFile(cfgPath)
		if string(got) != orig {
			t.Errorf("file modified: got %q, want %q", got, orig)
		}
	})

	t.Run("leaves other credsStore values untouched", func(t *testing.T) {
		for _, body := range []string{
			`{"credsStore":"desktop"}`,
			`{"credsStore":""}`,
			`{"credsStore":null}`,
			`{"currentContext":"skrog"}`,
		} {
			cfgPath := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := RemoveCredStore(cfgPath, noHelperOnPath)
			if err != nil {
				t.Fatalf("RemoveCredStore(%s): %v", body, err)
			}
			if res.Changed {
				t.Errorf("Changed = true for %s", body)
			}
			got, _ := os.ReadFile(cfgPath)
			if string(got) != body {
				t.Errorf("file modified for %s: got %q", body, got)
			}
		}
	})

	t.Run("absent file is a no-op", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "missing", "config.json")
		res, err := RemoveCredStore(cfgPath, noHelperOnPath)
		if err != nil {
			t.Fatalf("RemoveCredStore: %v", err)
		}
		if res.Changed {
			t.Error("Changed = true for absent file")
		}
		if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
			t.Errorf("absent file should not be created: %v", err)
		}
	})

	t.Run("invalid JSON is untouched and returns error", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.json")
		orig := `{broken`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := RemoveCredStore(cfgPath, noHelperOnPath)
		if err == nil {
			t.Fatal("RemoveCredStore succeeded on invalid JSON")
		}
		if res.Changed {
			t.Error("Changed = true on invalid JSON")
		}
		got, _ := os.ReadFile(cfgPath)
		if string(got) != orig {
			t.Errorf("invalid file modified: got %q, want %q", got, orig)
		}
		assertNoTempFiles(t, dir)
	})
}
