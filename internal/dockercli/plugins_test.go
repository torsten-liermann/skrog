package dockercli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func testPluginManifest(srv *httptest.Server, dockerZip, composeExe, buildxExe []byte) *Manifest {
	return &Manifest{SchemaVersion: 1, Components: []Component{
		{
			Name: "docker", Version: "1.0", Role: RoleCLI, Target: "docker.exe",
			License: "Apache-2.0",
			Arch: map[string]Asset{"amd64": {
				URL: srv.URL + "/docker.zip", SHA256: sha(dockerZip), ZipEntry: "docker/docker.exe",
			}},
		},
		{
			Name: "compose", Version: "2.0", Role: RolePlugin, Target: "docker-compose.exe",
			License: "Apache-2.0",
			Arch:    map[string]Asset{"amd64": {URL: srv.URL + "/compose.exe", SHA256: sha(composeExe)}},
		},
		{
			Name: "buildx", Version: "3.0", Role: RolePlugin, Target: "docker-buildx.exe",
			License: "Apache-2.0",
			Arch:    map[string]Asset{"amd64": {URL: srv.URL + "/buildx.exe", SHA256: sha(buildxExe)}},
		},
	}}
}

func readPluginsJSON(t *testing.T, binDir string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(binDir, pluginRecordFile))
	if err != nil {
		t.Fatalf("reading %s: %v", pluginRecordFile, err)
	}
	var got map[string]string
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("parsing %s: %v", pluginRecordFile, err)
	}
	return got
}

func TestStageRecordsPluginsAndRemoveDeletesSkrogPluginsWithRecord(t *testing.T) {
	dockerZip := zipWith(t, "docker/docker.exe", []byte("skrog-docker"))
	composeExe := []byte("skrog-compose-v1")
	buildxExe := []byte("skrog-buildx-v1")

	mux := http.NewServeMux()
	mux.HandleFunc("/docker.zip", func(w http.ResponseWriter, r *http.Request) { w.Write(dockerZip) })
	mux.HandleFunc("/compose.exe", func(w http.ResponseWriter, r *http.Request) { w.Write(composeExe) })
	mux.HandleFunc("/buildx.exe", func(w http.ResponseWriter, r *http.Request) { w.Write(buildxExe) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	m := testPluginManifest(srv, dockerZip, composeExe, buildxExe)
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	pluginDir := filepath.Join(root, "plugins")

	res, err := Stage(context.Background(), m, Options{
		BinDir: binDir, PluginDir: pluginDir, CacheDir: filepath.Join(root, "cache"), Arch: "amd64",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Kept) != 0 {
		t.Fatalf("Kept = %+v, want empty", res.Kept)
	}

	got := readPluginsJSON(t, binDir)
	if got["docker-compose.exe"] != sha(composeExe) || got["docker-buildx.exe"] != sha(buildxExe) {
		t.Fatalf("plugins.json = %v, want compose and buildx digests", got)
	}
	if _, ok := got["docker.exe"]; ok {
		t.Errorf("plugins.json should only record plugins, got %v", got)
	}

	// Simulate an upgraded manifest with different pins: the recorded digest
	// must still let RemovePlugins recognize and remove Skrog's plugins.
	newer := testPluginManifest(srv, dockerZip, []byte("skrog-compose-v2"), []byte("skrog-buildx-v2"))
	if kept := RemovePlugins(newer, binDir, pluginDir); len(kept) != 0 {
		t.Errorf("kept = %+v, want none", kept)
	}
	for _, name := range []string{"docker-compose.exe", "docker-buildx.exe"} {
		if _, err := os.Stat(filepath.Join(pluginDir, name)); !os.IsNotExist(err) {
			t.Errorf("%s should have been removed, stat err = %v", name, err)
		}
	}
}

func TestStageWritesRecordRightAfterEachPlugin(t *testing.T) {
	dockerZip := zipWith(t, "docker/docker.exe", []byte("skrog-docker"))
	composeExe := []byte("skrog-compose")
	buildxExe := []byte("skrog-buildx")

	mux := http.NewServeMux()
	mux.HandleFunc("/docker.zip", func(w http.ResponseWriter, r *http.Request) { w.Write(dockerZip) })
	mux.HandleFunc("/compose.exe", func(w http.ResponseWriter, r *http.Request) { w.Write(composeExe) })
	mux.HandleFunc("/buildx.exe", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	m := testPluginManifest(srv, dockerZip, composeExe, buildxExe)
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	pluginDir := filepath.Join(root, "plugins")

	_, err := Stage(context.Background(), m, Options{
		BinDir: binDir, PluginDir: pluginDir, CacheDir: filepath.Join(root, "cache"), Arch: "amd64",
	})
	if err == nil {
		t.Fatal("Stage should fail when buildx download returns 500")
	}

	// compose was placed before buildx failed, so it must already be recorded.
	got := readPluginsJSON(t, binDir)
	if got["docker-compose.exe"] != sha(composeExe) {
		t.Errorf("plugins.json after partial Stage = %v, want docker-compose.exe recorded", got)
	}
}

// putPreRecordBundle leaves binDir as an install made before plugins.json
// existed does: the CLI is there, the record is not.
func putPreRecordBundle(t *testing.T, binDir string) {
	t.Helper()
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "docker.exe"), []byte("docker"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestRemovePluginsWithoutRecord(t *testing.T) {
	skrogCompose := []byte("skrog-pinned-compose")
	userBuildx := []byte("user-installed-buildx")

	m := &Manifest{SchemaVersion: 1, Components: []Component{
		{
			Name: "compose", Version: "2.0", Role: RolePlugin, Target: "docker-compose.exe",
			Arch: map[string]Asset{"amd64": {URL: "https://example/compose", SHA256: sha(skrogCompose)}},
		},
		{
			Name: "buildx", Version: "3.0", Role: RolePlugin, Target: "docker-buildx.exe",
			Arch: map[string]Asset{"amd64": {URL: "https://example/buildx", SHA256: sha([]byte("skrog-pinned-buildx"))}},
		},
	}}

	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	putPreRecordBundle(t, binDir)
	pluginDir := filepath.Join(root, "plugins")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, "docker-compose.exe"), skrogCompose, 0o755); err != nil {
		t.Fatal(err)
	}
	buildxPath := filepath.Join(pluginDir, "docker-buildx.exe")
	if err := os.WriteFile(buildxPath, userBuildx, 0o755); err != nil {
		t.Fatal(err)
	}

	kept := RemovePlugins(m, binDir, pluginDir)
	if len(kept) != 1 || kept[0].Name != "buildx" || kept[0].Path != buildxPath {
		t.Fatalf("kept = %+v, want [buildx at %s]", kept, buildxPath)
	}
	if _, err := os.Stat(filepath.Join(pluginDir, "docker-compose.exe")); !os.IsNotExist(err) {
		t.Errorf("Skrog's pinned compose should be removed without a record, stat err = %v", err)
	}
	if got, err := os.ReadFile(buildxPath); err != nil || !bytes.Equal(got, userBuildx) {
		t.Errorf("user's buildx should survive untouched, got %q err %v", got, err)
	}
}

func TestRemovePluginsKeepsPluginUserReplacedAfterInstall(t *testing.T) {
	dockerZip := zipWith(t, "docker/docker.exe", []byte("skrog-docker"))
	composeExe := []byte("skrog-compose")
	buildxExe := []byte("skrog-buildx")

	mux := http.NewServeMux()
	mux.HandleFunc("/docker.zip", func(w http.ResponseWriter, r *http.Request) { w.Write(dockerZip) })
	mux.HandleFunc("/compose.exe", func(w http.ResponseWriter, r *http.Request) { w.Write(composeExe) })
	mux.HandleFunc("/buildx.exe", func(w http.ResponseWriter, r *http.Request) { w.Write(buildxExe) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	m := testPluginManifest(srv, dockerZip, composeExe, buildxExe)
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	pluginDir := filepath.Join(root, "plugins")

	if _, err := Stage(context.Background(), m, Options{
		BinDir: binDir, PluginDir: pluginDir, CacheDir: filepath.Join(root, "cache"), Arch: "amd64",
	}); err != nil {
		t.Fatal(err)
	}

	// User replaces docker-compose.exe with their own build after install.
	userCompose := []byte("user-replacement-compose")
	composePath := filepath.Join(pluginDir, "docker-compose.exe")
	if err := os.WriteFile(composePath, userCompose, 0o755); err != nil {
		t.Fatal(err)
	}

	kept := RemovePlugins(m, binDir, pluginDir)
	if len(kept) != 1 || kept[0].Name != "compose" || kept[0].Path != composePath {
		t.Fatalf("kept = %+v, want [compose at %s]", kept, composePath)
	}
	if got, err := os.ReadFile(composePath); err != nil || !bytes.Equal(got, userCompose) {
		t.Errorf("user-replaced compose should survive, got %q err %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(pluginDir, "docker-buildx.exe")); !os.IsNotExist(err) {
		t.Errorf("unmodified Skrog buildx should be removed, stat err = %v", err)
	}
}

func TestStageKeepsExistingUserPluginAndInstallsRest(t *testing.T) {
	dockerExe := []byte("skrog-docker")
	dockerZip := zipWith(t, "docker/docker.exe", dockerExe)
	composeExe := []byte("skrog-compose")
	buildxExe := []byte("skrog-buildx")
	userCompose := []byte("user-own-compose")

	composeFetched := false
	mux := http.NewServeMux()
	mux.HandleFunc("/docker.zip", func(w http.ResponseWriter, r *http.Request) { w.Write(dockerZip) })
	mux.HandleFunc("/compose.exe", func(w http.ResponseWriter, r *http.Request) {
		composeFetched = true
		w.Write(composeExe)
	})
	mux.HandleFunc("/buildx.exe", func(w http.ResponseWriter, r *http.Request) { w.Write(buildxExe) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	m := testPluginManifest(srv, dockerZip, composeExe, buildxExe)
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	pluginDir := filepath.Join(root, "plugins")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	composePath := filepath.Join(pluginDir, "docker-compose.exe")
	if err := os.WriteFile(composePath, userCompose, 0o755); err != nil {
		t.Fatal(err)
	}

	res, err := Stage(context.Background(), m, Options{
		BinDir: binDir, PluginDir: pluginDir, CacheDir: filepath.Join(root, "cache"), Arch: "amd64",
	})
	if err != nil {
		t.Fatalf("Stage should succeed when keeping a user plugin: %v", err)
	}
	if composeFetched {
		t.Error("Stage should not even fetch a plugin it is going to keep")
	}
	if len(res.Kept) != 1 || res.Kept[0].Name != "compose" || res.Kept[0].Path != composePath {
		t.Errorf("Kept = %+v, want [compose at %s]", res.Kept, composePath)
	}
	if len(res.Installed) != 2 {
		t.Errorf("Installed = %+v, want 2 tools (docker and buildx)", res.Installed)
	}
	if got, _ := os.ReadFile(composePath); !bytes.Equal(got, userCompose) {
		t.Errorf("user's compose was modified: got %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(binDir, "docker.exe")); !bytes.Equal(got, dockerExe) {
		t.Errorf("docker.exe = %q, want %q", got, dockerExe)
	}
	if got, _ := os.ReadFile(filepath.Join(pluginDir, "docker-buildx.exe")); !bytes.Equal(got, buildxExe) {
		t.Errorf("buildx = %q, want %q", got, buildxExe)
	}

	rec := readPluginsJSON(t, binDir)
	if _, ok := rec["docker-compose.exe"]; ok {
		t.Errorf("kept user plugin must not be recorded in plugins.json: %v", rec)
	}
	if rec["docker-buildx.exe"] != sha(buildxExe) {
		t.Errorf("plugins.json = %v, want buildx recorded", rec)
	}

	// Re-running Stage upgrades Skrog's buildx while still keeping the user's compose.
	buildxV2 := []byte("skrog-buildx-v2")
	mux.HandleFunc("/buildx-v2.exe", func(w http.ResponseWriter, r *http.Request) { w.Write(buildxV2) })
	m2 := testPluginManifest(srv, dockerZip, composeExe, buildxV2)
	m2.Components[2].Arch["amd64"] = Asset{URL: srv.URL + "/buildx-v2.exe", SHA256: sha(buildxV2)}

	res2, err := Stage(context.Background(), m2, Options{
		BinDir: binDir, PluginDir: pluginDir, CacheDir: filepath.Join(root, "cache"), Arch: "amd64",
	})
	if err != nil {
		t.Fatalf("second Stage: %v", err)
	}
	if len(res2.Kept) != 1 || res2.Kept[0].Name != "compose" {
		t.Errorf("second Stage Kept = %+v, want [compose]", res2.Kept)
	}
	if got, _ := os.ReadFile(filepath.Join(pluginDir, "docker-buildx.exe")); !bytes.Equal(got, buildxV2) {
		t.Errorf("buildx was not upgraded on second Stage: got %q", got)
	}
	if got, _ := os.ReadFile(composePath); !bytes.Equal(got, userCompose) {
		t.Errorf("user's compose was overwritten on second Stage: got %q", got)
	}
}

func TestStageUpgradesMultiplePreRecordPluginsInOneRun(t *testing.T) {
	dockerZip := zipWith(t, "docker/docker.exe", []byte("skrog-docker"))
	composeExe := []byte("skrog-compose")
	buildxExe := []byte("skrog-buildx")

	mux := http.NewServeMux()
	mux.HandleFunc("/docker.zip", func(w http.ResponseWriter, r *http.Request) { w.Write(dockerZip) })
	mux.HandleFunc("/compose.exe", func(w http.ResponseWriter, r *http.Request) { w.Write(composeExe) })
	mux.HandleFunc("/buildx.exe", func(w http.ResponseWriter, r *http.Request) { w.Write(buildxExe) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	m := testPluginManifest(srv, dockerZip, composeExe, buildxExe)
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	pluginDir := filepath.Join(root, "plugins")
	putPreRecordBundle(t, binDir)
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Pre-record Skrog install: both plugins match the manifest pins, no plugins.json yet.
	if err := os.WriteFile(filepath.Join(pluginDir, "docker-compose.exe"), composeExe, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, "docker-buildx.exe"), buildxExe, 0o755); err != nil {
		t.Fatal(err)
	}

	res, err := Stage(context.Background(), m, Options{
		BinDir: binDir, PluginDir: pluginDir, CacheDir: filepath.Join(root, "cache"), Arch: "amd64",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Kept) != 0 {
		t.Errorf("Kept = %+v, want none when both pre-record plugins match manifest pins", res.Kept)
	}
	rec := readPluginsJSON(t, binDir)
	if rec["docker-compose.exe"] != sha(composeExe) || rec["docker-buildx.exe"] != sha(buildxExe) {
		t.Errorf("plugins.json = %v, want both plugins recorded", rec)
	}
}

func TestCorruptPluginRecordTreatsExistingPluginsAsUserOwned(t *testing.T) {
	pinned := []byte("pinned-compose")
	c := Component{
		Name: "compose", Version: "2.0", Role: RolePlugin, Target: "docker-compose.exe",
		Arch: map[string]Asset{"amd64": {URL: "https://example/c", SHA256: sha(pinned)}},
	}
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	pluginDir := filepath.Join(root, "plugins")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, pluginRecordFile), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, "docker-compose.exe"), pinned, 0o755); err != nil {
		t.Fatal(err)
	}

	rec, err := LoadPluginRecord(binDir)
	if err == nil {
		t.Fatal("expected error reading corrupt plugins.json")
	}
	if got := rec.Ownership(c, pluginDir); got != PluginUser {
		t.Errorf("Ownership with corrupt record = %v, want PluginUser", got)
	}
}

// The user may have installed exactly the version the manifest pins. Without a
// bundle next to it nothing on the machine came from Skrog, so it stays.
func TestRemovePluginsKeepsAPinnedVersionWithoutABundle(t *testing.T) {
	const content = "compose, same bytes as the bundled one"
	m := &Manifest{Components: []Component{{
		Name: "compose", Role: RolePlugin, Target: "docker-compose.exe",
		Arch: map[string]Asset{"amd64": {SHA256: sha([]byte(content))}},
	}}}
	for name, tc := range map[string]struct {
		bundle bool
		keep   bool
	}{
		"no bundle":                     {bundle: false, keep: true},
		"bundle from before the record": {bundle: true, keep: false},
	} {
		t.Run(name, func(t *testing.T) {
			binDir, pluginDir := filepath.Join(t.TempDir(), "bin"), t.TempDir()
			plugin := filepath.Join(pluginDir, "docker-compose.exe")
			if err := os.WriteFile(plugin, []byte(content), 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.bundle {
				putPreRecordBundle(t, binDir)
			}
			RemovePlugins(m, binDir, pluginDir)
			_, err := os.Stat(plugin)
			if kept := err == nil; kept != tc.keep {
				t.Errorf("plugin kept = %v, want %v", kept, tc.keep)
			}
		})
	}
}
