package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wslkit/skrog/internal/dockercli"
	"github.com/wslkit/skrog/internal/provision"
)

func runStdout(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	code := fn()
	w.Close()
	os.Stdout = old
	return code, <-done
}

func stubCLIHooks(t *testing.T, m *dockercli.Manifest) (stateDir, pluginDir string) {
	t.Helper()
	root := t.TempDir()
	stateDir = filepath.Join(root, "state")
	dockerCfg := filepath.Join(root, "docker-config")
	pluginDir = filepath.Join(dockerCfg, "cli-plugins")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_CONFIG", dockerCfg)

	oldRemove := removeFromUserPath
	oldContains := userPathContains
	oldLoad := loadCLIManifest
	removeFromUserPath = func(string) (bool, error) { return false, nil }
	userPathContains = func(string) (bool, error) { return true, nil }
	if m != nil {
		loadCLIManifest = func() (*dockercli.Manifest, error) { return m, nil }
	}
	t.Cleanup(func() {
		removeFromUserPath = oldRemove
		userPathContains = oldContains
		loadCLIManifest = oldLoad
	})
	return stateDir, pluginDir
}

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func writePluginRecord(t *testing.T, stateDir string, entries map[string]string) {
	t.Helper()
	binDir := cliBinDir(stateDir)
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "plugins.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestUserPluginsSurvivePurgeWhenCLIInstallNeverRan(t *testing.T) {
	stateDir, pluginDir := stubCLIHooks(t, nil)
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "config.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}

	userCompose := []byte("user-compose-binary")
	userBuildx := []byte("user-buildx-binary")
	composePath := filepath.Join(pluginDir, "docker-compose.exe")
	buildxPath := filepath.Join(pluginDir, "docker-buildx.exe")
	if err := os.WriteFile(composePath, userCompose, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(buildxPath, userBuildx, 0o755); err != nil {
		t.Fatal(err)
	}

	// `skrog uninstall --purge` runs removeCLIBundle followed by RemoveState(..., purge=true).
	_, out := runStdout(t, func() int {
		if err := removeCLIBundle(stateDir); err != nil {
			t.Errorf("removeCLIBundle: %v", err)
			return exitError
		}
		return exitOK
	})
	if _, err := provision.RemoveState(stateDir, false, true); err != nil {
		t.Fatalf("RemoveState purge: %v", err)
	}

	if got, err := os.ReadFile(composePath); err != nil || !bytes.Equal(got, userCompose) {
		t.Errorf("user's docker-compose.exe did not survive purge: got %q err %v", got, err)
	}
	if got, err := os.ReadFile(buildxPath); err != nil || !bytes.Equal(got, userBuildx) {
		t.Errorf("user's docker-buildx.exe did not survive purge: got %q err %v", got, err)
	}
	if !strings.Contains(out, composePath) || !strings.Contains(out, buildxPath) {
		t.Errorf("expected kept-plugin lines for compose and buildx, got:\n%s", out)
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Errorf("state dir should be purged, stat err = %v", err)
	}
}

func TestCLIUninstallRemovesSkrogPluginWithAndWithoutRecordAndKeepsUserPlugin(t *testing.T) {
	t.Run("with record and user replacement", func(t *testing.T) {
		stateDir, pluginDir := stubCLIHooks(t, nil)

		skrogBuildx := []byte("skrog-buildx-v1")
		userCompose := []byte("user-replaced-compose")
		composePath := filepath.Join(pluginDir, "docker-compose.exe")
		buildxPath := filepath.Join(pluginDir, "docker-buildx.exe")

		// Both plugins were originally installed by Skrog, then the user replaced compose.
		writePluginRecord(t, stateDir, map[string]string{
			"docker-compose.exe": shaHex([]byte("original-skrog-compose")),
			"docker-buildx.exe":  shaHex(skrogBuildx),
		})
		if err := os.WriteFile(composePath, userCompose, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(buildxPath, skrogBuildx, 0o755); err != nil {
			t.Fatal(err)
		}

		code, out := runStdout(t, func() int {
			return runCLIUninstall([]string{"--state-dir", stateDir})
		})
		if code != exitOK {
			t.Fatalf("runCLIUninstall exit = %d, want %d\n%s", code, exitOK, out)
		}
		if got, err := os.ReadFile(composePath); err != nil || !bytes.Equal(got, userCompose) {
			t.Errorf("user-replaced compose did not survive: got %q err %v", got, err)
		}
		if _, err := os.Stat(buildxPath); !os.IsNotExist(err) {
			t.Errorf("Skrog's recorded buildx should be removed, stat err = %v", err)
		}
		if _, err := os.Stat(cliBinDir(stateDir)); !os.IsNotExist(err) {
			t.Errorf("bin dir (and plugins.json) should be removed, stat err = %v", err)
		}
		if !strings.Contains(out, composePath) {
			t.Errorf("expected a line for kept compose plugin, got:\n%s", out)
		}
		if strings.Contains(out, buildxPath) {
			t.Errorf("removed buildx should not be reported as kept:\n%s", out)
		}
	})

	t.Run("without record uses manifest pin", func(t *testing.T) {
		skrogCompose := []byte("manifest-pinned-compose")
		userBuildx := []byte("user-buildx")
		arch := dockercli.HostArch()
		m := &dockercli.Manifest{SchemaVersion: 1, Components: []dockercli.Component{
			{
				Name: "compose", Version: "2.0", Role: dockercli.RolePlugin, Target: "docker-compose.exe",
				Arch: map[string]dockercli.Asset{arch: {URL: "https://example/compose", SHA256: shaHex(skrogCompose)}},
			},
			{
				Name: "buildx", Version: "3.0", Role: dockercli.RolePlugin, Target: "docker-buildx.exe",
				Arch: map[string]dockercli.Asset{arch: {URL: "https://example/buildx", SHA256: shaHex([]byte("manifest-pinned-buildx"))}},
			},
		}}
		stateDir, pluginDir := stubCLIHooks(t, m)
		// An install from before plugins.json: the CLI is there, the record is not.
		if err := os.MkdirAll(cliBinDir(stateDir), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cliBinDir(stateDir), "docker.exe"), []byte("docker"), 0o755); err != nil {
			t.Fatal(err)
		}

		composePath := filepath.Join(pluginDir, "docker-compose.exe")
		buildxPath := filepath.Join(pluginDir, "docker-buildx.exe")
		if err := os.WriteFile(composePath, skrogCompose, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(buildxPath, userBuildx, 0o755); err != nil {
			t.Fatal(err)
		}

		code, out := runStdout(t, func() int {
			return runCLIUninstall([]string{"--state-dir", stateDir})
		})
		if code != exitOK {
			t.Fatalf("runCLIUninstall exit = %d, want %d\n%s", code, exitOK, out)
		}
		if _, err := os.Stat(composePath); !os.IsNotExist(err) {
			t.Errorf("Skrog's pinned compose should be removed without a record, stat err = %v", err)
		}
		if got, err := os.ReadFile(buildxPath); err != nil || !bytes.Equal(got, userBuildx) {
			t.Errorf("user's buildx should survive, got %q err %v", got, err)
		}
		if !strings.Contains(out, buildxPath) {
			t.Errorf("expected a line for kept buildx, got:\n%s", out)
		}
	})
}

func TestCLIInstallKeepsUserPluginAndStatusDoesNotClaimBundled(t *testing.T) {
	dockerExe := []byte("skrog-docker")
	composeExe := []byte("skrog-compose")
	buildxExe := []byte("skrog-buildx")
	userCompose := []byte("user-installed-compose")

	mux := http.NewServeMux()
	mux.HandleFunc("/docker.exe", func(w http.ResponseWriter, r *http.Request) { w.Write(dockerExe) })
	mux.HandleFunc("/compose.exe", func(w http.ResponseWriter, r *http.Request) { w.Write(composeExe) })
	mux.HandleFunc("/buildx.exe", func(w http.ResponseWriter, r *http.Request) { w.Write(buildxExe) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	arch := dockercli.HostArch()
	m := &dockercli.Manifest{SchemaVersion: 1, Components: []dockercli.Component{
		{
			Name: "docker", Version: "1.0", Role: dockercli.RoleCLI, Target: "docker.exe",
			Arch: map[string]dockercli.Asset{arch: {URL: srv.URL + "/docker.exe", SHA256: shaHex(dockerExe)}},
		},
		{
			Name: "compose", Version: "2.0", Role: dockercli.RolePlugin, Target: "docker-compose.exe",
			Arch: map[string]dockercli.Asset{arch: {URL: srv.URL + "/compose.exe", SHA256: shaHex(composeExe)}},
		},
		{
			Name: "buildx", Version: "3.0", Role: dockercli.RolePlugin, Target: "docker-buildx.exe",
			Arch: map[string]dockercli.Asset{arch: {URL: srv.URL + "/buildx.exe", SHA256: shaHex(buildxExe)}},
		},
	}}
	stateDir, pluginDir := stubCLIHooks(t, m)

	composePath := filepath.Join(pluginDir, "docker-compose.exe")
	if err := os.WriteFile(composePath, userCompose, 0o755); err != nil {
		t.Fatal(err)
	}

	code, out := runStdout(t, func() int {
		return runCLIInstall([]string{"--no-path", "--state-dir", stateDir})
	})
	if code != exitOK {
		t.Fatalf("runCLIInstall exit = %d, want %d\n%s", code, exitOK, out)
	}
	if got, _ := os.ReadFile(composePath); !bytes.Equal(got, userCompose) {
		t.Errorf("user's compose was overwritten: got %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(pluginDir, "docker-buildx.exe")); !bytes.Equal(got, buildxExe) {
		t.Errorf("buildx was not installed: got %q", got)
	}
	if !strings.Contains(out, composePath) || !strings.Contains(out, "skrog cli install") {
		t.Errorf("expected install output to report kept plugin and reinstall hint, got:\n%s", out)
	}

	// `skrog cli status --json` must not claim the bundled compose is installed.
	code, jsonOut := runStdout(t, func() int {
		return runCLIStatus([]string{"--json", "--state-dir", stateDir})
	})
	if code != exitOK {
		t.Fatalf("runCLIStatus --json exit = %d, want %d\n%s", code, exitOK, jsonOut)
	}
	var report cliStatusJSON
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("parsing cli status JSON: %v\n%s", err, jsonOut)
	}
	installedByName := map[string]bool{}
	for _, tool := range report.Tools {
		installedByName[tool.Name] = tool.Installed
	}
	if installedByName["compose"] {
		t.Errorf("cli status --json claimed bundled compose is installed: %+v", report.Tools)
	}
	if !installedByName["docker"] || !installedByName["buildx"] {
		t.Errorf("cli status --json should report docker and buildx installed: %+v", report.Tools)
	}

	// Human `skrog cli status` should distinguish user-installed from bundled installed.
	code, humanOut := runStdout(t, func() int {
		return runCLIStatus([]string{"--state-dir", stateDir})
	})
	if code != exitOK {
		t.Fatalf("runCLIStatus exit = %d, want %d\n%s", code, exitOK, humanOut)
	}
	if !strings.Contains(humanOut, "user-installed") {
		t.Errorf("expected human status to mark user plugin as user-installed, got:\n%s", humanOut)
	}
}
