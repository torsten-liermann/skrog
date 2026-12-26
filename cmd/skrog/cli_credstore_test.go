package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wslkit/skrog/internal/dockercli"
)

func TestConfigureCredStoreOutputAndPlaintextNotice(t *testing.T) {
	installed := []dockercli.InstalledTool{
		{Name: "docker", Role: dockercli.RoleCLI},
		{Name: dockercli.CredStoreName, Role: dockercli.RoleHelper},
	}

	t.Run("sets credsStore on absent file in one line", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "config.json")
		var out, errOut bytes.Buffer
		configureCredStore(&out, &errOut, installed, cfgPath)

		if errOut.Len() != 0 {
			t.Errorf("unexpected stderr: %q", errOut.String())
		}
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(lines) != 1 {
			t.Errorf("stdout has %d lines, want 1: %q", len(lines), out.String())
		}
		if !strings.Contains(lines[0], dockercli.CredStoreName) || !strings.Contains(lines[0], cfgPath) {
			t.Errorf("stdout = %q, want mention of wincred and path", lines[0])
		}
	})

	t.Run("leaves plaintext auths untouched and prints migration notice", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "config.json")
		orig := `{"auths":{"https://index.docker.io/v1/":{"auth":"dXNlcjpwYXNz"}}}`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}

		var out, errOut bytes.Buffer
		configureCredStore(&out, &errOut, installed, cfgPath)

		if errOut.Len() != 0 {
			t.Errorf("unexpected stderr: %q", errOut.String())
		}
		gotFile, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotFile) != orig {
			t.Errorf("config.json was modified: got %q, want %q", gotFile, orig)
		}
		gotOut := out.String()
		if strings.Contains(gotOut, "Configured") {
			t.Errorf("stdout claimed config was modified: %q", gotOut)
		}
		for _, want := range []string{
			cfgPath,
			"unencrypted",
			"Windows Credential Manager",
			`"credsStore": "` + dockercli.CredStoreName + `"`,
			"docker login",
		} {
			if !strings.Contains(gotOut, want) {
				t.Errorf("stdout = %q, want %q", gotOut, want)
			}
		}
	})

	t.Run("skips when helper was not installed", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "config.json")
		var out, errOut bytes.Buffer
		configureCredStore(&out, &errOut, []dockercli.InstalledTool{
			{Name: "docker", Role: dockercli.RoleCLI},
		}, cfgPath)

		if out.Len() != 0 || errOut.Len() != 0 {
			t.Errorf("unexpected output: out=%q err=%q", out.String(), errOut.String())
		}
		if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
			t.Errorf("config.json should not be created when helper was not installed")
		}
	})

	t.Run("invalid JSON is a warning on stderr", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(cfgPath, []byte("{bad"), 0o600); err != nil {
			t.Fatal(err)
		}

		var out, errOut bytes.Buffer
		configureCredStore(&out, &errOut, installed, cfgPath)

		if out.Len() != 0 {
			t.Errorf("unexpected stdout: %q", out.String())
		}
		if !strings.Contains(errOut.String(), "warning:") || !strings.Contains(errOut.String(), cfgPath) {
			t.Errorf("stderr = %q, want warning naming config.json path", errOut.String())
		}
	})
}

func TestUnconfigureCredStore(t *testing.T) {
	noHelper := func(string) (string, error) { return "", errors.New("not found") }
	otherHelper := func(string) (string, error) { return `C:\other\docker-credential-wincred.exe`, nil }

	t.Run("removes wincred when helper was removed and no other is on PATH", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(cfgPath, []byte(`{"credsStore":"wincred"}`), 0o600); err != nil {
			t.Fatal(err)
		}

		var out, errOut bytes.Buffer
		unconfigureCredStore(&out, &errOut, true, cfgPath, noHelper)

		if errOut.Len() != 0 {
			t.Errorf("unexpected stderr: %q", errOut.String())
		}
		if !strings.Contains(out.String(), dockercli.CredStoreName) {
			t.Errorf("stdout = %q, want removal note", out.String())
		}
		b, _ := os.ReadFile(cfgPath)
		if strings.Contains(string(b), "credsStore") {
			t.Errorf("credsStore still in %s", b)
		}
	})

	t.Run("does not touch config when helper was not bundled", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "config.json")
		orig := `{"credsStore":"wincred"}`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}

		var out, errOut bytes.Buffer
		unconfigureCredStore(&out, &errOut, false, cfgPath, noHelper)

		if out.Len() != 0 || errOut.Len() != 0 {
			t.Errorf("unexpected output: out=%q err=%q", out.String(), errOut.String())
		}
		got, _ := os.ReadFile(cfgPath)
		if string(got) != orig {
			t.Errorf("file modified when hadHelper=false: %q", got)
		}
	})

	t.Run("leaves wincred when another helper is on PATH", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "config.json")
		orig := `{"credsStore":"wincred"}`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}

		var out, errOut bytes.Buffer
		unconfigureCredStore(&out, &errOut, true, cfgPath, otherHelper)

		if out.Len() != 0 || errOut.Len() != 0 {
			t.Errorf("unexpected output: out=%q err=%q", out.String(), errOut.String())
		}
		got, _ := os.ReadFile(cfgPath)
		if string(got) != orig {
			t.Errorf("file modified when another helper is on PATH: %q", got)
		}
	})
}

func TestRemoveCLIBundleCredStoreOnPartialRemoveAllFailure(t *testing.T) {
	noHelper := func(string) (string, error) { return "", errors.New("not found") }
	noopPath := func(string) (bool, error) { return false, nil }
	helperFile := dockercli.CredHelperBinary + ".exe"

	setupBundle := func(t *testing.T, withHelper bool) (stateDir, binDir, cfgPath string) {
		t.Helper()
		stateDir = t.TempDir()
		binDir = cliBinDir(stateDir)
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "docker.exe"), []byte("docker"), 0o600); err != nil {
			t.Fatal(err)
		}
		if withHelper {
			if err := os.WriteFile(filepath.Join(binDir, helperFile), []byte("helper"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cfgPath = filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(cfgPath, []byte(`{"credsStore":"wincred"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		return stateDir, binDir, cfgPath
	}

	t.Run("removes credsStore and returns original error when helper was deleted before RemoveAll failed", func(t *testing.T) {
		stateDir, binDir, cfgPath := setupBundle(t, true)
		wantErr := errors.New("remove docker.exe: access is denied")
		var out, errOut bytes.Buffer

		err := removeCLIBundleWith(stateDir, cliBundleRemoval{
			out:            &out,
			errOut:         &errOut,
			pluginDir:      filepath.Join(t.TempDir(), "cli-plugins"),
			configPath:     cfgPath,
			removeFromPath: noopPath,
			removeAll: func(dir string) error {
				if dir != binDir {
					t.Errorf("removeAll called with %q, want %q", dir, binDir)
				}
				if rmErr := os.Remove(filepath.Join(dir, helperFile)); rmErr != nil {
					t.Fatalf("simulating partial removal: %v", rmErr)
				}
				return wantErr
			},
			lookPath: noHelper,
		})

		if !errors.Is(err, wantErr) {
			t.Fatalf("removeCLIBundleWith error = %v, want %v", err, wantErr)
		}
		b, readErr := os.ReadFile(cfgPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if strings.Contains(string(b), "credsStore") {
			t.Errorf("credsStore was left behind after helper deletion: %s", b)
		}
		if !strings.Contains(out.String(), dockercli.CredStoreName) {
			t.Errorf("stdout = %q, want removal note for %q", out.String(), dockercli.CredStoreName)
		}
		if !strings.Contains(errOut.String(), wantErr.Error()) {
			t.Errorf("stderr = %q, want remove error %q", errOut.String(), wantErr.Error())
		}
	})

	t.Run("leaves credsStore untouched when RemoveAll fails and helper is still present", func(t *testing.T) {
		stateDir, _, cfgPath := setupBundle(t, true)
		wantErr := errors.New("remove docker-credential-wincred.exe: access is denied")
		var out, errOut bytes.Buffer

		err := removeCLIBundleWith(stateDir, cliBundleRemoval{
			out:            &out,
			errOut:         &errOut,
			pluginDir:      filepath.Join(t.TempDir(), "cli-plugins"),
			configPath:     cfgPath,
			removeFromPath: noopPath,
			removeAll:      func(string) error { return wantErr },
			lookPath:       noHelper,
		})

		if !errors.Is(err, wantErr) {
			t.Fatalf("removeCLIBundleWith error = %v, want %v", err, wantErr)
		}
		b, readErr := os.ReadFile(cfgPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if string(b) != `{"credsStore":"wincred"}` {
			t.Errorf("config.json modified while helper still exists: %s", b)
		}
		if out.Len() != 0 {
			t.Errorf("unexpected stdout: %q", out.String())
		}
	})

	t.Run("leaves credsStore untouched when helper was absent before failed RemoveAll", func(t *testing.T) {
		stateDir, _, cfgPath := setupBundle(t, false)
		wantErr := errors.New("remove docker.exe: access is denied")
		var out, errOut bytes.Buffer

		err := removeCLIBundleWith(stateDir, cliBundleRemoval{
			out:            &out,
			errOut:         &errOut,
			pluginDir:      filepath.Join(t.TempDir(), "cli-plugins"),
			configPath:     cfgPath,
			removeFromPath: noopPath,
			removeAll:      func(string) error { return wantErr },
			lookPath:       noHelper,
		})

		if !errors.Is(err, wantErr) {
			t.Fatalf("removeCLIBundleWith error = %v, want %v", err, wantErr)
		}
		b, readErr := os.ReadFile(cfgPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if string(b) != `{"credsStore":"wincred"}` {
			t.Errorf("config.json modified when helper was not bundled: %s", b)
		}
	})

	t.Run("removes credsStore on clean RemoveAll", func(t *testing.T) {
		stateDir, binDir, cfgPath := setupBundle(t, true)
		var out, errOut bytes.Buffer

		err := removeCLIBundleWith(stateDir, cliBundleRemoval{
			out:            &out,
			errOut:         &errOut,
			pluginDir:      filepath.Join(t.TempDir(), "cli-plugins"),
			configPath:     cfgPath,
			removeFromPath: noopPath,
			removeAll:      os.RemoveAll,
			lookPath:       noHelper,
		})

		if err != nil {
			t.Fatalf("removeCLIBundleWith: %v", err)
		}
		if _, statErr := os.Stat(binDir); !os.IsNotExist(statErr) {
			t.Errorf("binDir still exists: %v", statErr)
		}
		b, readErr := os.ReadFile(cfgPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if strings.Contains(string(b), "credsStore") {
			t.Errorf("credsStore still present after clean removal: %s", b)
		}
	})
}
