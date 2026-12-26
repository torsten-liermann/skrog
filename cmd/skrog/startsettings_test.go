package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/wslkit/skrog/internal/config"
	"github.com/wslkit/skrog/internal/provision"
	tgt "github.com/wslkit/skrog/internal/target"
)

// Every per-start setting has to survive the fold, because the bug was a
// caller that applied none of them (#490). Asserted field by field rather than
// with a struct compare, so a NEW per-start option added to provision.Options
// and forgotten here shows up as a missing assertion rather than passing
// silently.
func TestWithStartSettingsCarriesEveryPerStartSetting(t *testing.T) {
	c := config.Config{
		GPU:                true,
		GPUVendor:          "amd",
		GUI:                true,
		HostAccess:         true,
		EmulationPlatforms: "arm64",
		Proxy:              "http://proxy.corp:3128",
		NoProxy:            "localhost,.corp",
		ImportHostCAs:      true,
	}
	got := withStartSettings(provision.Options{StateDir: `C:\state`}, c,
		func() []byte { return []byte("PEM") })

	if !got.GPUEnabled {
		t.Error("GPUEnabled dropped")
	}
	if !got.GUIEnabled {
		t.Error("GUIEnabled dropped: a reinstall would silently lose `enable-gui`")
	}
	if !got.HostAccess {
		t.Error("HostAccess dropped: host.docker.internal would silently turn off")
	}
	if got.GPUVendor != "amd" {
		t.Errorf("GPUVendor = %q", got.GPUVendor)
	}
	if got.EmulationPlatforms != "arm64" {
		t.Errorf("EmulationPlatforms = %q; this is the one that fails loudly, "+
			"with `exec format error` on a machine where it used to work", got.EmulationPlatforms)
	}
	if got.Network.Proxy != "http://proxy.corp:3128" || got.Network.NoProxy != "localhost,.corp" {
		t.Errorf("proxy settings dropped: %+v", got.Network)
	}
	if string(got.Network.HostCAPEM) != "PEM" {
		t.Errorf("HostCAPEM = %q", got.Network.HostCAPEM)
	}
	// What the caller already set must survive.
	if got.StateDir != `C:\state` {
		t.Errorf("StateDir = %q", got.StateDir)
	}
}

// The CA store is read only when the setting asks for it. Reading it anyway
// would cost a Windows certificate enumeration on every engine start, on every
// machine, for a feature almost nobody turns on.
func TestWithStartSettingsSkipsTheCAStoreWhenOff(t *testing.T) {
	called := false
	got := withStartSettings(provision.Options{}, config.Config{ImportHostCAs: false},
		func() []byte { called = true; return []byte("PEM") })
	if called {
		t.Error("read the host CA store with ImportHostCAs off")
	}
	if got.Network.HostCAPEM != nil {
		t.Errorf("HostCAPEM = %q with the setting off", got.Network.HostCAPEM)
	}
}

// A nil provider is not a crash: the supervisor supplies a cached reader, a
// one-shot command supplies a live one, and a caller that has neither should
// start an engine rather than panic.
func TestWithStartSettingsToleratesNoCAProvider(t *testing.T) {
	got := withStartSettings(provision.Options{}, config.Config{ImportHostCAs: true}, nil)
	if got.Network.HostCAPEM != nil {
		t.Errorf("HostCAPEM = %q with no provider", got.Network.HostCAPEM)
	}
}

func withHostRootCAs(t *testing.T, pem []byte, err error) *int {
	t.Helper()
	var calls int
	prev := readHostRootCAs
	readHostRootCAs = func(context.Context) ([]byte, error) {
		calls++
		return pem, err
	}
	t.Cleanup(func() { readHostRootCAs = prev })
	return &calls
}

func writeStartConfig(t *testing.T, stateDir string) {
	t.Helper()
	// Isolate from any real machine policy on the test host.
	t.Setenv("ProgramData", t.TempDir())
	for k, v := range map[string]string{
		config.KeyProxy:         "http://proxy.corp:3128",
		config.KeyNoProxy:       "localhost,.corp",
		config.KeyImportHostCAs: "on",
	} {
		if err := config.Set(stateDir, k, v); err != nil {
			t.Fatalf("config.Set(%s): %v", k, err)
		}
	}
}

func assertInstallStartSettings(t *testing.T, opts provision.Options, caCalls int) {
	t.Helper()
	if opts.Network.Proxy != "http://proxy.corp:3128" || opts.Network.NoProxy != "localhost,.corp" {
		t.Errorf("proxy settings did not reach Install: %+v", opts.Network)
	}
	if string(opts.Network.HostCAPEM) != "CORP-ROOT-PEM" {
		t.Errorf("HostCAPEM = %q, want %q", opts.Network.HostCAPEM, "CORP-ROOT-PEM")
	}
	if caCalls != 1 {
		t.Errorf("readHostRootCAs calls = %d, want 1", caCalls)
	}
}

// Install leaves the engine running, and `skrog start` only adopts a running
// engine, so every install entry point has to resolve per-start settings
// before calling Install -- otherwise proxy and host CAs take effect only
// after the first `skrog restart`.
func TestInstallCallersApplyStartSettings(t *testing.T) {
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("install", func(t *testing.T) {
		dir := t.TempDir()
		writeStartConfig(t, dir)
		calls := withHostRootCAs(t, []byte("CORP-ROOT-PEM"), nil)

		opts, cleanup, code := prepareInstallOptions(context.Background(),
			provision.Options{StateDir: dir}, installSource{}, false, discard)
		defer cleanup()
		if code != exitOK {
			t.Fatalf("exit code = %d, want %d", code, exitOK)
		}
		assertInstallStartSettings(t, opts, *calls)
	})

	t.Run("install default state dir", func(t *testing.T) {
		local := t.TempDir()
		t.Setenv("LOCALAPPDATA", local)
		wantDir := filepath.Join(local, "Skrog")
		writeStartConfig(t, wantDir)
		calls := withHostRootCAs(t, []byte("CORP-ROOT-PEM"), nil)

		opts, cleanup, code := prepareInstallOptions(context.Background(),
			provision.Options{}, installSource{}, false, discard)
		defer cleanup()
		if code != exitOK {
			t.Fatalf("exit code = %d, want %d", code, exitOK)
		}
		if opts.StateDir != wantDir {
			t.Errorf("StateDir = %q, want %q", opts.StateDir, wantDir)
		}
		assertInstallStartSettings(t, opts, *calls)
	})

	t.Run("install --config", func(t *testing.T) {
		dir := t.TempDir()
		writeStartConfig(t, dir)
		calls := withHostRootCAs(t, []byte("CORP-ROOT-PEM"), nil)

		opts, code := prepareInstallFromConfigOptions(context.Background(),
			provision.Options{StateDir: dir}, "")
		if code != exitOK {
			t.Fatalf("exit code = %d, want %d", code, exitOK)
		}
		assertInstallStartSettings(t, opts, *calls)
	})

	t.Run("install --config default state dir", func(t *testing.T) {
		local := t.TempDir()
		t.Setenv("LOCALAPPDATA", local)
		wantDir := filepath.Join(local, "Skrog")
		writeStartConfig(t, wantDir)
		calls := withHostRootCAs(t, []byte("CORP-ROOT-PEM"), nil)

		opts, code := prepareInstallFromConfigOptions(context.Background(),
			provision.Options{}, "")
		if code != exitOK {
			t.Fatalf("exit code = %d, want %d", code, exitOK)
		}
		if opts.StateDir != wantDir {
			t.Errorf("StateDir = %q, want %q", opts.StateDir, wantDir)
		}
		assertInstallStartSettings(t, opts, *calls)
	})

	t.Run("target create", func(t *testing.T) {
		base := t.TempDir()
		l := tgt.For(base, "proj-a")
		writeStartConfig(t, l.StateDir)
		calls := withHostRootCAs(t, []byte("CORP-ROOT-PEM"), nil)

		opts, cleanup, code := prepareTargetCreateOptions(context.Background(),
			base, l, createFlags{}, discard)
		defer cleanup()
		if code != exitOK {
			t.Fatalf("exit code = %d, want %d", code, exitOK)
		}
		if opts.StateDir != l.StateDir {
			t.Errorf("StateDir = %q, want %q", opts.StateDir, l.StateDir)
		}
		assertInstallStartSettings(t, opts, *calls)
	})
}

// Unreadable settings or a failing host CA lookup must not fail an install:
// the engine still comes up with whatever could be read.
func TestInstallCallersTolerateUnreadableStartSettings(t *testing.T) {
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))

	corrupt := func(t *testing.T, dir string) {
		t.Helper()
		t.Setenv("ProgramData", t.TempDir())
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("{corrupt"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("install corrupt config", func(t *testing.T) {
		dir := t.TempDir()
		corrupt(t, dir)
		calls := withHostRootCAs(t, []byte("PEM"), nil)

		opts, cleanup, code := prepareInstallOptions(context.Background(),
			provision.Options{StateDir: dir}, installSource{}, false, discard)
		defer cleanup()
		if code != exitOK {
			t.Fatalf("exit code = %d, want %d", code, exitOK)
		}
		if opts.RootfsURL == "" {
			t.Error("RootfsURL not populated")
		}
		if opts.Network.Proxy != "" || opts.Network.HostCAPEM != nil || *calls != 0 {
			t.Errorf("unexpected start settings on corrupt config: %+v (ca calls=%d)", opts.Network, *calls)
		}
	})

	t.Run("install --config corrupt config", func(t *testing.T) {
		dir := t.TempDir()
		corrupt(t, dir)
		calls := withHostRootCAs(t, []byte("PEM"), nil)

		opts, code := prepareInstallFromConfigOptions(context.Background(),
			provision.Options{StateDir: dir}, "")
		if code != exitOK {
			t.Fatalf("exit code = %d, want %d", code, exitOK)
		}
		if opts.RootfsURL == "" {
			t.Error("RootfsURL not populated")
		}
		if opts.Network.Proxy != "" || opts.Network.HostCAPEM != nil || *calls != 0 {
			t.Errorf("unexpected start settings on corrupt config: %+v (ca calls=%d)", opts.Network, *calls)
		}
	})

	t.Run("target create corrupt config", func(t *testing.T) {
		base := t.TempDir()
		l := tgt.For(base, "proj-a")
		corrupt(t, l.StateDir)
		calls := withHostRootCAs(t, []byte("PEM"), nil)

		opts, cleanup, code := prepareTargetCreateOptions(context.Background(),
			base, l, createFlags{}, discard)
		defer cleanup()
		if code != exitOK {
			t.Fatalf("exit code = %d, want %d", code, exitOK)
		}
		if opts.RootfsURL == "" {
			t.Error("RootfsURL not populated")
		}
		if opts.Network.Proxy != "" || opts.Network.HostCAPEM != nil || *calls != 0 {
			t.Errorf("unexpected start settings on corrupt config: %+v (ca calls=%d)", opts.Network, *calls)
		}
	})

	t.Run("install host CA store failure", func(t *testing.T) {
		dir := t.TempDir()
		writeStartConfig(t, dir)
		calls := withHostRootCAs(t, nil, errors.New("store unavailable"))

		opts, cleanup, code := prepareInstallOptions(context.Background(),
			provision.Options{StateDir: dir}, installSource{}, false, discard)
		defer cleanup()
		if code != exitOK {
			t.Fatalf("exit code = %d, want %d", code, exitOK)
		}
		if opts.Network.Proxy != "http://proxy.corp:3128" {
			t.Errorf("Proxy = %q, want proxy to survive CA read failure", opts.Network.Proxy)
		}
		if opts.Network.HostCAPEM != nil || *calls != 1 {
			t.Errorf("HostCAPEM = %q, ca calls = %d", opts.Network.HostCAPEM, *calls)
		}
	})
}
