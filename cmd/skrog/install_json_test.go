package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/wslkit/skrog/internal/config"
	"github.com/wslkit/skrog/internal/dockerctx"
	"github.com/wslkit/skrog/internal/pipeproxy"
	"github.com/wslkit/skrog/internal/provision"
	"github.com/wslkit/skrog/internal/skrogfile"
	"github.com/wslkit/skrog/internal/supervise"
	"github.com/wslkit/skrog/internal/wsl"
)

// recordingDocker fakes the `docker context` subcommands in memory so tests
// exercise the real dockerctx.Manager logic without a docker binary or touching
// ~/.docker.
type recordingDocker struct {
	noCLI    bool
	contexts map[string]string
	calls    [][]string
}

func (d *recordingDocker) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	d.calls = append(d.calls, append([]string(nil), args...))
	if d.noCLI {
		return nil, errors.New("executable file not found")
	}
	if len(args) == 1 && args[0] == "--version" {
		return []byte("Docker version 29.8.0\n"), nil
	}
	if len(args) >= 2 && args[0] == "context" {
		switch args[1] {
		case "ls":
			var lines []string
			for name := range d.contexts {
				lines = append(lines, name)
			}
			return []byte(strings.Join(lines, "\n")), nil
		case "inspect":
			if len(args) >= 3 {
				if host, ok := d.contexts[args[2]]; ok {
					return []byte(host + "\n"), nil
				}
			}
			return []byte("context not found"), errors.New("exit status 1")
		case "create", "update":
			if d.contexts == nil {
				d.contexts = map[string]string{}
			}
			name := args[2]
			for i := 3; i < len(args)-1; i++ {
				if args[i] == "--docker" && strings.HasPrefix(args[i+1], "host=") {
					d.contexts[name] = strings.TrimPrefix(args[i+1], "host=")
				}
			}
			return nil, nil
		}
	}
	return nil, errors.New("unexpected docker invocation: " + strings.Join(args, " "))
}

// stubInstallWSL satisfies wsl.WSL for human-mode summary rendering (which
// probes the mount transport) without invoking wsl.exe.
type stubInstallWSL struct{ wsl.WSL }

func (stubInstallWSL) Exec(context.Context, string, string, ...string) (string, error) {
	return "", nil
}

func sampleManifest(stateDir string) *provision.Manifest {
	return &provision.Manifest{
		Distro:        provision.DefaultDistro,
		DataDir:       stateDir + `\distro`,
		RootfsURL:     "https://example.invalid/skrog-rootfs.tar.gz",
		RootfsSHA256:  "0123456789abcdef",
		EngineVersion: "29.8.1",
		InstalledAt:   time.Date(2026, 9, 9, 16, 44, 18, 0, time.UTC),
		WSLVersion:    "2.4.13.0",
	}
}

// decodeSingleJSON parses exactly one JSON object from b and fails if anything
// other than JSON (prose, warnings, trailing tokens) is present.
func decodeSingleJSON(t *testing.T, b []byte) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(b))
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout:\n%s", err, b)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		t.Fatalf("stdout contains extra data after JSON object: %v\nstdout:\n%s", err, b)
	}
	return out
}

func TestInstallJSONRegistersAutostartAndContext(t *testing.T) {
	dir := t.TempDir()
	opts := provision.Options{Distro: provision.DefaultDistro, StateDir: dir}
	manifest := sampleManifest(dir)

	docker := &recordingDocker{}
	enableCalls, disableCalls, eventCalls := 0, 0, 0
	host := installHost{
		selectPipe:          func() (string, string) { return pipeproxy.DefaultPipeName, "default pipe is free" },
		enableAutostart:     func() error { enableCalls++; return nil },
		disableAutostart:    func() error { disableCalls++; return nil },
		registerEventSource: func() error { eventCalls++; return nil },
		dockerCtx:           &dockerctx.Manager{Runner: docker},
	}

	var stdout, stderr bytes.Buffer
	log := slog.New(newConsoleHandler(&stderr, slog.LevelWarn))
	p := &provision.Provisioner{Logger: log}

	code := completeInstall(context.Background(), &stdout, p, opts, manifest, false, true, host, log)
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if enableCalls != 1 || disableCalls != 0 {
		t.Errorf("autostart enable=%d disable=%d, want 1 and 0", enableCalls, disableCalls)
	}
	if eventCalls != 1 {
		t.Errorf("registerEventSource calls = %d, want 1", eventCalls)
	}
	if v, _ := config.Get(dir, config.KeyAutostart); v != "on" {
		t.Errorf("recorded autostart = %q, want \"on\"", v)
	}
	wantHost := pipeproxy.DockerHostFor(pipeproxy.DefaultPipeName)
	if got := docker.contexts[dockerctx.Name]; got != wantHost {
		t.Errorf("docker context %q = %q, want %q", dockerctx.Name, got, wantHost)
	}
	saved, err := p.ReadManifest(opts)
	if err != nil {
		t.Fatalf("ReadManifest: %v", err)
	}
	if saved.DockerContextHost != wantHost {
		t.Errorf("saved manifest DockerContextHost = %q, want %q", saved.DockerContextHost, wantHost)
	}

	got := decodeSingleJSON(t, stdout.Bytes())
	requireKeys(t, got, "distro", "dataDir", "rootfsUrl", "rootfsSha256",
		"engineVersion", "installedAt", "wslVersion", "dockerContextHost",
		"pipe", "dockerHost", "dockerContext", "autostart")
	if got["pipe"] != pipeproxy.DefaultPipeName {
		t.Errorf("pipe = %v, want %q", got["pipe"], pipeproxy.DefaultPipeName)
	}
	if got["dockerHost"] != wantHost {
		t.Errorf("dockerHost = %v, want %q", got["dockerHost"], wantHost)
	}
	if got["dockerContext"] != true {
		t.Errorf("dockerContext = %v, want true", got["dockerContext"])
	}
	if got["autostart"] != true {
		t.Errorf("autostart = %v, want true", got["autostart"])
	}
	if stderr.Len() != 0 {
		t.Errorf("unexpected stderr on clean --json install: %q", stderr.String())
	}
}

func TestInstallJSONHonoursNoAutostart(t *testing.T) {
	dir := t.TempDir()
	opts := provision.Options{Distro: provision.DefaultDistro, StateDir: dir}
	manifest := sampleManifest(dir)

	docker := &recordingDocker{}
	enableCalls, disableCalls := 0, 0
	host := installHost{
		selectPipe:          func() (string, string) { return pipeproxy.DefaultPipeName, "default pipe is free" },
		enableAutostart:     func() error { enableCalls++; return nil },
		disableAutostart:    func() error { disableCalls++; return nil },
		registerEventSource: func() error { return nil },
		dockerCtx:           &dockerctx.Manager{Runner: docker},
	}

	var stdout, stderr bytes.Buffer
	log := slog.New(newConsoleHandler(&stderr, slog.LevelWarn))
	p := &provision.Provisioner{Logger: log}

	code := completeInstall(context.Background(), &stdout, p, opts, manifest, true, true, host, log)
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d", code, exitOK)
	}
	if enableCalls != 0 || disableCalls != 0 {
		t.Errorf("--no-autostart must neither enable nor remove an existing entry: enable=%d disable=%d",
			enableCalls, disableCalls)
	}
	if v, _ := config.Get(dir, config.KeyAutostart); v != "off" {
		t.Errorf("recorded autostart = %q, want \"off\"", v)
	}
	wantHost := pipeproxy.DockerHostFor(pipeproxy.DefaultPipeName)
	if got := docker.contexts[dockerctx.Name]; got != wantHost {
		t.Errorf("docker context %q = %q, want %q", dockerctx.Name, got, wantHost)
	}

	got := decodeSingleJSON(t, stdout.Bytes())
	if got["autostart"] != false {
		t.Errorf("autostart = %v, want false", got["autostart"])
	}
	if got["dockerContext"] != true {
		t.Errorf("dockerContext = %v, want true", got["dockerContext"])
	}
	if stderr.Len() != 0 {
		t.Errorf("unexpected stderr: %q", stderr.String())
	}
}

func TestInstallJSONDowngradesRefusalsToWarnings(t *testing.T) {
	dir := t.TempDir()
	opts := provision.Options{Distro: provision.DefaultDistro, StateDir: dir}
	manifest := sampleManifest(dir)

	docker := &recordingDocker{noCLI: true}
	host := installHost{
		selectPipe:          func() (string, string) { return pipeproxy.FallbackPipeName, "default pipe busy" },
		enableAutostart:     func() error { return errors.New("skrogw.exe missing") },
		registerEventSource: func() error { return errors.New("access denied") },
		dockerCtx:           &dockerctx.Manager{Runner: docker},
	}

	var stdout, stderr bytes.Buffer
	log := slog.New(newConsoleHandler(&stderr, slog.LevelWarn))
	p := &provision.Provisioner{Logger: log}

	code := completeInstall(context.Background(), &stdout, p, opts, manifest, false, true, host, log)
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d (refusals must warn, not fail)", code, exitOK)
	}
	// Intent is recorded as on even when registration failed, so doctor can
	// report the missing logon entry.
	if v, _ := config.Get(dir, config.KeyAutostart); v != "on" {
		t.Errorf("recorded autostart = %q, want \"on\"", v)
	}

	got := decodeSingleJSON(t, stdout.Bytes())
	if got["autostart"] != false {
		t.Errorf("autostart = %v, want false", got["autostart"])
	}
	if got["dockerContext"] != false {
		t.Errorf("dockerContext = %v, want false", got["dockerContext"])
	}
	if got["pipe"] != pipeproxy.FallbackPipeName {
		t.Errorf("pipe = %v, want %q", got["pipe"], pipeproxy.FallbackPipeName)
	}
	if _, ok := got["dockerContextHost"]; ok {
		t.Errorf("dockerContextHost should be omitted when context was not created, got %v", got["dockerContextHost"])
	}

	errOut := stderr.String()
	for _, want := range []string{"autostart not registered", "docker context not created"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr should contain warning %q, got:\n%s", want, errOut)
		}
	}
}

func TestInstallJSONRecordsContextTakeover(t *testing.T) {
	dir := t.TempDir()
	opts := provision.Options{Distro: provision.DefaultDistro, StateDir: dir}
	manifest := sampleManifest(dir)

	prevHost := pipeproxy.DockerHostFor(pipeproxy.FallbackPipeName)
	newHost := pipeproxy.DockerHostFor(pipeproxy.DefaultPipeName)
	docker := &recordingDocker{contexts: map[string]string{dockerctx.Name: prevHost}}
	host := installHost{
		selectPipe:          func() (string, string) { return pipeproxy.DefaultPipeName, "default pipe is free" },
		enableAutostart:     func() error { return nil },
		registerEventSource: func() error { return nil },
		dockerCtx:           &dockerctx.Manager{Runner: docker},
	}

	var stdout, stderr bytes.Buffer
	log := slog.New(newConsoleHandler(&stderr, slog.LevelWarn))
	p := &provision.Provisioner{Logger: log}

	code := completeInstall(context.Background(), &stdout, p, opts, manifest, false, true, host, log)
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d", code, exitOK)
	}
	if docker.contexts[dockerctx.Name] != newHost {
		t.Errorf("context host = %q, want %q", docker.contexts[dockerctx.Name], newHost)
	}
	saved, err := p.ReadManifest(opts)
	if err != nil {
		t.Fatalf("ReadManifest: %v", err)
	}
	if saved.DockerContextHost != newHost || saved.DockerContextPrevious != prevHost {
		t.Errorf("saved manifest context = (%q, prev %q), want (%q, prev %q)",
			saved.DockerContextHost, saved.DockerContextPrevious, newHost, prevHost)
	}

	got := decodeSingleJSON(t, stdout.Bytes())
	if got["dockerContextHost"] != newHost || got["dockerContextPrevious"] != prevHost {
		t.Errorf("JSON context = (%v, prev %v), want (%q, prev %q)",
			got["dockerContextHost"], got["dockerContextPrevious"], newHost, prevHost)
	}
	if !strings.Contains(stderr.String(), "now points at this install") {
		t.Errorf("takeover warning missing from stderr: %q", stderr.String())
	}
}

func TestInstallHumanAndJSONRunSameHostSteps(t *testing.T) {
	dir := t.TempDir()
	opts := provision.Options{Distro: provision.DefaultDistro, StateDir: dir}
	manifest := sampleManifest(dir)

	docker := &recordingDocker{}
	enableCalls := 0
	host := installHost{
		selectPipe:          func() (string, string) { return pipeproxy.DefaultPipeName, "default pipe is free" },
		enableAutostart:     func() error { enableCalls++; return nil },
		registerEventSource: func() error { return nil },
		dockerCtx:           &dockerctx.Manager{Runner: docker},
	}

	var stdout, stderr bytes.Buffer
	log := slog.New(newConsoleHandler(&stderr, slog.LevelInfo))
	p := &provision.Provisioner{WSL: stubInstallWSL{}, Logger: log}

	code := completeInstall(context.Background(), &stdout, p, opts, manifest, false, false, host, log)
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d", code, exitOK)
	}
	if enableCalls != 1 {
		t.Errorf("enableAutostart calls = %d, want 1", enableCalls)
	}
	wantHost := pipeproxy.DockerHostFor(pipeproxy.DefaultPipeName)
	if docker.contexts[dockerctx.Name] != wantHost {
		t.Errorf("context host = %q, want %q", docker.contexts[dockerctx.Name], wantHost)
	}
	if !strings.Contains(stdout.String(), "Engine installed and running.") {
		t.Errorf("human summary missing from stdout:\n%s", stdout.String())
	}
}

func TestInstallFromConfigJSONWiresHostAndEmitsJSONOnly(t *testing.T) {
	t.Run("registers autostart and context by default", func(t *testing.T) {
		dir := t.TempDir()
		opts := provision.Options{Distro: provision.DefaultDistro, StateDir: dir}
		manifest := sampleManifest(dir)

		docker := &recordingDocker{}
		enableCalls, disableCalls := 0, 0
		host := installHost{
			selectPipe:          func() (string, string) { return pipeproxy.DefaultPipeName, "default pipe is free" },
			enableAutostart:     func() error { enableCalls++; return nil },
			disableAutostart:    func() error { disableCalls++; return nil },
			registerEventSource: func() error { return nil },
			dockerCtx:           &dockerctx.Manager{Runner: docker},
		}

		var stdout, stderr bytes.Buffer
		log := slog.New(newConsoleHandler(&stderr, slog.LevelWarn))
		p := &provision.Provisioner{Logger: log}
		f := skrogfile.File{IdleTimeout: "15m"}

		code := finishInstallFromConfig(context.Background(), &stdout, "skrog.yaml", f, p, opts, manifest, false, true, host, log)
		if code != exitOK {
			t.Fatalf("exit code = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
		}
		if enableCalls != 1 || disableCalls != 0 {
			t.Errorf("autostart enable=%d disable=%d, want 1 and 0", enableCalls, disableCalls)
		}
		if v, _ := config.Get(dir, config.KeyIdleTimeout); v != "15m0s" {
			t.Errorf("idle-timeout = %q, want 15m0s", v)
		}
		if v, _ := config.Get(dir, config.KeyAutostart); v != "on" {
			t.Errorf("recorded autostart = %q, want \"on\"", v)
		}
		wantHost := pipeproxy.DockerHostFor(pipeproxy.DefaultPipeName)
		if docker.contexts[dockerctx.Name] != wantHost {
			t.Errorf("docker context = %q, want %q", docker.contexts[dockerctx.Name], wantHost)
		}

		got := decodeSingleJSON(t, stdout.Bytes())
		if got["autostart"] != true || got["dockerContext"] != true {
			t.Errorf("JSON wiring flags = (autostart=%v, dockerContext=%v), want (true, true)",
				got["autostart"], got["dockerContext"])
		}
		if got["dockerContextHost"] != wantHost {
			t.Errorf("dockerContextHost = %v, want %q", got["dockerContextHost"], wantHost)
		}
		if stderr.Len() != 0 {
			t.Errorf("unexpected stderr: %q", stderr.String())
		}
	})

	t.Run("honours --no-autostart", func(t *testing.T) {
		dir := t.TempDir()
		opts := provision.Options{Distro: provision.DefaultDistro, StateDir: dir}
		manifest := sampleManifest(dir)

		docker := &recordingDocker{}
		enableCalls, disableCalls := 0, 0
		host := installHost{
			selectPipe:          func() (string, string) { return pipeproxy.DefaultPipeName, "default pipe is free" },
			enableAutostart:     func() error { enableCalls++; return nil },
			disableAutostart:    func() error { disableCalls++; return nil },
			registerEventSource: func() error { return nil },
			dockerCtx:           &dockerctx.Manager{Runner: docker},
		}

		var stdout, stderr bytes.Buffer
		log := slog.New(newConsoleHandler(&stderr, slog.LevelWarn))
		p := &provision.Provisioner{Logger: log}
		on := true
		f := skrogfile.File{Autostart: &on}

		code := finishInstallFromConfig(context.Background(), &stdout, "skrog.yaml", f, p, opts, manifest, true, true, host, log)
		if code != exitOK {
			t.Fatalf("exit code = %d, want %d", code, exitOK)
		}
		if enableCalls != 0 || disableCalls != 1 {
			t.Errorf("autostart enable=%d disable=%d, want 0 and 1", enableCalls, disableCalls)
		}
		if v, _ := config.Get(dir, config.KeyAutostart); v != "off" {
			t.Errorf("recorded autostart = %q, want \"off\"", v)
		}

		got := decodeSingleJSON(t, stdout.Bytes())
		if got["autostart"] != false || got["dockerContext"] != true {
			t.Errorf("JSON wiring flags = (autostart=%v, dockerContext=%v), want (false, true)",
				got["autostart"], got["dockerContext"])
		}
	})

	t.Run("autostart refusal warns to stderr and still emits JSON only", func(t *testing.T) {
		dir := t.TempDir()
		opts := provision.Options{Distro: provision.DefaultDistro, StateDir: dir}
		manifest := sampleManifest(dir)

		docker := &recordingDocker{}
		host := installHost{
			selectPipe:          func() (string, string) { return pipeproxy.DefaultPipeName, "default pipe is free" },
			enableAutostart:     func() error { return errors.New("skrogw.exe missing") },
			registerEventSource: func() error { return nil },
			dockerCtx:           &dockerctx.Manager{Runner: docker},
		}

		var stdout, stderr bytes.Buffer
		log := slog.New(newConsoleHandler(&stderr, slog.LevelWarn))
		p := &provision.Provisioner{Logger: log}

		code := finishInstallFromConfig(context.Background(), &stdout, "skrog.yaml", skrogfile.File{}, p, opts, manifest, false, true, host, log)
		if code != exitOK {
			t.Fatalf("exit code = %d, want %d", code, exitOK)
		}
		if v, _ := config.Get(dir, config.KeyAutostart); v != "on" {
			t.Errorf("recorded autostart = %q, want \"on\"", v)
		}

		got := decodeSingleJSON(t, stdout.Bytes())
		if got["autostart"] != false || got["dockerContext"] != true {
			t.Errorf("JSON wiring flags = (autostart=%v, dockerContext=%v), want (false, true)",
				got["autostart"], got["dockerContext"])
		}
		if !strings.Contains(stderr.String(), "autostart not registered") {
			t.Errorf("expected autostart warning on stderr, got: %q", stderr.String())
		}
	})

	t.Run("human mode prints convergence line instead of JSON", func(t *testing.T) {
		dir := t.TempDir()
		opts := provision.Options{Distro: provision.DefaultDistro, StateDir: dir}
		manifest := sampleManifest(dir)

		docker := &recordingDocker{}
		host := installHost{
			selectPipe:          func() (string, string) { return pipeproxy.DefaultPipeName, "default pipe is free" },
			enableAutostart:     func() error { return nil },
			registerEventSource: func() error { return nil },
			dockerCtx:           &dockerctx.Manager{Runner: docker},
		}

		var stdout, stderr bytes.Buffer
		log := slog.New(newConsoleHandler(&stderr, slog.LevelInfo))
		p := &provision.Provisioner{Logger: log}

		code := finishInstallFromConfig(context.Background(), &stdout, "skrog.yaml", skrogfile.File{}, p, opts, manifest, false, false, host, log)
		if code != exitOK {
			t.Fatalf("exit code = %d, want %d", code, exitOK)
		}
		if !strings.Contains(stdout.String(), "Install converged from skrog.yaml.") {
			t.Errorf("unexpected human stdout: %q", stdout.String())
		}
	})
}

func TestInstallFromConfigUsesRunningSupervisorEndpoint(t *testing.T) {
	t.Run("running supervisor endpoint wins over pipe probing in json and human modes", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			asJSON bool
		}{
			{name: "json", asJSON: true},
			{name: "human", asJSON: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				lock, err := supervise.Acquire(dir)
				if err != nil {
					t.Fatalf("supervise.Acquire: %v", err)
				}
				defer lock.Close()
				if err := supervise.WriteEndpoint(dir, supervise.Endpoint{
					Pipe:   pipeproxy.DefaultPipeName,
					Reason: "default pipe is free",
				}); err != nil {
					t.Fatalf("supervise.WriteEndpoint: %v", err)
				}

				opts := provision.Options{Distro: provision.DefaultDistro, StateDir: dir}
				wantHost := pipeproxy.DockerHostFor(pipeproxy.DefaultPipeName)
				manifest := sampleManifest(dir)
				manifest.DockerContextHost = wantHost

				docker := &recordingDocker{contexts: map[string]string{dockerctx.Name: wantHost}}
				// Simulate SelectPipeName seeing our own supervisor holding the
				// default pipe and falling back to skrog_engine.
				host := installHost{
					selectPipe:          func() (string, string) { return pipeproxy.FallbackPipeName, "default pipe busy" },
					enableAutostart:     func() error { return nil },
					registerEventSource: func() error { return nil },
					dockerCtx:           &dockerctx.Manager{Runner: docker},
				}

				var stdout, stderr bytes.Buffer
				log := slog.New(newConsoleHandler(&stderr, slog.LevelWarn))
				p := &provision.Provisioner{Logger: log}

				code := finishInstallFromConfig(context.Background(), &stdout, "skrog.yaml", skrogfile.File{}, p, opts, manifest, false, tc.asJSON, host, log)
				if code != exitOK {
					t.Fatalf("exit code = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
				}
				if got := docker.contexts[dockerctx.Name]; got != wantHost {
					t.Errorf("docker context = %q, want %q (must use running supervisor endpoint, not fallback)", got, wantHost)
				}
				saved, err := p.ReadManifest(opts)
				if err != nil {
					t.Fatalf("ReadManifest: %v", err)
				}
				if saved.DockerContextHost != wantHost {
					t.Errorf("saved DockerContextHost = %q, want %q", saved.DockerContextHost, wantHost)
				}
				if saved.DockerContextPrevious != "" {
					t.Errorf("saved DockerContextPrevious = %q, want empty", saved.DockerContextPrevious)
				}
				if stderr.Len() != 0 {
					t.Errorf("unexpected stderr: %q", stderr.String())
				}
				if tc.asJSON {
					got := decodeSingleJSON(t, stdout.Bytes())
					if got["pipe"] != pipeproxy.DefaultPipeName {
						t.Errorf("pipe = %v, want %q", got["pipe"], pipeproxy.DefaultPipeName)
					}
					if got["dockerHost"] != wantHost {
						t.Errorf("dockerHost = %v, want %q", got["dockerHost"], wantHost)
					}
					if got["dockerContextHost"] != wantHost {
						t.Errorf("dockerContextHost = %v, want %q", got["dockerContextHost"], wantHost)
					}
				}
			})
		}
	})

	t.Run("ignores stale endpoint record when supervisor lock is not held", func(t *testing.T) {
		dir := t.TempDir()
		if err := supervise.WriteEndpoint(dir, supervise.Endpoint{
			Pipe:   pipeproxy.DefaultPipeName,
			Reason: "default pipe is free",
		}); err != nil {
			t.Fatalf("supervise.WriteEndpoint: %v", err)
		}

		opts := provision.Options{Distro: provision.DefaultDistro, StateDir: dir}
		manifest := sampleManifest(dir)
		docker := &recordingDocker{}
		host := installHost{
			selectPipe:          func() (string, string) { return pipeproxy.FallbackPipeName, "default pipe busy" },
			enableAutostart:     func() error { return nil },
			registerEventSource: func() error { return nil },
			dockerCtx:           &dockerctx.Manager{Runner: docker},
		}

		var stdout, stderr bytes.Buffer
		log := slog.New(newConsoleHandler(&stderr, slog.LevelWarn))
		p := &provision.Provisioner{Logger: log}

		code := finishInstallFromConfig(context.Background(), &stdout, "skrog.yaml", skrogfile.File{}, p, opts, manifest, false, true, host, log)
		if code != exitOK {
			t.Fatalf("exit code = %d, want %d", code, exitOK)
		}
		wantHost := pipeproxy.DockerHostFor(pipeproxy.FallbackPipeName)
		if got := docker.contexts[dockerctx.Name]; got != wantHost {
			t.Errorf("docker context = %q, want %q", got, wantHost)
		}
		got := decodeSingleJSON(t, stdout.Bytes())
		if got["pipe"] != pipeproxy.FallbackPipeName {
			t.Errorf("pipe = %v, want %q", got["pipe"], pipeproxy.FallbackPipeName)
		}
	})
}

func TestWireDockerContextPreviousOwnership(t *testing.T) {
	t.Run("own earlier endpoint is not recorded as previous", func(t *testing.T) {
		dir := t.TempDir()
		opts := provision.Options{Distro: provision.DefaultDistro, StateDir: dir}
		ownOld := pipeproxy.DockerHostFor(pipeproxy.DefaultPipeName)
		newHost := pipeproxy.DockerHostFor(pipeproxy.FallbackPipeName)

		manifest := sampleManifest(dir)
		manifest.DockerContextHost = ownOld
		docker := &recordingDocker{contexts: map[string]string{dockerctx.Name: ownOld}}

		var stderr bytes.Buffer
		log := slog.New(newConsoleHandler(&stderr, slog.LevelWarn))
		p := &provision.Provisioner{Logger: log}

		if !wireDockerContext(context.Background(), p, opts, manifest, newHost, &dockerctx.Manager{Runner: docker}, log) {
			t.Fatal("wireDockerContext = false, want true")
		}
		saved, err := p.ReadManifest(opts)
		if err != nil {
			t.Fatalf("ReadManifest: %v", err)
		}
		if saved.DockerContextHost != newHost {
			t.Errorf("DockerContextHost = %q, want %q", saved.DockerContextHost, newHost)
		}
		if saved.DockerContextPrevious != "" {
			t.Errorf("DockerContextPrevious = %q, want empty (must not record own earlier endpoint)", saved.DockerContextPrevious)
		}
		if stderr.Len() != 0 {
			t.Errorf("unexpected takeover warning for own earlier endpoint: %q", stderr.String())
		}
	})

	t.Run("already recorded foreign endpoint survives re-run", func(t *testing.T) {
		dir := t.TempDir()
		opts := provision.Options{Distro: provision.DefaultDistro, StateDir: dir}
		foreignHost := "npipe:////./pipe/other_install"
		ownOld := pipeproxy.DockerHostFor(pipeproxy.FallbackPipeName)
		newHost := pipeproxy.DockerHostFor(pipeproxy.DefaultPipeName)

		manifest := sampleManifest(dir)
		manifest.DockerContextHost = ownOld
		manifest.DockerContextPrevious = foreignHost
		docker := &recordingDocker{contexts: map[string]string{dockerctx.Name: ownOld}}

		var stderr bytes.Buffer
		log := slog.New(newConsoleHandler(&stderr, slog.LevelWarn))
		p := &provision.Provisioner{Logger: log}

		if !wireDockerContext(context.Background(), p, opts, manifest, newHost, &dockerctx.Manager{Runner: docker}, log) {
			t.Fatal("wireDockerContext = false, want true")
		}
		saved, err := p.ReadManifest(opts)
		if err != nil {
			t.Fatalf("ReadManifest: %v", err)
		}
		if saved.DockerContextHost != newHost {
			t.Errorf("DockerContextHost = %q, want %q", saved.DockerContextHost, newHost)
		}
		if saved.DockerContextPrevious != foreignHost {
			t.Errorf("DockerContextPrevious = %q, want %q (prior foreign endpoint must survive)", saved.DockerContextPrevious, foreignHost)
		}
		if stderr.Len() != 0 {
			t.Errorf("unexpected stderr: %q", stderr.String())
		}
	})

	t.Run("own served-pipe endpoint is not recorded as previous", func(t *testing.T) {
		dir := t.TempDir()
		customPipe := `\\.\pipe\skrog-custom`
		if err := supervise.WriteServedPipe(dir, customPipe); err != nil {
			t.Fatalf("WriteServedPipe: %v", err)
		}

		opts := provision.Options{Distro: provision.DefaultDistro, StateDir: dir}
		newHost := pipeproxy.DockerHostFor(pipeproxy.DefaultPipeName)
		manifest := sampleManifest(dir)
		manifest.DockerContextHost = newHost
		docker := &recordingDocker{contexts: map[string]string{dockerctx.Name: pipeproxy.DockerHostFor(customPipe)}}

		var stderr bytes.Buffer
		log := slog.New(newConsoleHandler(&stderr, slog.LevelWarn))
		p := &provision.Provisioner{Logger: log}

		if !wireDockerContext(context.Background(), p, opts, manifest, newHost, &dockerctx.Manager{Runner: docker}, log) {
			t.Fatal("wireDockerContext = false, want true")
		}
		saved, err := p.ReadManifest(opts)
		if err != nil {
			t.Fatalf("ReadManifest: %v", err)
		}
		if saved.DockerContextPrevious != "" {
			t.Errorf("DockerContextPrevious = %q, want empty (must not record own served pipe)", saved.DockerContextPrevious)
		}
		if stderr.Len() != 0 {
			t.Errorf("unexpected stderr: %q", stderr.String())
		}
	})

	t.Run("foreign endpoint on re-run is recorded as previous", func(t *testing.T) {
		dir := t.TempDir()
		opts := provision.Options{Distro: provision.DefaultDistro, StateDir: dir}
		ownOld := pipeproxy.DockerHostFor(pipeproxy.DefaultPipeName)
		foreignHost := "npipe:////./pipe/other_install"
		newHost := pipeproxy.DockerHostFor(pipeproxy.FallbackPipeName)

		manifest := sampleManifest(dir)
		manifest.DockerContextHost = ownOld
		docker := &recordingDocker{contexts: map[string]string{dockerctx.Name: foreignHost}}

		var stderr bytes.Buffer
		log := slog.New(newConsoleHandler(&stderr, slog.LevelWarn))
		p := &provision.Provisioner{Logger: log}

		if !wireDockerContext(context.Background(), p, opts, manifest, newHost, &dockerctx.Manager{Runner: docker}, log) {
			t.Fatal("wireDockerContext = false, want true")
		}
		saved, err := p.ReadManifest(opts)
		if err != nil {
			t.Fatalf("ReadManifest: %v", err)
		}
		if saved.DockerContextHost != newHost || saved.DockerContextPrevious != foreignHost {
			t.Errorf("saved context = (%q, prev %q), want (%q, prev %q)",
				saved.DockerContextHost, saved.DockerContextPrevious, newHost, foreignHost)
		}
		if !strings.Contains(stderr.String(), "now points at this install") {
			t.Errorf("expected takeover warning on stderr, got: %q", stderr.String())
		}
	})
}
