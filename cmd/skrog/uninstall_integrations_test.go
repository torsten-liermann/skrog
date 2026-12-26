package main

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wslkit/skrog/internal/integrate"
	"github.com/wslkit/skrog/internal/provision"
	"github.com/wslkit/skrog/internal/wsl"
)

// integrateWSL records Execs and serves a fixed distro list for
// unwireIntegrations tests.
type integrateWSL struct {
	wsl.WSL
	distros []wsl.Distro
	execs   [][]string
}

func (f *integrateWSL) List(context.Context) ([]wsl.Distro, error) {
	return f.distros, nil
}

func (f *integrateWSL) Exec(_ context.Context, distro, user string, args ...string) (string, error) {
	f.execs = append(f.execs, append([]string{distro, user}, args...))
	return "", nil
}

// `skrog uninstall` without --state-dir used to pass the empty opts.StateDir
// to integrate.Manager, which silently read the working directory, found
// nothing, and left /etc/profile.d/skrog.sh and skrog-relay in the user's own
// distros while deleting integrations.json afterwards.
func TestUnwireIntegrationsResolvesDefaultStateDir(t *testing.T) {
	localAppData := t.TempDir()
	t.Setenv("LOCALAPPDATA", localAppData)
	t.Chdir(t.TempDir())

	resolvedDir := filepath.Join(localAppData, "Skrog")
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	fake := &integrateWSL{
		distros: []wsl.Distro{
			{Name: "Ubuntu", Version: 2},
			{Name: "skrog-engine", Version: 2},
		},
	}

	// Record an integration in the default state directory, the way
	// `skrog wsl-integrate` does when --state-dir is omitted.
	setup := &integrate.Manager{WSL: fake, StateDir: resolvedDir, Logger: quiet}
	if err := setup.Integrate(context.Background(), "Ubuntu", "skrog-engine", "/mnt/wsl/skrog-engine/docker.sock"); err != nil {
		t.Fatalf("Integrate: %v", err)
	}
	fake.execs = nil

	// Uninstall with no --state-dir: opts.StateDir is empty.
	unwireIntegrations(context.Background(), provision.Options{}, fake, quiet)

	if len(fake.execs) != 1 {
		t.Fatalf("unwire ran %d WSL commands, want 1: %v", len(fake.execs), fake.execs)
	}
	got := strings.Join(fake.execs[0], " ")
	if fake.execs[0][0] != "Ubuntu" || !strings.Contains(got, "rm -f "+integrate.ProfilePath) {
		t.Errorf("unwire exec = %q; want removal of %s in Ubuntu", got, integrate.ProfilePath)
	}
	if remaining, err := setup.List(); err != nil || len(remaining) != 0 {
		t.Errorf("integrations remaining after unwire = %v, %v; want empty", remaining, err)
	}
}

func TestUnwireIntegrationsHonoursExplicitStateDir(t *testing.T) {
	localAppData := t.TempDir()
	t.Setenv("LOCALAPPDATA", localAppData)
	explicitDir := t.TempDir()

	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	fake := &integrateWSL{
		distros: []wsl.Distro{
			{Name: "Ubuntu", Version: 2},
			{Name: "Debian", Version: 2},
			{Name: "skrog-engine", Version: 2},
		},
	}

	defaultMgr := &integrate.Manager{WSL: fake, StateDir: filepath.Join(localAppData, "Skrog"), Logger: quiet}
	if err := defaultMgr.Integrate(context.Background(), "Ubuntu", "skrog-engine", "/s"); err != nil {
		t.Fatalf("Integrate default: %v", err)
	}
	explicitMgr := &integrate.Manager{WSL: fake, StateDir: explicitDir, Logger: quiet}
	if err := explicitMgr.Integrate(context.Background(), "Debian", "skrog-engine", "/s"); err != nil {
		t.Fatalf("Integrate explicit: %v", err)
	}
	fake.execs = nil

	unwireIntegrations(context.Background(), provision.Options{StateDir: explicitDir}, fake, quiet)

	if len(fake.execs) != 1 || fake.execs[0][0] != "Debian" {
		t.Fatalf("unwire execs = %v; want only Debian", fake.execs)
	}
	if remaining, err := explicitMgr.List(); err != nil || len(remaining) != 0 {
		t.Errorf("explicit integrations remaining = %v, %v; want empty", remaining, err)
	}
	if remaining, err := defaultMgr.List(); err != nil || len(remaining) != 1 || remaining[0] != "Ubuntu" {
		t.Errorf("default install integrations touched = %v, %v; want [Ubuntu]", remaining, err)
	}
}
