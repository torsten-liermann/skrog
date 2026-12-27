package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/wslkit/skrog/internal/autostart"
	"github.com/wslkit/skrog/internal/provision"
	"github.com/wslkit/skrog/internal/selfexe"
	"github.com/wslkit/skrog/internal/supervise"
	tgt "github.com/wslkit/skrog/internal/target"
)

// installerRecordName records which engine state directories had a running
// supervisor when `skrog installer stop` ran, so `skrog installer start` can
// bring those exact supervisors back after the MSI replaces the binaries.
const installerRecordName = "installer-stopped.json"

type installerRecord struct {
	StateDirs []string `json:"state_dirs"`
}

// runInstaller is the hidden `skrog installer stop|start|remove` command
// called by the Windows Installer (MSI) via skrogw.exe during install,
// upgrade, reinstall, and uninstall.
func runInstaller(args []string) int {
	fs := flag.NewFlagSet("installer", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "", "override Skrog's state directory")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: skrog installer stop|start|remove [--state-dir <dir>]")
	}
	pos, err := parseInterleaved(fs, args)
	if err != nil || len(pos) != 1 {
		fs.Usage()
		return exitUsage
	}

	base := targetBase(*stateDir)
	ops := liveInstallerOps()

	switch pos[0] {
	case "stop":
		return installerStop(base, ops)
	case "start":
		return installerStart(base, ops)
	case "remove":
		return installerRemove(base, ops)
	default:
		fs.Usage()
		return exitUsage
	}
}

// installerOps indirects the machine-facing operations so the three MSI verbs
// can be tested without real supervisors, WSL distros, or registry writes.
type installerOps struct {
	held           func(dir string) bool
	stopSupervisor func(dir string) error
	recycle        func(dir string) int
	start          func(dir string) error
	engineRunning  func(dir string) bool
	stopEngine     func(dir string) int
	disableAuto    func(dir string) error
}

func liveInstallerOps() installerOps {
	p := &provision.Provisioner{Logger: cliLogger(false)}
	return installerOps{
		held:           supervise.Held,
		stopSupervisor: stopSupervisor,
		recycle:        recycleSupervisor,
		// Only the supervisor, not `skrog start`: that asks for a running
		// engine, and an update must not bring back one the user had stopped
		// or that was idle. The new supervisor reads the state from disk.
		start: func(dir string) error { return spawnSupervisor(dir, "") },

		engineRunning: func(dir string) bool {
			opts := provision.Options{StateDir: dir}
			target, ok := resolveEngineTarget(p, opts)
			if !ok {
				return false
			}
			opts.Distro = target.Distro
			ctx, cancel := context.WithTimeout(context.Background(), stopProbeTimeout)
			defer cancel()
			running, err := p.DistroRunning(ctx, opts)
			return err == nil && running
		},
		stopEngine: func(dir string) int {
			opts := provision.Options{StateDir: dir}
			if _, ok := resolveEngineTarget(p, opts); !ok {
				// No installed engine in dir, but a supervisor may still hold
				// the binaries open and must be stopped before file removal.
				if supervise.Held(dir) {
					if err := stopSupervisor(dir); err != nil {
						fmt.Fprintf(os.Stderr, "skrog: %v\n", err)
						return exitError
					}
				}
				return exitOK
			}
			return stopEngine(p, opts, defaultStopTimeout, true)
		},
		disableAuto: disableInstallerAutostart,
	}
}

// disableInstallerAutostart removes the logon Run entry for dir if it starts
// this installation, without touching Skrog's settings file. An entry another
// copy of Skrog registered stays.
func disableInstallerAutostart(dir string) error {
	exe, err := selfexe.Path()
	if err != nil {
		exe, err = os.Executable()
		if err != nil {
			return err
		}
	}
	installDir := filepath.Dir(exe)
	if name, named := tgt.NameOf(dir); named {
		_, err = autostart.DisableEngineIfOwned(name, installDir)
		return err
	}
	_, err = autostart.DisableIfOwned(installDir)
	return err
}

// installerStop stops every running supervisor (leaving containers running,
// as `skrog upgrade --apply` does) and records its state dir in a small JSON
// file in base so `installer start` can bring it back after file replacement.
func installerStop(base string, ops installerOps) int {
	var stopped []string
	code := exitOK
	for _, dir := range engineStateDirs(base) {
		if !ops.held(dir) {
			continue
		}
		if err := ops.stopSupervisor(dir); err != nil {
			fmt.Fprintf(os.Stderr, "skrog: %v\n", err)
			if code == exitOK {
				code = exitError
			}
			continue
		}
		stopped = append(stopped, dir)
	}
	if len(stopped) == 0 {
		return code
	}
	if err := writeInstallerRecord(base, stopped); err != nil {
		fmt.Fprintf(os.Stderr, "skrog: %v\n", err)
		return exitError
	}
	return code
}

// installerStart restarts every supervisor recorded by `installer stop`, plus
// any supervisor still held from an older version that did not know `installer
// stop`, onto this binary, then deletes the record.
func installerStart(base string, ops installerOps) int {
	recorded, err := readInstallerRecord(base)
	if err != nil {
		fmt.Fprintf(os.Stderr, "skrog: reading installer record: %v\n", err)
	}
	if err := removeInstallerRecord(base); err != nil {
		fmt.Fprintf(os.Stderr, "skrog: removing installer record: %v\n", err)
	}

	seen := make(map[string]bool)
	code := exitOK

	for _, dir := range recorded {
		if dir == "" {
			continue
		}
		key := installerDirKey(dir)
		if seen[key] {
			continue
		}
		seen[key] = true

		if ops.held(dir) {
			if c := restartOntoNewBinary(supervisorRestart{
				held:    func() bool { return true },
				recycle: func() int { return ops.recycle(dir) },
				start:   func() error { return ops.start(dir) },
				scope:   stateDirFlag(dir),
			}); c != exitOK && code == exitOK {
				code = c
			}
			continue
		}
		if err := ops.start(dir); err != nil {
			fmt.Fprintf(os.Stderr,
				"skrog: the binaries are new but the supervisor did not come back (%v); run `skrog start%s`\n",
				err, stateDirFlag(dir))
			if code == exitOK {
				code = exitError
			}
		}
	}

	for _, dir := range engineStateDirs(base) {
		key := installerDirKey(dir)
		if seen[key] {
			continue
		}
		seen[key] = true
		if c := restartOntoNewBinary(supervisorRestart{
			held:    func() bool { return ops.held(dir) },
			recycle: func() int { return ops.recycle(dir) },
			start:   func() error { return ops.start(dir) },
			scope:   stateDirFlag(dir),
		}); c != exitOK && code == exitOK {
			code = c
		}
	}
	return code
}

// installerRemove stops every running engine and its supervisor cleanly and
// disables autostart if enabled, without touching distros, images, volumes or
// settings.
func installerRemove(base string, ops installerOps) int {
	code := exitOK
	for _, dir := range engineStateDirs(base) {
		if ops.held(dir) || ops.engineRunning(dir) {
			if c := ops.stopEngine(dir); c != exitOK && code == exitOK {
				code = c
			}
		}
		if err := ops.disableAuto(dir); err != nil {
			fmt.Fprintf(os.Stderr, "skrog: %v\n", err)
			if code == exitOK {
				code = exitError
			}
		}
	}
	return code
}

func installerRecordPath(base string) string {
	return filepath.Join(base, installerRecordName)
}

func installerDirKey(dir string) string {
	return strings.ToLower(filepath.Clean(dir))
}

func writeInstallerRecord(base string, dirs []string) error {
	if err := os.MkdirAll(base, 0o755); err != nil {
		return fmt.Errorf("creating state dir: %w", err)
	}
	b, err := json.Marshal(installerRecord{StateDirs: dirs})
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp, err := os.CreateTemp(base, installerRecordName+".tmp-*")
	if err != nil {
		return fmt.Errorf("creating installer record: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("writing installer record: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("closing installer record: %w", err)
	}
	if err := os.Rename(tmpPath, installerRecordPath(base)); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("committing installer record: %w", err)
	}
	return nil
}

func readInstallerRecord(base string) ([]string, error) {
	b, err := os.ReadFile(installerRecordPath(base))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec installerRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, err
	}
	return rec.StateDirs, nil
}

func removeInstallerRecord(base string) error {
	err := os.Remove(installerRecordPath(base))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
