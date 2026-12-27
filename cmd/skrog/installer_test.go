package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	tgt "github.com/wslkit/skrog/internal/target"
)

func makeTestEngines(t *testing.T, names ...string) (base string, byName map[string]string) {
	t.Helper()
	base = t.TempDir()
	byName = map[string]string{"": base}
	for _, n := range names {
		dir := tgt.For(base, n).StateDir
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		byName[n] = dir
	}
	return base, byName
}

func TestInstallerCommandIsHiddenFromHelp(t *testing.T) {
	for _, c := range commands() {
		if c.name == "installer" {
			t.Fatal("installer is MSI plumbing and must not appear in commands() / help")
		}
	}
	if _, ok := subcommands["installer"]; ok {
		t.Fatal("installer must not appear in subcommands")
	}
}

func TestInstallerStopStopsOnlyHeldSupervisorsAndRecordsThem(t *testing.T) {
	base, dirs := makeTestEngines(t, "api", "web")
	held := map[string]bool{
		dirs[""]:    true,
		dirs["api"]: false,
		dirs["web"]: true,
	}

	var stopped []string
	code := installerStop(base, installerOps{
		held: func(dir string) bool { return held[dir] },
		stopSupervisor: func(dir string) error {
			stopped = append(stopped, dir)
			held[dir] = false
			return nil
		},
	})
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d", code, exitOK)
	}

	want := []string{dirs[""], dirs["web"]}
	if !reflect.DeepEqual(stopped, want) {
		t.Errorf("stopped = %v, want %v", stopped, want)
	}

	recorded, err := readInstallerRecord(base)
	if err != nil {
		t.Fatalf("readInstallerRecord: %v", err)
	}
	if !reflect.DeepEqual(recorded, want) {
		t.Errorf("recorded = %v, want %v", recorded, want)
	}
}

func TestInstallerStopWritesNoFileWhenNothingIsHeld(t *testing.T) {
	base := filepath.Join(t.TempDir(), "state")

	code := installerStop(base, installerOps{
		held: func(string) bool { return false },
		stopSupervisor: func(dir string) error {
			t.Errorf("stopped a supervisor that was not held: %s", dir)
			return nil
		},
	})
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d", code, exitOK)
	}
	if _, err := os.Stat(installerRecordPath(base)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected no record file, got stat err = %v", err)
	}
	if _, err := os.Stat(base); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected base dir not to be created when nothing is held, got stat err = %v", err)
	}
}

func TestInstallerStopContinuesWhenOneEngineFails(t *testing.T) {
	base, dirs := makeTestEngines(t, "api", "web")
	held := map[string]bool{
		dirs[""]:    true,
		dirs["api"]: true,
		dirs["web"]: true,
	}

	code := installerStop(base, installerOps{
		held: func(dir string) bool { return held[dir] },
		stopSupervisor: func(dir string) error {
			if dir == dirs["api"] {
				return errors.New("timed out")
			}
			held[dir] = false
			return nil
		},
	})
	if code != exitError {
		t.Fatalf("exit code = %d, want %d", code, exitError)
	}

	recorded, err := readInstallerRecord(base)
	if err != nil {
		t.Fatalf("readInstallerRecord: %v", err)
	}
	want := []string{dirs[""], dirs["web"]}
	if !reflect.DeepEqual(recorded, want) {
		t.Errorf("recorded = %v, want %v", recorded, want)
	}
}

func TestInstallerStartRestartsRecordedAndStillHeldAndDeletesRecord(t *testing.T) {
	base, dirs := makeTestEngines(t, "api", "old", "stopped")

	// Base and "api" were stopped by `installer stop`; "old" is still held
	// (e.g. from an earlier version that did not know `installer stop`);
	// "stopped" was neither recorded nor held and must stay untouched.
	if err := writeInstallerRecord(base, []string{dirs[""], dirs["api"]}); err != nil {
		t.Fatal(err)
	}
	held := map[string]bool{
		dirs[""]:        false,
		dirs["api"]:     false,
		dirs["old"]:     true,
		dirs["stopped"]: false,
	}

	var recycled, started []string
	code := installerStart(base, installerOps{
		held: func(dir string) bool { return held[dir] },
		recycle: func(dir string) int {
			recycled = append(recycled, dir)
			held[dir] = false
			return exitOK
		},
		start: func(dir string) error {
			started = append(started, dir)
			return nil
		},
	})
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d", code, exitOK)
	}
	if !reflect.DeepEqual(recycled, []string{dirs["old"]}) {
		t.Errorf("recycled = %v, want [%s]", recycled, dirs["old"])
	}
	wantStarted := []string{dirs[""], dirs["api"], dirs["old"]}
	if !reflect.DeepEqual(started, wantStarted) {
		t.Errorf("started = %v, want %v", started, wantStarted)
	}
	if _, err := os.Stat(installerRecordPath(base)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("record file survived installer start: stat err = %v", err)
	}
}

func TestInstallerStartRecyclesRecordedDirThatBecameHeldAgain(t *testing.T) {
	base, dirs := makeTestEngines(t)
	if err := writeInstallerRecord(base, []string{dirs[""]}); err != nil {
		t.Fatal(err)
	}

	var events []string
	code := installerStart(base, installerOps{
		held: func(dir string) bool { return dir == dirs[""] },
		recycle: func(dir string) int {
			events = append(events, "recycle:"+dir)
			return exitOK
		},
		start: func(dir string) error {
			events = append(events, "start:"+dir)
			return nil
		},
	})
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d", code, exitOK)
	}
	want := []string{"recycle:" + dirs[""], "start:" + dirs[""]}
	if !reflect.DeepEqual(events, want) {
		t.Errorf("events = %v, want %v", events, want)
	}
}

func TestInstallerStartIsANoOpWhenNothingRecordedOrHeld(t *testing.T) {
	base, _ := makeTestEngines(t, "api")

	code := installerStart(base, installerOps{
		held: func(string) bool { return false },
		recycle: func(dir string) int {
			t.Errorf("recycled %s when nothing was held", dir)
			return exitOK
		},
		start: func(dir string) error {
			t.Errorf("started %s when nothing was recorded or held", dir)
			return nil
		},
	})
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d", code, exitOK)
	}
}

func TestInstallerRemoveStopsRunningEnginesDisablesAutostartAndDeletesNothing(t *testing.T) {
	base, dirs := makeTestEngines(t, "api", "idle")

	// Seed settings, manifest, and user data in the state dirs to prove
	// remove never deletes anything on disk.
	sentinelFiles := []string{
		filepath.Join(dirs[""], "settings.json"),
		filepath.Join(dirs[""], "install.json"),
		filepath.Join(dirs[""], "distro", "ext4.vhdx"),
		filepath.Join(dirs["api"], "settings.json"),
		filepath.Join(dirs["idle"], "settings.json"),
	}
	for _, f := range sentinelFiles {
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("keep"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Default has a running supervisor, "api" has a running engine without a
	// supervisor, and "idle" has neither running.
	var stoppedEngines, disabledAuto []string
	code := installerRemove(base, installerOps{
		held:          func(dir string) bool { return dir == dirs[""] },
		engineRunning: func(dir string) bool { return dir == dirs["api"] },
		stopEngine: func(dir string) int {
			stoppedEngines = append(stoppedEngines, dir)
			return exitOK
		},
		disableAuto: func(dir string) error {
			disabledAuto = append(disabledAuto, dir)
			return nil
		},
	})
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d", code, exitOK)
	}

	wantStopped := []string{dirs[""], dirs["api"]}
	if !reflect.DeepEqual(stoppedEngines, wantStopped) {
		t.Errorf("stoppedEngines = %v, want %v", stoppedEngines, wantStopped)
	}
	wantAuto := []string{dirs[""], dirs["api"], dirs["idle"]}
	if !reflect.DeepEqual(disabledAuto, wantAuto) {
		t.Errorf("disabledAuto = %v, want %v", disabledAuto, wantAuto)
	}

	for _, f := range sentinelFiles {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Errorf("remove deleted or broke %s: %v", f, err)
			continue
		}
		if string(data) != "keep" {
			t.Errorf("remove modified %s: got %q, want %q", f, data, "keep")
		}
	}
}

func TestInstallerRemoveEmptyStateIsNoOp(t *testing.T) {
	base := filepath.Join(t.TempDir(), "state")

	var disabled []string
	code := installerRemove(base, installerOps{
		held:          func(string) bool { return false },
		engineRunning: func(string) bool { return false },
		stopEngine: func(dir string) int {
			t.Errorf("stopEngine called on non-running %s", dir)
			return exitOK
		},
		disableAuto: func(dir string) error {
			disabled = append(disabled, dir)
			return nil
		},
	})
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d", code, exitOK)
	}
	if !reflect.DeepEqual(disabled, []string{base}) {
		t.Errorf("disabled = %v, want [%s]", disabled, base)
	}
	if _, err := os.Stat(base); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("remove created non-existent state dir: stat err = %v", err)
	}
}
