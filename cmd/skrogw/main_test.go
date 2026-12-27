package main

import (
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/windows"
)

func TestParseLaunchArgsSupervise(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []string
		want []string
	}{
		{"no args", nil, []string{"supervise"}},
		{"state dir", []string{"--state-dir", `C:\Skrog`}, []string{"supervise", "--state-dir", `C:\Skrog`}},
		{"pipe flag", []string{"--pipe", "custom"}, []string{"supervise", "--pipe", "custom"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mode, got, err := parseLaunchArgs(tc.in)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if mode != modeSupervise {
				t.Fatalf("mode = %v, want modeSupervise", mode)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("args = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestParseLaunchArgsInstaller(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []string
		want []string
	}{
		{"stop", []string{"--installer", "stop"}, []string{"installer", "stop"}},
		{"start", []string{"--installer", "start"}, []string{"installer", "start"}},
		{"remove", []string{"--installer", "remove"}, []string{"installer", "remove"}},
		{"equals form", []string{"--installer=stop"}, []string{"installer", "stop"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mode, got, err := parseLaunchArgs(tc.in)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if mode != modeInstaller {
				t.Fatalf("mode = %v, want modeInstaller", mode)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("args = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestParseLaunchArgsRejectsBadInstallerUsage(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []string
	}{
		{"missing verb", []string{"--installer"}},
		{"unknown verb", []string{"--installer", "bogus"}},
		{"empty equals", []string{"--installer="}},
		{"extra arg", []string{"--installer", "stop", "--extra"}},
		{"equals with extra arg", []string{"--installer=stop", "extra"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := parseLaunchArgs(tc.in); err == nil {
				t.Errorf("parseLaunchArgs(%v) succeeded, want error", tc.in)
			}
		})
	}
}

func TestInstallerCmdHidesWindowAndUsesOwnDir(t *testing.T) {
	skrog := filepath.Join(`C:\Users\alice\AppData\Local\Programs\skrog`, "skrog.exe")
	cmd := installerCmd(skrog, []string{"installer", "stop"})

	if cmd.Dir != filepath.Dir(skrog) {
		t.Errorf("cmd.Dir = %q, want %q", cmd.Dir, filepath.Dir(skrog))
	}
	wantArgs := []string{skrog, "installer", "stop"}
	if !reflect.DeepEqual(cmd.Args, wantArgs) {
		t.Errorf("cmd.Args = %v, want %v", cmd.Args, wantArgs)
	}
	if cmd.SysProcAttr == nil {
		t.Fatal("cmd.SysProcAttr is nil; MSI custom action would flash a console window")
	}
	if !cmd.SysProcAttr.HideWindow {
		t.Error("HideWindow not set")
	}
	if cmd.SysProcAttr.CreationFlags&windows.CREATE_NO_WINDOW == 0 {
		t.Errorf("CREATE_NO_WINDOW not set (flags = %#x)", cmd.SysProcAttr.CreationFlags)
	}
}
