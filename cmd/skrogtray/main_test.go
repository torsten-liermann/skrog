//go:build windows

package main

import (
	"testing"

	"github.com/wslkit/skrog/internal/buildinfo"
)

func TestReleasesPageFollowsBuildRepo(t *testing.T) {
	if got, want := releasesPage(), "https://github.com/wslkit/skrog/releases"; got != want {
		t.Fatalf("default releasesPage() = %q, want %q", got, want)
	}

	orig := buildinfo.Repo
	t.Cleanup(func() { buildinfo.Repo = orig })
	buildinfo.Repo = "example/skrog-fork"

	if got, want := releasesPage(), "https://github.com/example/skrog-fork/releases"; got != want {
		t.Errorf("fork releasesPage() = %q, want %q", got, want)
	}
}
