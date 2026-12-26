package buildinfo

import "testing"

// TestConfiguredRepoIsValid validates the build's stamped Repo value so a
// malformed -ldflags override fails clearly in tests rather than at run time.
func TestConfiguredRepoIsValid(t *testing.T) {
	if err := Validate(); err != nil {
		t.Fatal(err)
	}
}

// TestDefaultValuesPinned pins the exact values an unflagged upstream build
// produces, ensuring nothing changes when -ldflags is not passed.
func TestDefaultValuesPinned(t *testing.T) {
	if DefaultRepo != "wslkit/skrog" {
		t.Errorf("DefaultRepo = %q, want %q", DefaultRepo, "wslkit/skrog")
	}
	if Repo != "wslkit/skrog" {
		t.Fatalf("Repo = %q, want %q", Repo, "wslkit/skrog")
	}
	if !IsDefault() {
		t.Error("IsDefault() = false for default Repo")
	}
	if got := NonDefaultRepo(); got != "" {
		t.Errorf("NonDefaultRepo() = %q, want empty", got)
	}
	if got, want := ReleasesAPIURL(), "https://api.github.com/repos/wslkit/skrog/releases?per_page=30"; got != want {
		t.Errorf("ReleasesAPIURL() = %q, want %q", got, want)
	}
	if got, want := ReleasesPageURL(), "https://github.com/wslkit/skrog/releases"; got != want {
		t.Errorf("ReleasesPageURL() = %q, want %q", got, want)
	}
	if got, want := ReleaseAssetBaseURL(), "https://github.com/wslkit/skrog/releases/download"; got != want {
		t.Errorf("ReleaseAssetBaseURL() = %q, want %q", got, want)
	}
	if got, want := DefaultHomeURL(), "https://github.com/wslkit/skrog/"; got != want {
		t.Errorf("DefaultHomeURL() = %q, want %q", got, want)
	}
}

func TestDerivedValuesFollowRepo(t *testing.T) {
	orig := Repo
	t.Cleanup(func() { Repo = orig })

	Repo = "example/skrog-fork"

	if IsDefault() {
		t.Error("IsDefault() = true for a fork Repo")
	}
	if got, want := NonDefaultRepo(), "example/skrog-fork"; got != want {
		t.Errorf("NonDefaultRepo() = %q, want %q", got, want)
	}
	if got, want := ReleasesAPIURL(), "https://api.github.com/repos/example/skrog-fork/releases?per_page=30"; got != want {
		t.Errorf("ReleasesAPIURL() = %q, want %q", got, want)
	}
	if got, want := ReleasesPageURL(), "https://github.com/example/skrog-fork/releases"; got != want {
		t.Errorf("ReleasesPageURL() = %q, want %q", got, want)
	}
	if got, want := ReleaseAssetBaseURL(), "https://github.com/example/skrog-fork/releases/download"; got != want {
		t.Errorf("ReleaseAssetBaseURL() = %q, want %q", got, want)
	}
	// Historical pre-rename releases live on upstream, never on a fork.
	if got, want := DefaultHomeURL(), "https://github.com/wslkit/skrog/"; got != want {
		t.Errorf("DefaultHomeURL() = %q, want %q", got, want)
	}
}

func TestValidateRepo(t *testing.T) {
	valid := []string{
		"wslkit/skrog",
		"a/b",
		"my-org/skrog-fork",
		"Org123/skrog_win.2",
	}
	for _, repo := range valid {
		if err := ValidateRepo(repo); err != nil {
			t.Errorf("ValidateRepo(%q) returned unexpected error: %v", repo, err)
		}
	}

	invalid := []string{
		"",
		"wslkit",
		"wslkit/",
		"/skrog",
		"wslkit/skrog/extra",
		"https://github.com/wslkit/skrog",
		"-wslkit/skrog",
		"wslkit-/skrog",
		"wsl_kit/skrog",
		"wslkit/.",
		"wslkit/..",
		" wslkit/skrog",
		"wslkit/skrog ",
		"wslkit/skrog?per_page=1",
		"wslkit/skrog#frag",
	}
	for _, repo := range invalid {
		if err := ValidateRepo(repo); err == nil {
			t.Errorf("ValidateRepo(%q) = nil, want error", repo)
		}
	}
}
