// Package buildinfo holds build-time metadata stamped with -ldflags.
//
// All repository-derived URLs and trust anchors come from Repo so a build from
// a fork stays on its own release stream instead of pulling upstream releases
// or rejecting root filesystems the fork signed.
package buildinfo

import (
	"fmt"
	"regexp"
	"strings"
)

// DefaultRepo is the upstream GitHub repository.
const DefaultRepo = "wslkit/skrog"

// Repo is the GitHub repository ("owner/name") this binary was built from.
// Override at build time with:
//
//	-ldflags "-X github.com/wslkit/skrog/internal/buildinfo.Repo=owner/name"
var Repo = DefaultRepo

var (
	// GitHub owner names are alphanumeric plus hyphens and cannot start or end
	// with a hyphen.
	ownerRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$`)
	// GitHub repository names allow ASCII letters, digits, dot, underscore and
	// hyphen ("." and ".." are excluded separately).
	repoNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// IsDefault reports whether this binary was built from the upstream repository.
func IsDefault() bool {
	return Repo == DefaultRepo
}

// NonDefaultRepo returns Repo when it differs from DefaultRepo, and "" for an
// upstream build.
func NonDefaultRepo() string {
	if IsDefault() {
		return ""
	}
	return Repo
}

// Validate checks that the configured Repo has a valid "owner/name" shape.
func Validate() error {
	return ValidateRepo(Repo)
}

// ValidateRepo checks that repo is a GitHub "owner/name" slug, with no scheme,
// extra path segments, whitespace or traversal segments.
func ValidateRepo(repo string) error {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || strings.Contains(name, "/") {
		return fmt.Errorf("invalid source repository %q: expected \"owner/name\"", repo)
	}
	if !ownerRE.MatchString(owner) {
		return fmt.Errorf("invalid source repository %q: invalid owner %q", repo, owner)
	}
	if !repoNameRE.MatchString(name) || name == "." || name == ".." {
		return fmt.Errorf("invalid source repository %q: invalid repository name %q", repo, name)
	}
	return nil
}

// ReleasesAPIURL returns the GitHub Releases API endpoint for Repo.
func ReleasesAPIURL() string {
	return "https://api.github.com/repos/" + Repo + "/releases?per_page=30"
}

// ReleasesPageURL returns the human-facing GitHub Releases page for Repo.
func ReleasesPageURL() string {
	return "https://github.com/" + Repo + "/releases"
}

// ReleaseAssetBaseURL returns the base URL for release asset downloads on Repo.
func ReleaseAssetBaseURL() string {
	return "https://github.com/" + Repo + "/releases/download"
}

// DefaultHomeURL returns the upstream repository's GitHub URL prefix (with a
// trailing slash), used to canonicalise historical pre-rename rootfs URLs.
func DefaultHomeURL() string {
	return "https://github.com/" + DefaultRepo + "/"
}
