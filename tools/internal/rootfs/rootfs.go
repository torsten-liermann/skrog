// Package rootfs holds shared helpers for build-time tools (tools/mkbundle,
// tools/mkmanifest) that inspect locally built rootfs tarballs, verify their
// companion .sha256 files and derive their release asset URLs.
package rootfs

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// nameRe matches published and locally built rootfs filenames:
//   - skrog-rootfs-<version>-<rev>-<arch>.tar.gz  (current layout)
//   - skrog-rootfs-<version>-<rev>.tar.gz         (pre-arch layout)
//   - skrog-rootfs-<version>.tar.gz               (bare initial layout)
//   - hawser-rootfs-...                           (historical pre-rename)
var nameRe = regexp.MustCompile(`^(?:skrog|hawser)-rootfs-([0-9]+\.[0-9]+\.[0-9]+)(?:-([0-9]+))?(?:-(amd64|arm64))?\.tar\.gz$`)

const maxMetadataBytes = 1024

// ParseFilename extracts engine version, rootfs revision and GOARCH from a
// rootfs tarball filename. Missing optional segments are returned as "".
func ParseFilename(name string) (version, rev, arch string, ok bool) {
	m := nameRe.FindStringSubmatch(name)
	if m == nil {
		return "", "", "", false
	}
	return m[1], m[2], m[3], true
}

// SHA256File returns the lowercase hex SHA-256 digest of the file at p.
func SHA256File(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", fmt.Errorf("opening rootfs %s: %w", p, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hashing rootfs %s: %w", p, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ParseSHA256File reads a standard sha256sum file (`<hash>  <filename>` or a
// bare `<hash>`). When filenames are present and multiple lines exist, it
// matches wantName; if only one line has a different filename, it rejects the
// mismatch rather than verifying the wrong digest.
func ParseSHA256File(p, wantName string) (string, error) {
	raw, err := os.ReadFile(p)
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", p, err)
	}
	var fallback string
	var matched string
	lines := 0
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lines++
		fields := strings.Fields(line)
		sum := strings.ToLower(fields[0])
		if len(fields) == 1 {
			fallback = sum
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if path.Base(strings.ReplaceAll(name, `\`, "/")) == wantName {
			matched = sum
			break
		}
	}
	if matched != "" {
		return matched, nil
	}
	if lines == 1 && fallback != "" {
		return fallback, nil
	}
	return "", fmt.Errorf("%s has no checksum entry for %s", p, wantName)
}

// VerifySHA256 hashes rootfsPath and, when sha256Path is non-empty, checks the
// digest against sha256Path.
func VerifySHA256(rootfsPath, sha256Path string) (string, error) {
	gotSHA, err := SHA256File(rootfsPath)
	if err != nil {
		return "", err
	}
	if sha256Path != "" {
		wantSHA, err := ParseSHA256File(sha256Path, filepath.Base(rootfsPath))
		if err != nil {
			return "", err
		}
		if gotSHA != wantSHA {
			return "", fmt.Errorf("sha256 mismatch for %s: %s says %s, file is %s",
				filepath.Base(rootfsPath), sha256Path, wantSHA, gotSHA)
		}
	}
	return gotSHA, nil
}

// DetectEngineVersion prefers the rootfs's own /etc/skrog/engine-version
// metadata, falling back to the version embedded in the tarball filename.
func DetectEngineVersion(rootfsPath string) (string, error) {
	if v, err := readMetadataEngineVersion(rootfsPath); err == nil && v != "" {
		return v, nil
	}
	if v, _, _, ok := ParseFilename(filepath.Base(rootfsPath)); ok {
		return v, nil
	}
	return "", fmt.Errorf("cannot determine engine version from %s metadata (/etc/skrog/engine-version) or filename", filepath.Base(rootfsPath))
}

func readMetadataEngineVersion(rootfsPath string) (string, error) {
	f, err := os.Open(rootfsPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return "", os.ErrNotExist
		}
		if err != nil {
			return "", err
		}
		name := strings.TrimPrefix(path.Clean(hdr.Name), "/")
		if name == "etc/skrog/engine-version" {
			b, err := io.ReadAll(io.LimitReader(tr, maxMetadataBytes))
			if err != nil {
				return "", err
			}
			v := strings.TrimSpace(string(b))
			if v == "" {
				return "", errors.New("empty /etc/skrog/engine-version")
			}
			return v, nil
		}
	}
}

// DefaultURL builds the GitHub release asset URL for a rootfs tarball under
// repo (`owner/name`), matching the `rootfs-v<version>[-<revision>]` tag scheme.
func DefaultURL(repo, filename, engineVersion string) string {
	ver, rev, _, ok := ParseFilename(filename)
	if ok {
		tag := "rootfs-v" + ver
		if rev != "" {
			tag += "-" + rev
		}
		return fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", repo, tag, filename)
	}
	if engineVersion != "" {
		return fmt.Sprintf("https://github.com/%s/releases/download/rootfs-v%s/%s", repo, engineVersion, filename)
	}
	return "file:///" + filename
}
