// Command mkbundle packs a locally built rootfs tarball into an offline bundle
// in the exact format `skrog bundle` produces and `skrog install --offline`
// consumes.
//
// Run by scripts/build-release.sh when --rootfs is given so the bundle format
// stays in internal/bundle rather than being re-implemented in shell.
package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/wslkit/skrog/internal/buildinfo"
	"github.com/wslkit/skrog/internal/bundle"
	"github.com/wslkit/skrog/internal/lockfile"
)

// rootfsNameRe matches published and locally built rootfs filenames:
//   - skrog-rootfs-<version>-<rev>-<arch>.tar.gz  (current layout)
//   - skrog-rootfs-<version>-<rev>.tar.gz         (pre-arch layout)
//   - skrog-rootfs-<version>.tar.gz               (bare initial layout)
//   - hawser-rootfs-...                           (historical pre-rename)
var rootfsNameRe = regexp.MustCompile(`^(?:skrog|hawser)-rootfs-([0-9]+\.[0-9]+\.[0-9]+)(?:-([0-9]+))?(?:-(amd64|arm64))?\.tar\.gz$`)

const maxMetadataBytes = 1024

type options struct {
	rootfsPath    string
	sha256File    string
	outPath       string
	outDir        string
	engineVersion string
	repo          string
	rootfsURL     string
}

func main() {
	var opts options
	fs := flag.NewFlagSet("mkbundle", flag.ExitOnError)
	fs.StringVar(&opts.rootfsPath, "rootfs", "", "path to skrog-rootfs-*.tar.gz (required)")
	fs.StringVar(&opts.sha256File, "sha256-file", "", "optional .sha256 file to verify the rootfs against")
	fs.StringVar(&opts.outPath, "out", "", "output bundle .zip path (mutually exclusive with -out-dir)")
	fs.StringVar(&opts.outDir, "out-dir", "", "output directory; writes skrog-bundle-<engine>[-<revision>][-<arch>].zip")
	fs.StringVar(&opts.engineVersion, "engine-version", "", "engine version override (default: detect from rootfs metadata or filename)")
	fs.StringVar(&opts.repo, "repo", buildinfo.DefaultRepo, "GitHub owner/name used to construct the default lockfile URL")
	fs.StringVar(&opts.rootfsURL, "url", "", "override rootfs URL recorded in skrog.lock")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: mkbundle -rootfs <tar.gz> (-out <bundle.zip> | -out-dir <dir>) [-sha256-file <file>] [-engine-version <v>] [-repo <owner/name>] [-url <url>]\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	written, err := run(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mkbundle: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(written)
}

func run(opts options) (string, error) {
	if opts.rootfsPath == "" {
		return "", errors.New("-rootfs is required")
	}
	if (opts.outPath == "") == (opts.outDir == "") {
		return "", errors.New("specify exactly one of -out or -out-dir")
	}
	if opts.rootfsURL == "" {
		repo := opts.repo
		if repo == "" {
			repo = buildinfo.DefaultRepo
		}
		if err := buildinfo.ValidateRepo(repo); err != nil {
			return "", err
		}
		opts.repo = repo
	}

	gotSHA, err := sha256File(opts.rootfsPath)
	if err != nil {
		return "", err
	}
	if opts.sha256File != "" {
		wantSHA, err := parseSHA256File(opts.sha256File, filepath.Base(opts.rootfsPath))
		if err != nil {
			return "", err
		}
		if gotSHA != wantSHA {
			return "", fmt.Errorf("sha256 mismatch for %s: %s says %s, file is %s",
				filepath.Base(opts.rootfsPath), opts.sha256File, wantSHA, gotSHA)
		}
	}

	engineVersion := strings.TrimSpace(opts.engineVersion)
	if engineVersion == "" {
		engineVersion, err = detectEngineVersion(opts.rootfsPath)
		if err != nil {
			return "", err
		}
	}

	outPath := opts.outPath
	if outPath == "" {
		outPath = filepath.Join(opts.outDir, bundleFilename(filepath.Base(opts.rootfsPath), engineVersion))
	}

	rootfsURL := opts.rootfsURL
	if rootfsURL == "" {
		rootfsURL = defaultRootfsURL(opts.repo, filepath.Base(opts.rootfsPath), engineVersion)
	}

	lock := lockfile.Lock{
		SchemaVersion: lockfile.SchemaVersion,
		EngineVersion: engineVersion,
		Rootfs: lockfile.Rootfs{
			URL:    rootfsURL,
			SHA256: gotSHA,
		},
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return "", err
	}
	if err := bundle.Create(outPath, lock, opts.rootfsPath); err != nil {
		return "", err
	}
	return outPath, nil
}

// bundleFilename keeps the rootfs revision: two builds of the same engine in
// one directory must not overwrite each other's bundle.
func bundleFilename(rootfsName, engineVersion string) string {
	name := "skrog-bundle-" + engineVersion
	if _, rev, arch, ok := parseRootfsFilename(rootfsName); ok {
		for _, part := range []string{rev, arch} {
			if part != "" {
				name += "-" + part
			}
		}
	}
	return name + ".zip"
}

func sha256File(p string) (string, error) {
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

// parseSHA256File reads a standard sha256sum file (`<hash>  <filename>` or a
// bare `<hash>`). When filenames are present and multiple lines exist, it
// matches wantName; if only one line has a different filename, it rejects the
// mismatch rather than verifying the wrong digest.
func parseSHA256File(p, wantName string) (string, error) {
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

// detectEngineVersion prefers the rootfs's own /etc/skrog/engine-version
// metadata, falling back to the version embedded in the tarball filename.
func detectEngineVersion(rootfsPath string) (string, error) {
	if v, err := readMetadataEngineVersion(rootfsPath); err == nil && v != "" {
		return v, nil
	}
	if v, _, _, ok := parseRootfsFilename(filepath.Base(rootfsPath)); ok {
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

func parseRootfsFilename(name string) (version, rev, arch string, ok bool) {
	m := rootfsNameRe.FindStringSubmatch(name)
	if m == nil {
		return "", "", "", false
	}
	return m[1], m[2], m[3], true
}

// defaultRootfsURL builds a valid lockfile URL whose basename is filename.
// `skrog install --offline` never fetches this URL, but lockfile.Parse requires
// a scheme and a plain filename basename (which also names the zip entry).
func defaultRootfsURL(repo, filename, engineVersion string) string {
	ver, rev, _, ok := parseRootfsFilename(filename)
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
