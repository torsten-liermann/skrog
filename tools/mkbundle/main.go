// Command mkbundle packs a locally built rootfs tarball into an offline bundle
// in the exact format `skrog bundle` produces and `skrog install --offline`
// consumes.
//
// Run by scripts/build-release.sh when --rootfs is given so the bundle format
// stays in internal/bundle rather than being re-implemented in shell.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/wslkit/skrog/internal/buildinfo"
	"github.com/wslkit/skrog/internal/bundle"
	"github.com/wslkit/skrog/internal/lockfile"
	"github.com/wslkit/skrog/tools/internal/rootfs"
)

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

	gotSHA, err := rootfs.VerifySHA256(opts.rootfsPath, opts.sha256File)
	if err != nil {
		return "", err
	}

	engineVersion := strings.TrimSpace(opts.engineVersion)
	if engineVersion == "" {
		engineVersion, err = rootfs.DetectEngineVersion(opts.rootfsPath)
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
		rootfsURL = rootfs.DefaultURL(opts.repo, filepath.Base(opts.rootfsPath), engineVersion)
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
	if _, rev, arch, ok := rootfs.ParseFilename(rootfsName); ok {
		for _, part := range []string{rev, arch} {
			if part != "" {
				name += "-" + part
			}
		}
	}
	return name + ".zip"
}
