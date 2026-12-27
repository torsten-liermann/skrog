// Command mkmanifest points a release manifest at locally built root
// filesystems: for the engine and architecture of each tarball it sets the
// download URL and the SHA-256, and leaves every other entry alone.
//
// scripts/build-release.sh runs it when --rootfs is given and compiles the
// result in with `go build -overlay`, so the source tree stays untouched.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/wslkit/skrog/internal/buildinfo"
	"github.com/wslkit/skrog/internal/release"
	"github.com/wslkit/skrog/tools/internal/rootfs"
)

func main() {
	manifest := flag.String("manifest", "", "base manifest.json (required)")
	repo := flag.String("repo", buildinfo.DefaultRepo, "GitHub owner/name the tarballs are published in")
	out := flag.String("out", "", "manifest.json to write (required)")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: mkmanifest -manifest <in> -out <out> [-repo <owner/name>] <skrog-rootfs-*.tar.gz>...")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *manifest == "" || *out == "" || flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*manifest, *repo, *out, flag.Args()); err != nil {
		fmt.Fprintf(os.Stderr, "mkmanifest: %v\n", err)
		os.Exit(1)
	}
}

func run(manifestPath, repo, outPath string, tarballs []string) error {
	if err := buildinfo.ValidateRepo(repo); err != nil {
		return err
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	base, err := release.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", manifestPath, err)
	}

	// Edited as plain JSON rather than through release.Manifest, so a field
	// that struct does not know is not lost.
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	rootfsOf := map[string]map[string]any{} // engine version -> its rootfs object
	engines, _ := doc["engines"].([]any)
	for _, e := range engines {
		engine, _ := e.(map[string]any)
		version, _ := engine["version"].(string)
		entries, ok := engine["rootfs"].(map[string]any)
		if !ok {
			return fmt.Errorf("%s: engine %q has no rootfs entries", manifestPath, version)
		}
		rootfsOf[version] = entries
	}

	seen := map[string]string{}
	for _, tb := range tarballs {
		name := filepath.Base(tb)
		_, _, arch, ok := rootfs.ParseFilename(name)
		if !ok || arch == "" {
			return fmt.Errorf("cannot tell the architecture from %q (expected skrog-rootfs-<version>-<revision>-<arch>.tar.gz)", name)
		}
		version, err := rootfs.DetectEngineVersion(tb)
		if err != nil {
			return err
		}
		key := version + "/" + arch
		if first, dup := seen[key]; dup {
			return fmt.Errorf("%s and %s are both engine %s for %s; the manifest holds one, so remove the other", first, name, version, arch)
		}
		seen[key] = name
		entries, ok := rootfsOf[version]
		if !ok {
			return fmt.Errorf("%s is engine %s, which %s does not list (it has %s); add it there first",
				name, version, manifestPath, strings.Join(base.Versions(), ", "))
		}
		sum, err := rootfs.VerifySHA256(tb, tb+".sha256")
		if err != nil {
			return err
		}
		entries[arch] = map[string]any{"url": rootfs.DefaultURL(repo, name, version), "sha256": sum}
	}

	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if _, err := release.Parse(data); err != nil {
		return errors.Join(errors.New("the edited manifest is not valid"), err)
	}
	return os.WriteFile(outPath, append(data, '\n'), 0o644)
}
