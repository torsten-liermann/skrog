package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wslkit/skrog/internal/bundle"
)

func writeTarGz(t *testing.T, p string, files map[string]string) string {
	t.Helper()
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	for name, body := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestRunUsesRootfsMetadataAndVerifiesSHA256(t *testing.T) {
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "skrog-rootfs-29.10.2-1-amd64.tar.gz")
	wantSHA := writeTarGz(t, rootfs, map[string]string{
		"etc/skrog/engine-version": "29.10.2\n",
		"etc/skrog/agent-version":  "1\n",
	})
	shaPath := rootfs + ".sha256"
	if err := os.WriteFile(shaPath, []byte(wantSHA+"  skrog-rootfs-29.10.2-1-amd64.tar.gz\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(dir, "out")
	out, err := run(options{
		rootfsPath: rootfs,
		sha256File: shaPath,
		outDir:     outDir,
		repo:       "acme/skrog",
	})
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}
	wantOut := filepath.Join(outDir, "skrog-bundle-29.10.2-1-amd64.zip")
	if out != wantOut {
		t.Fatalf("written path = %q, want %q", out, wantOut)
	}

	b, err := bundle.Open(out)
	if err != nil {
		t.Fatalf("bundle.Open failed: %v", err)
	}
	defer b.Close()

	l := b.Lock()
	if l.EngineVersion != "29.10.2" {
		t.Errorf("EngineVersion = %q, want 29.10.2", l.EngineVersion)
	}
	if l.Rootfs.SHA256 != wantSHA {
		t.Errorf("Rootfs.SHA256 = %q, want %q", l.Rootfs.SHA256, wantSHA)
	}
	wantURL := "https://github.com/acme/skrog/releases/download/rootfs-v29.10.2-1/skrog-rootfs-29.10.2-1-amd64.tar.gz"
	if l.Rootfs.URL != wantURL {
		t.Errorf("Rootfs.URL = %q, want %q", l.Rootfs.URL, wantURL)
	}

	extracted := filepath.Join(dir, "extracted.tar.gz")
	if err := b.ExtractRootfs(extracted); err != nil {
		t.Fatalf("ExtractRootfs failed: %v", err)
	}
	gotSHA, err := sha256File(extracted)
	if err != nil {
		t.Fatal(err)
	}
	if gotSHA != wantSHA {
		t.Errorf("extracted sha256 = %q, want %q", gotSHA, wantSHA)
	}
}

func TestRunRejectsSHA256Mismatch(t *testing.T) {
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "skrog-rootfs-29.10.2-1-amd64.tar.gz")
	writeTarGz(t, rootfs, map[string]string{"etc/skrog/engine-version": "29.10.2\n"})
	shaPath := rootfs + ".sha256"
	bad := strings.Repeat("0", 64)
	if err := os.WriteFile(shaPath, []byte(bad+"  skrog-rootfs-29.10.2-1-amd64.tar.gz\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(dir, "bundle.zip")
	_, err := run(options{rootfsPath: rootfs, sha256File: shaPath, outPath: out})
	if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch error, got: %v", err)
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Fatalf("output bundle should not exist on sha256 mismatch")
	}
}

func TestDetectEngineVersionFallsBackToFilename(t *testing.T) {
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "skrog-rootfs-29.9.1-2-arm64.tar.gz")
	writeTarGz(t, rootfs, map[string]string{"etc/os-release": "Alpine\n"})

	v, err := detectEngineVersion(rootfs)
	if err != nil {
		t.Fatalf("detectEngineVersion failed: %v", err)
	}
	if v != "29.9.1" {
		t.Errorf("version = %q, want 29.9.1", v)
	}
}

func TestDetectEngineVersionMetadataBeatsFilename(t *testing.T) {
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "custom-rootfs.tar.gz")
	writeTarGz(t, rootfs, map[string]string{"./etc/skrog/engine-version": "29.10.2\n"})

	v, err := detectEngineVersion(rootfs)
	if err != nil {
		t.Fatalf("detectEngineVersion failed: %v", err)
	}
	if v != "29.10.2" {
		t.Errorf("version = %q, want 29.10.2", v)
	}
}

func TestDetectEngineVersionErrorsWhenUnknown(t *testing.T) {
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "mystery.tar.gz")
	writeTarGz(t, rootfs, map[string]string{"etc/hostname": "skrog\n"})

	if _, err := detectEngineVersion(rootfs); err == nil {
		t.Fatal("expected error when neither metadata nor filename has engine version")
	}
}

func TestRunRejectsInvalidRepo(t *testing.T) {
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "skrog-rootfs-29.10.2-1-amd64.tar.gz")
	writeTarGz(t, rootfs, map[string]string{"etc/skrog/engine-version": "29.10.2\n"})

	_, err := run(options{
		rootfsPath: rootfs,
		outPath:    filepath.Join(dir, "b.zip"),
		repo:       "not-a-repo",
	})
	if err == nil {
		t.Fatal("expected error for invalid repo slug")
	}
}

func TestRunIsDeterministic(t *testing.T) {
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "skrog-rootfs-29.10.2-1-amd64.tar.gz")
	writeTarGz(t, rootfs, map[string]string{"etc/skrog/engine-version": "29.10.2\n"})

	out1 := filepath.Join(dir, "b1.zip")
	out2 := filepath.Join(dir, "b2.zip")
	if _, err := run(options{rootfsPath: rootfs, outPath: out1}); err != nil {
		t.Fatal(err)
	}
	if _, err := run(options{rootfsPath: rootfs, outPath: out2}); err != nil {
		t.Fatal(err)
	}
	h1, err := sha256File(out1)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := sha256File(out2)
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 {
		t.Fatalf("bundle output differed across runs: %s != %s", h1, h2)
	}
}

func TestBundleFilenameKeepsRevisionsApart(t *testing.T) {
	for rootfs, want := range map[string]string{
		"skrog-rootfs-29.10.2-1-amd64.tar.gz": "skrog-bundle-29.10.2-1-amd64.zip",
		"skrog-rootfs-29.10.2-2-amd64.tar.gz": "skrog-bundle-29.10.2-2-amd64.zip",
		"skrog-rootfs-29.10.2-1-arm64.tar.gz": "skrog-bundle-29.10.2-1-arm64.zip",
		"custom.tar.gz":                       "skrog-bundle-29.10.2.zip",
	} {
		if got := bundleFilename(rootfs, "29.10.2"); got != want {
			t.Errorf("bundleFilename(%q) = %q, want %q", rootfs, got, want)
		}
	}
}
