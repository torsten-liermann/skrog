package rootfs

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

func TestDetectEngineVersionFallsBackToFilename(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "skrog-rootfs-29.9.1-2-arm64.tar.gz")
	writeTarGz(t, p, map[string]string{"etc/os-release": "Alpine\n"})

	v, err := DetectEngineVersion(p)
	if err != nil {
		t.Fatalf("DetectEngineVersion failed: %v", err)
	}
	if v != "29.9.1" {
		t.Errorf("version = %q, want 29.9.1", v)
	}
}

func TestDetectEngineVersionMetadataBeatsFilename(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "custom-rootfs.tar.gz")
	writeTarGz(t, p, map[string]string{"./etc/skrog/engine-version": "29.10.2\n"})

	v, err := DetectEngineVersion(p)
	if err != nil {
		t.Fatalf("DetectEngineVersion failed: %v", err)
	}
	if v != "29.10.2" {
		t.Errorf("version = %q, want 29.10.2", v)
	}
}

func TestDetectEngineVersionErrorsWhenUnknown(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "mystery.tar.gz")
	writeTarGz(t, p, map[string]string{"etc/hostname": "skrog\n"})

	if _, err := DetectEngineVersion(p); err == nil {
		t.Fatal("expected error when neither metadata nor filename has engine version")
	}
}

func TestVerifySHA256RejectsMismatch(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "skrog-rootfs-29.10.2-1-amd64.tar.gz")
	writeTarGz(t, p, map[string]string{"etc/skrog/engine-version": "29.10.2\n"})
	shaPath := p + ".sha256"
	if err := os.WriteFile(shaPath, []byte(strings.Repeat("0", 64)+"  skrog-rootfs-29.10.2-1-amd64.tar.gz\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := VerifySHA256(p, shaPath); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch error, got: %v", err)
	}
}

func TestDefaultURL(t *testing.T) {
	cases := []struct {
		repo, file, ver, want string
	}{
		{
			repo: "acme/skrog",
			file: "skrog-rootfs-29.10.2-1-amd64.tar.gz",
			ver:  "29.10.2",
			want: "https://github.com/acme/skrog/releases/download/rootfs-v29.10.2-1/skrog-rootfs-29.10.2-1-amd64.tar.gz",
		},
		{
			repo: "acme/skrog",
			file: "skrog-rootfs-29.10.2-2-arm64.tar.gz",
			ver:  "29.10.2",
			want: "https://github.com/acme/skrog/releases/download/rootfs-v29.10.2-2/skrog-rootfs-29.10.2-2-arm64.tar.gz",
		},
		{
			repo: "acme/skrog",
			file: "skrog-rootfs-29.7.2.tar.gz",
			ver:  "29.7.2",
			want: "https://github.com/acme/skrog/releases/download/rootfs-v29.7.2/skrog-rootfs-29.7.2.tar.gz",
		},
	}
	for _, tc := range cases {
		if got := DefaultURL(tc.repo, tc.file, tc.ver); got != tc.want {
			t.Errorf("DefaultURL(%q, %q, %q) = %q, want %q", tc.repo, tc.file, tc.ver, got, tc.want)
		}
	}
}
