package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/wslkit/skrog/internal/release"
)

// Not the committed manifest: a pull request that bumps the engine carries
// empty checksums until the rootfs is published (docs/bumping-upstream.md).
const baseManifest = `{
  "schemaVersion": 2,
  "comment": ["kept"],
  "engines": [
    {"version": "29.10.2", "default": true, "rootfs": {
      "amd64": {"url": "https://github.com/wslkit/skrog/releases/download/rootfs-v29.10.2-1/skrog-rootfs-29.10.2-1-amd64.tar.gz", "sha256": "AMD"},
      "arm64": {"url": "https://github.com/wslkit/skrog/releases/download/rootfs-v29.10.2-1/skrog-rootfs-29.10.2-1-arm64.tar.gz", "sha256": "ARM"}}},
    {"version": "29.10.1", "rootfs": {
      "amd64": {"url": "https://github.com/wslkit/skrog/releases/download/rootfs-v29.10.1-1/skrog-rootfs-29.10.1-1-amd64.tar.gz", "sha256": "OLD"}}}
  ]
}`

func writeManifest(t *testing.T, dir string) string {
	t.Helper()
	text := strings.NewReplacer(
		"AMD", strings.Repeat("a", 64), "ARM", strings.Repeat("b", 64), "OLD", strings.Repeat("c", 64),
	).Replace(baseManifest)
	p := filepath.Join(dir, "base.json")
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeRootfs(t *testing.T, dir, name, engineVersion string) (path, sum string) {
	t.Helper()
	path = filepath.Join(dir, name)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	body := []byte(engineVersion + "\n")
	if err := tw.WriteHeader(&tar.Header{Name: "etc/skrog/engine-version", Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	for _, c := range []interface{ Close() error }{tw, gz, f} {
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(raw)
	sum = hex.EncodeToString(h[:])
	if err := os.WriteFile(path+".sha256", []byte(sum+"  "+name+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return path, sum
}

func parse(t *testing.T, path string) *release.Manifest {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m, err := release.Parse(raw)
	if err != nil {
		t.Fatalf("internal/release refuses %s: %v", path, err)
	}
	return m
}

func TestRunReplacesOnlyTheMatchingEntry(t *testing.T) {
	dir := t.TempDir()
	base, out := writeManifest(t, dir), filepath.Join(dir, "out.json")
	tb, sum := writeRootfs(t, dir, "skrog-rootfs-29.10.2-3-amd64.tar.gz", "29.10.2")
	if err := run(base, "acme/skrog", out, []string{tb}); err != nil {
		t.Fatal(err)
	}

	got, want := parse(t, out), parse(t, base)
	entry, err := got.Engines[0].RootfsFor("amd64")
	if err != nil {
		t.Fatal(err)
	}
	if entry.SHA256 != sum || entry.URL != "https://github.com/acme/skrog/releases/download/rootfs-v29.10.2-3/skrog-rootfs-29.10.2-3-amd64.tar.gz" {
		t.Errorf("amd64 = %+v", entry)
	}
	// With that one entry put back, nothing else may differ.
	want.Engines[0].Rootfs["amd64"] = entry
	if !reflect.DeepEqual(got, want) {
		t.Errorf("more than the amd64 entry changed:\n got %+v\nwant %+v", got, want)
	}
	if raw, _ := os.ReadFile(out); !strings.Contains(string(raw), `"kept"`) {
		t.Error("a field internal/release does not know was dropped")
	}
}

func TestRunRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		files   map[string]string // rootfs name -> engine version inside
		corrupt bool
		want    []string
	}{
		"an engine the manifest does not list": {
			files: map[string]string{"skrog-rootfs-99.0.0-1-amd64.tar.gz": "99.0.0"},
			want:  []string{"99.0.0", "29.10.2"},
		},
		"two revisions of one engine": {
			files: map[string]string{
				"skrog-rootfs-29.10.2-1-amd64.tar.gz": "29.10.2",
				"skrog-rootfs-29.10.2-2-amd64.tar.gz": "29.10.2",
			},
			want: []string{"29.10.2-1-amd64", "29.10.2-2-amd64"},
		},
		"a wrong checksum": {
			files:   map[string]string{"skrog-rootfs-29.10.2-1-amd64.tar.gz": "29.10.2"},
			corrupt: true,
			want:    []string{"sha256 mismatch"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			out := filepath.Join(dir, "out.json")
			var tarballs []string
			for file, version := range tc.files {
				tb, _ := writeRootfs(t, dir, file, version)
				if tc.corrupt {
					if err := os.WriteFile(tb+".sha256", []byte(strings.Repeat("0", 64)+"  "+file+"\n"), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				tarballs = append(tarballs, tb)
			}
			err := run(writeManifest(t, dir), "acme/skrog", out, tarballs)
			if err == nil {
				t.Fatal("accepted")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not mention %q", err, w)
				}
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Error("a manifest was written all the same")
			}
		})
	}
}
