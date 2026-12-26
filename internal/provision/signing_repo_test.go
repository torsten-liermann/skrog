package provision

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wslkit/skrog/internal/buildinfo"
)

type mapFetcher map[string]string

func (m mapFetcher) Fetch(_ context.Context, url string) (io.ReadCloser, error) {
	body, ok := m[url]
	if !ok {
		return nil, os.ErrNotExist
	}
	return io.NopCloser(strings.NewReader(body)), nil
}

func TestRootfsSignatureVerifierFollowsBuildRepo(t *testing.T) {
	p := &Provisioner{}
	opts := Options{StateDir: t.TempDir()}
	if err := os.MkdirAll(opts.rootfsCacheDir(), 0o755); err != nil {
		t.Fatal(err)
	}

	if got := p.rootfsVerifier(opts).Repo; got != "wslkit/skrog" {
		t.Fatalf("default verifier Repo = %q, want %q", got, "wslkit/skrog")
	}

	orig := buildinfo.Repo
	t.Cleanup(func() { buildinfo.Repo = orig })
	buildinfo.Repo = "example/skrog-fork"

	tarball := filepath.Join(t.TempDir(), "rootfs.tar.gz")
	content := []byte("fake rootfs bytes")
	if err := os.WriteFile(tarball, content, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	rootfsURL := "https://github.com/example/skrog-fork/releases/download/rootfs-v29.10.2-1/skrog-rootfs.tar.gz"
	p.Fetcher = mapFetcher{
		rootfsURL + ".sha256":               hex.EncodeToString(sum[:]) + "  skrog-rootfs.tar.gz\n",
		rootfsURL + ".sha256.cosign.bundle": "{}",
	}

	v := p.rootfsVerifier(opts)
	if v.Repo != "example/skrog-fork" {
		t.Fatalf("fork verifier Repo = %q, want %q", v.Repo, "example/skrog-fork")
	}
	v.Cosign = "cosign"
	var gotArgs []string
	v.Run = func(_ context.Context, _ string, args ...string) (string, error) {
		gotArgs = append([]string(nil), args...)
		return "Verified OK", nil
	}
	res, err := v.Verify(context.Background(), rootfsURL, tarball)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	joined := strings.Join(gotArgs, " ")
	const wantIdentity = "--certificate-identity-regexp ^https://github.com/example/skrog-fork/"
	if !strings.Contains(joined, wantIdentity) {
		t.Errorf("cosign args %q missing %q", joined, wantIdentity)
	}
	if res.SignedBy != "^https://github.com/example/skrog-fork/" {
		t.Errorf("SignedBy = %q, want fork identity", res.SignedBy)
	}
}
