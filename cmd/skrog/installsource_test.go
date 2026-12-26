package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/wslkit/skrog/internal/bundle"
	"github.com/wslkit/skrog/internal/lockfile"
	"github.com/wslkit/skrog/internal/provision"
	tgt "github.com/wslkit/skrog/internal/target"
)

func testOfflineLock(sha string) lockfile.Lock {
	return lockfile.Lock{
		SchemaVersion: lockfile.SchemaVersion,
		EngineVersion: "29.7.2",
		Rootfs: lockfile.Rootfs{
			URL:    "https://example.com/download/rootfs.tar.gz",
			SHA256: sha,
		},
		Components: map[string]string{"dockerd": "29.7.2"},
	}
}

// writeCorruptOfflineBundle writes a zip with a valid skrog.lock and a stored
// rootfs entry whose payload bytes no longer match its CRC-32, so
// bundle.Open succeeds and ExtractRootfs fails only after creating the output
// directory.
func writeCorruptOfflineBundle(t *testing.T, dest string) {
	t.Helper()
	payload := []byte("pretend-offline-rootfs-payload-bytes")
	sum := sha256.Sum256(payload)
	lockBytes, err := testOfflineLock(hex.EncodeToString(sum[:])).Marshal()
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	lw, err := zw.Create("skrog.lock")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lw.Write(lockBytes); err != nil {
		t.Fatal(err)
	}
	rw, err := zw.CreateHeader(&zip.FileHeader{
		Name:   "rootfs.tar.gz",
		Method: zip.Store,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	raw := buf.Bytes()
	idx := bytes.Index(raw, payload)
	if idx < 0 {
		t.Fatal("stored payload not found in zip")
	}
	raw[idx] ^= 0xff
	if err := os.WriteFile(dest, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

// applyInstallSource used to remove the extracted offline rootfs via a local
// defer before returning, leaving opts.RootfsURL pointing at a deleted file on
// machines without a cached copy. The extracted file must remain on disk until
// the caller invokes cleanup.
func TestApplyInstallSourceOfflineExtractsUntilCleanup(t *testing.T) {
	work := t.TempDir()
	// Leave stateDir uncreated so applyInstallSource also proves it creates a
	// missing state dir before MkdirTemp.
	stateDir := filepath.Join(work, "state")

	content := []byte("pretend offline rootfs tarball\n")
	sum := sha256.Sum256(content)
	wantSHA := hex.EncodeToString(sum[:])

	srcRootfs := filepath.Join(work, "rootfs.tar.gz")
	if err := os.WriteFile(srcRootfs, content, 0o644); err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(work, "bundle.zip")
	if err := bundle.Create(bundlePath, testOfflineLock(wantSHA), srcRootfs); err != nil {
		t.Fatal(err)
	}

	opts, cleanup, code := applyInstallSource(
		provision.Options{StateDir: stateDir},
		installSource{offline: bundlePath},
		slog.New(slog.DiscardHandler),
	)
	if code != exitOK {
		t.Fatalf("code = %d, want %d", code, exitOK)
	}
	if cleanup == nil {
		t.Fatal("cleanup is nil; callers defer it unconditionally")
	}
	if filepath.Base(opts.RootfsURL) != bundle.ExtractedRootfsName {
		t.Errorf("RootfsURL basename = %q, want %q", filepath.Base(opts.RootfsURL), bundle.ExtractedRootfsName)
	}
	extractedDir := filepath.Dir(opts.RootfsURL)
	if filepath.Dir(extractedDir) != stateDir {
		t.Errorf("extractedDir = %q, want a subdirectory of %q", extractedDir, stateDir)
	}
	if filepath.Base(extractedDir) == "offline" {
		t.Errorf("extractedDir = %q, must use a fresh temp dir instead of fixed offline dir", extractedDir)
	}
	if opts.RootfsSHA256 != wantSHA {
		t.Errorf("RootfsSHA256 = %q, want %q", opts.RootfsSHA256, wantSHA)
	}
	if opts.EngineVersion != "29.7.2" {
		t.Errorf("EngineVersion = %q, want %q", opts.EngineVersion, "29.7.2")
	}

	got, err := os.ReadFile(opts.RootfsURL)
	if err != nil {
		t.Fatalf("extracted rootfs missing after applyInstallSource returned: %v", err)
	}
	gotSum := sha256.Sum256(got)
	if hex.EncodeToString(gotSum[:]) != wantSHA {
		t.Fatalf("extracted rootfs SHA-256 = %x, want %s", gotSum, wantSHA)
	}

	// The bundle archive handle should already be closed once extraction
	// finishes, so removing the .zip succeeds on Windows even before cleanup.
	if err := os.Remove(bundlePath); err != nil {
		t.Errorf("bundle file still locked after applyInstallSource returned: %v", err)
	}

	cleanup()
	if _, err := os.Stat(opts.RootfsURL); !os.IsNotExist(err) {
		t.Errorf("extracted rootfs still present after cleanup: %v", err)
	}
	if _, err := os.Stat(extractedDir); !os.IsNotExist(err) {
		t.Errorf("offline scratch dir still present after cleanup: %v", err)
	}
	if _, err := os.Stat(stateDir); err != nil {
		t.Errorf("state dir should remain after cleanup: %v", err)
	}

	// Calling cleanup again must be safe.
	cleanup()
}

func assertDirEmptyOrMissing(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	if len(entries) != 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("leftover entries in %s: %v", dir, names)
	}
}

func TestApplyInstallSourceOfflineErrorsLeaveNoExtractedDir(t *testing.T) {
	t.Run("missing bundle", func(t *testing.T) {
		stateDir := t.TempDir()
		_, cleanup, code := applyInstallSource(
			provision.Options{StateDir: stateDir},
			installSource{offline: filepath.Join(stateDir, "missing.zip")},
			slog.New(slog.DiscardHandler),
		)
		if code != exitError {
			t.Fatalf("code = %d, want %d", code, exitError)
		}
		if cleanup == nil {
			t.Fatal("cleanup is nil on error")
		}
		cleanup()
		assertDirEmptyOrMissing(t, stateDir)
	})

	t.Run("missing rootfs entry", func(t *testing.T) {
		work := t.TempDir()
		stateDir := filepath.Join(work, "state")
		bundlePath := filepath.Join(work, "no-rootfs.zip")

		sha := hex.EncodeToString(make([]byte, sha256.Size))
		lockBytes, err := testOfflineLock(sha).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(bundlePath)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		lw, err := zw.Create("skrog.lock")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lw.Write(lockBytes); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}

		_, cleanup, code := applyInstallSource(
			provision.Options{StateDir: stateDir},
			installSource{offline: bundlePath},
			slog.New(slog.DiscardHandler),
		)
		if code != exitError {
			t.Fatalf("code = %d, want %d", code, exitError)
		}
		if cleanup == nil {
			t.Fatal("cleanup is nil on error")
		}
		assertDirEmptyOrMissing(t, stateDir)
		cleanup()
	})

	t.Run("corrupt rootfs entry", func(t *testing.T) {
		work := t.TempDir()
		stateDir := filepath.Join(work, "state")
		bundlePath := filepath.Join(work, "corrupt.zip")
		writeCorruptOfflineBundle(t, bundlePath)

		_, cleanup, code := applyInstallSource(
			provision.Options{StateDir: stateDir},
			installSource{offline: bundlePath},
			slog.New(slog.DiscardHandler),
		)
		if code != exitError {
			t.Fatalf("code = %d, want %d", code, exitError)
		}
		if cleanup == nil {
			t.Fatal("cleanup is nil on error")
		}
		// Must already be gone even before cleanup() is called.
		assertDirEmptyOrMissing(t, stateDir)
		cleanup()
	})
}

// Extracting into a fixed <state-dir>/offline directory deleted user bundles
// stored in that exact directory on both success and error paths.
func TestApplyInstallSourceOfflinePreservesUserOfflineDir(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		work := t.TempDir()
		stateDir := filepath.Join(work, "state")
		userOfflineDir := filepath.Join(stateDir, "offline")
		if err := os.MkdirAll(userOfflineDir, 0o755); err != nil {
			t.Fatal(err)
		}

		content := []byte("pretend offline rootfs tarball\n")
		sum := sha256.Sum256(content)
		wantSHA := hex.EncodeToString(sum[:])

		srcRootfs := filepath.Join(work, "rootfs.tar.gz")
		if err := os.WriteFile(srcRootfs, content, 0o644); err != nil {
			t.Fatal(err)
		}
		bundlePath := filepath.Join(userOfflineDir, "bundle.zip")
		if err := bundle.Create(bundlePath, testOfflineLock(wantSHA), srcRootfs); err != nil {
			t.Fatal(err)
		}
		otherPath := filepath.Join(userOfflineDir, "other-bundle.zip")
		if err := os.WriteFile(otherPath, []byte("keep-me"), 0o644); err != nil {
			t.Fatal(err)
		}

		opts, cleanup, code := applyInstallSource(
			provision.Options{StateDir: stateDir},
			installSource{offline: bundlePath},
			slog.New(slog.DiscardHandler),
		)
		if code != exitOK {
			t.Fatalf("code = %d, want %d", code, exitOK)
		}
		extractedDir := filepath.Dir(opts.RootfsURL)
		cleanup()

		if _, err := os.Stat(extractedDir); !os.IsNotExist(err) {
			t.Errorf("scratch dir %s still present after cleanup: %v", extractedDir, err)
		}
		if _, err := os.Stat(bundlePath); err != nil {
			t.Errorf("user bundle in <state-dir>/offline was deleted: %v", err)
		}
		if got, err := os.ReadFile(otherPath); err != nil || string(got) != "keep-me" {
			t.Errorf("sibling file in <state-dir>/offline was lost: %q, %v", got, err)
		}
	})

	t.Run("error", func(t *testing.T) {
		work := t.TempDir()
		stateDir := filepath.Join(work, "state")
		userOfflineDir := filepath.Join(stateDir, "offline")
		if err := os.MkdirAll(userOfflineDir, 0o755); err != nil {
			t.Fatal(err)
		}

		corruptPath := filepath.Join(userOfflineDir, "corrupt.zip")
		writeCorruptOfflineBundle(t, corruptPath)
		otherPath := filepath.Join(userOfflineDir, "keep.zip")
		if err := os.WriteFile(otherPath, []byte("keep-me"), 0o644); err != nil {
			t.Fatal(err)
		}

		_, cleanup, code := applyInstallSource(
			provision.Options{StateDir: stateDir},
			installSource{offline: corruptPath},
			slog.New(slog.DiscardHandler),
		)
		if code != exitError {
			t.Fatalf("code = %d, want %d", code, exitError)
		}
		cleanup()

		if _, err := os.Stat(corruptPath); err != nil {
			t.Errorf("user bundle in <state-dir>/offline was deleted on error: %v", err)
		}
		if got, err := os.ReadFile(otherPath); err != nil || string(got) != "keep-me" {
			t.Errorf("sibling file in <state-dir>/offline was lost on error: %q, %v", got, err)
		}
		entries, err := os.ReadDir(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != "offline" {
			t.Errorf("stateDir entries = %v, want only [offline]", entries)
		}
	})

	t.Run("crash leftover cleaned by RemoveState", func(t *testing.T) {
		work := t.TempDir()
		stateDir := filepath.Join(work, "state")
		userOfflineDir := filepath.Join(stateDir, "offline")
		if err := os.MkdirAll(userOfflineDir, 0o755); err != nil {
			t.Fatal(err)
		}

		content := []byte("pretend offline rootfs tarball\n")
		sum := sha256.Sum256(content)
		wantSHA := hex.EncodeToString(sum[:])

		srcRootfs := filepath.Join(work, "rootfs.tar.gz")
		if err := os.WriteFile(srcRootfs, content, 0o644); err != nil {
			t.Fatal(err)
		}
		bundlePath := filepath.Join(userOfflineDir, "bundle.zip")
		if err := bundle.Create(bundlePath, testOfflineLock(wantSHA), srcRootfs); err != nil {
			t.Fatal(err)
		}

		// Skip cleanup to simulate a crash mid-install.
		opts, _, code := applyInstallSource(
			provision.Options{StateDir: stateDir},
			installSource{offline: bundlePath},
			slog.New(slog.DiscardHandler),
		)
		if code != exitOK {
			t.Fatalf("code = %d, want %d", code, exitOK)
		}
		extractedDir := filepath.Dir(opts.RootfsURL)

		res, err := provision.RemoveState(stateDir, false, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(extractedDir); !os.IsNotExist(err) {
			t.Errorf("leftover scratch dir %s survived RemoveState: %v", extractedDir, err)
		}
		if !slices.Contains(res.Removed, filepath.Base(extractedDir)) {
			t.Errorf("Removed = %v, want to contain %q", res.Removed, filepath.Base(extractedDir))
		}
		if !slices.Contains(res.Unknown, "offline") {
			t.Errorf("Unknown = %v, want to contain %q", res.Unknown, "offline")
		}
		if _, err := os.Stat(bundlePath); err != nil {
			t.Errorf("user bundle in <state-dir>/offline was removed by RemoveState: %v", err)
		}
	})
}

func TestTargetCreateOfflineErrorLeavesNoEngineDir(t *testing.T) {
	work := t.TempDir()
	base := filepath.Join(work, "state")
	bundlePath := filepath.Join(work, "corrupt.zip")
	writeCorruptOfflineBundle(t, bundlePath)

	code := targetCreate(context.Background(), base, "proj-a", createFlags{
		src: installSource{offline: bundlePath},
	})
	if code != exitError {
		t.Fatalf("code = %d, want %d", code, exitError)
	}
	if tgt.Exists(base, "proj-a") {
		t.Errorf("failed offline targetCreate left engine dir %s behind", tgt.For(base, "proj-a").StateDir)
	}
}

type httpRoundTripFunc func(*http.Request) (*http.Response, error)

func (f httpRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A relative --state-dir must still produce an absolute opts.RootfsURL so
// provision.HTTPFetcher opens the extracted file locally instead of treating
// it as an HTTP URL.
func TestApplyInstallSourceOfflineRelativeStateDir(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)

	content := []byte("pretend offline rootfs tarball\n")
	sum := sha256.Sum256(content)
	wantSHA := hex.EncodeToString(sum[:])

	srcRootfs := filepath.Join(work, "rootfs.tar.gz")
	if err := os.WriteFile(srcRootfs, content, 0o644); err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(work, "bundle.zip")
	if err := bundle.Create(bundlePath, testOfflineLock(wantSHA), srcRootfs); err != nil {
		t.Fatal(err)
	}

	opts, cleanup, code := applyInstallSource(
		provision.Options{StateDir: "state"},
		installSource{offline: "bundle.zip"},
		slog.New(slog.DiscardHandler),
	)
	defer cleanup()
	if code != exitOK {
		t.Fatalf("code = %d, want %d", code, exitOK)
	}
	if !filepath.IsAbs(opts.RootfsURL) {
		t.Errorf("RootfsURL = %q, want an absolute path", opts.RootfsURL)
	}
	wantStateDir, err := filepath.Abs("state")
	if err != nil {
		t.Fatal(err)
	}
	extractedDir := filepath.Dir(opts.RootfsURL)
	if filepath.Dir(extractedDir) != wantStateDir {
		t.Errorf("extractedDir = %q, want a subdirectory of %q", extractedDir, wantStateDir)
	}

	fetcher := provision.HTTPFetcher{
		Client: &http.Client{
			Transport: httpRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				t.Errorf("unexpected HTTP request for offline rootfs: %s", req.URL)
				return nil, errors.New("network disabled in test")
			}),
		},
	}
	rc, err := fetcher.Fetch(context.Background(), opts.RootfsURL)
	if err != nil {
		t.Fatalf("HTTPFetcher.Fetch(%q): %v", opts.RootfsURL, err)
	}
	got, readErr := io.ReadAll(rc)
	closeErr := rc.Close()
	if readErr != nil {
		t.Fatalf("reading fetched rootfs: %v", readErr)
	}
	if closeErr != nil {
		t.Fatalf("closing fetched rootfs: %v", closeErr)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("fetched content = %q, want %q", got, content)
	}

	cleanup()
	if _, err := os.Stat(extractedDir); !os.IsNotExist(err) {
		t.Errorf("offline scratch dir still present after cleanup: %v", err)
	}
}
