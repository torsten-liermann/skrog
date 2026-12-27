package provision_test

import (
	"testing"

	"github.com/wslkit/skrog/internal/provision"
	"github.com/wslkit/skrog/internal/release"
)

// An offline install records the temp path the bundle was unpacked to. The
// checksum still says which engine it is; without it `skrog upgrade` offered
// to replace the engine with itself.
func TestEngineRefOfAnOfflineInstall(t *testing.T) {
	m, err := release.Load()
	if err != nil {
		t.Fatal(err)
	}
	var version, want, sum string
	for _, e := range m.Engines {
		for _, r := range e.Rootfs {
			if ref := release.RefFromURL(e.Version, r.URL); r.SHA256 != "" && ref != e.Version {
				version, want, sum = e.Version, ref, r.SHA256
			}
		}
	}
	if sum == "" {
		t.Skip("this build's manifest has no published engine with a revision")
	}

	const unpacked = `C:\Users\me\AppData\Local\Skrog\offline-extract.1.tmp\rootfs.tar.gz`
	im := &provision.Manifest{EngineVersion: version, RootfsURL: unpacked, RootfsSHA256: sum}
	if got := im.EngineRefOrDerived(); got != want {
		t.Errorf("ref = %q, want %q", got, want)
	}
	im.RootfsSHA256 = "0000"
	if got := im.EngineRefOrDerived(); got != version {
		t.Errorf("unknown rootfs: ref = %q, want the bare version %q", got, version)
	}
}
