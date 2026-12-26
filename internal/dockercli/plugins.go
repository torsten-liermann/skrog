package dockercli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// pluginRecordFile lives in the bundle's bin dir so it disappears together
// with the bundle when removed.
const pluginRecordFile = "plugins.json"

// PluginOwnership describes who owns a plugin file on disk.
type PluginOwnership int

const (
	// PluginMissing means no file exists at the plugin's target path.
	PluginMissing PluginOwnership = iota
	// PluginSkrog means the file's SHA-256 matches the install record or, when
	// there is no record, the component's pin in the embedded manifest.
	PluginSkrog
	// PluginUser means a file exists but does not belong to Skrog.
	PluginUser
)

// KeptPlugin records an existing user plugin left untouched by install or
// removal.
type KeptPlugin struct {
	Name string
	Path string
}

// PluginRecord maps each Skrog-placed plugin filename to the SHA-256 recorded
// when Skrog placed it.
type PluginRecord struct {
	hashes map[string]string
	// exists is true whenever plugins.json is present on disk or there is no
	// bundle it could belong to, so a record that omits a plugin (or is
	// unreadable) never falls back to the manifest.
	exists bool
}

// LoadPluginRecord reads plugins.json from binDir. A missing file is not an
// error: next to an existing bundle the record then falls back to the embedded
// manifest, without a bundle it is simply empty.
func LoadPluginRecord(binDir string) (PluginRecord, error) {
	if binDir == "" {
		return PluginRecord{}, nil
	}
	data, err := os.ReadFile(filepath.Join(binDir, pluginRecordFile))
	if errors.Is(err, os.ErrNotExist) {
		// Only a bundle installed before the record existed may fall back to
		// the pins. With no bundle at all nothing here is Skrog's, even if the
		// user happens to have the very version the manifest pins.
		entries, _ := os.ReadDir(binDir)
		return PluginRecord{exists: len(entries) == 0}, nil
	}
	if err != nil {
		return PluginRecord{exists: true}, err
	}
	var hashes map[string]string
	if err := json.Unmarshal(data, &hashes); err != nil {
		return PluginRecord{exists: true}, err
	}
	return PluginRecord{hashes: hashes, exists: true}, nil
}

// Ownership reports whether c's file in pluginDir is missing, belongs to
// Skrog, or belongs to the user.
func (r PluginRecord) Ownership(c Component, pluginDir string) PluginOwnership {
	if pluginDir == "" {
		return PluginMissing
	}
	sum, err := fileSHA256(filepath.Join(pluginDir, c.Target))
	if errors.Is(err, os.ErrNotExist) {
		return PluginMissing
	}
	if err != nil {
		// Unreadable or non-regular file: treat as user-owned so we neither
		// overwrite nor delete it.
		return PluginUser
	}
	if r.exists {
		want, ok := r.hashes[c.Target]
		if ok && strings.EqualFold(sum, strings.TrimSpace(want)) {
			return PluginSkrog
		}
		return PluginUser
	}
	if c.matchesManifestPin(sum) {
		return PluginSkrog
	}
	return PluginUser
}

func (c Component) matchesManifestPin(sum string) bool {
	for _, a := range c.Arch {
		if a.ZipEntry == "" && a.SHA256 != "" && strings.EqualFold(sum, strings.TrimSpace(a.SHA256)) {
			return true
		}
	}
	return false
}

func savePluginRecord(binDir string, hashes map[string]string) error {
	data, err := json.MarshalIndent(hashes, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFile(filepath.Join(binDir, pluginRecordFile), bytes.NewReader(data), 0o644)
}

// RemovePlugins removes only the plugin files in pluginDir that belong to
// Skrog, leaving user-owned plugins intact and returning them in manifest
// order.
func RemovePlugins(m *Manifest, binDir, pluginDir string) []KeptPlugin {
	if m == nil || pluginDir == "" {
		return nil
	}
	rec, _ := LoadPluginRecord(binDir)
	var kept []KeptPlugin
	for _, c := range m.Components {
		if c.Role != RolePlugin {
			continue
		}
		path := filepath.Join(pluginDir, c.Target)
		switch rec.Ownership(c, pluginDir) {
		case PluginSkrog:
			_ = os.Remove(path)
		case PluginUser:
			kept = append(kept, KeptPlugin{Name: c.Name, Path: path})
		}
	}
	return kept
}
