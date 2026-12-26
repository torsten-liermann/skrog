package dockercli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

const (
	// CredStoreName is the docker config.json credsStore value for the bundled
	// Windows credential helper.
	CredStoreName = "wincred"
	// CredHelperBinary is the executable name docker looks up on PATH when
	// credsStore is CredStoreName.
	CredHelperBinary = "docker-credential-" + CredStoreName
)

// CredStoreResult reports what EnsureCredStore or RemoveCredStore did to
// docker's config.json.
type CredStoreResult struct {
	// Path is the config.json inspected or updated.
	Path string
	// Changed is true when config.json was created or rewritten.
	Changed bool
	// Created is true when config.json did not exist and was created.
	Created bool
	// HasPlaintextAuths is true when config.json had no "credsStore" key but
	// already held credentials under "auths", so EnsureCredStore left the file
	// untouched to avoid shadowing those logins.
	HasPlaintextAuths bool
}

// DockerConfigPath returns the path to docker's config.json, honoring
// DOCKER_CONFIG when set.
func DockerConfigPath() (string, error) {
	if d := os.Getenv("DOCKER_CONFIG"); d != "" {
		return filepath.Join(d, "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("locating home directory: %w", err)
	}
	return filepath.Join(home, ".docker", "config.json"), nil
}

// EnsureCredStore sets "credsStore": "wincred" in docker's config.json if and
// only if the file has no "credsStore" key yet and no existing plain-text
// credentials under "auths". An existing credsStore value of any kind is left
// untouched; if "auths" already holds stored credentials, the file is also
// left untouched (and HasPlaintextAuths is reported) because setting a
// credsStore causes docker's native store to shadow those file entries and log
// the user out. If the file does not exist, it is created with just that
// field. When configPath is empty, DockerConfigPath is used.
//
// All other fields, including unknown ones, are preserved verbatim. Writes are
// atomic and preserve existing file permissions (0600 for a new file). An
// unreadable or invalid file is left untouched and reported via error.
func EnsureCredStore(configPath string) (CredStoreResult, error) {
	var res CredStoreResult
	if configPath == "" {
		var err error
		configPath, err = DockerConfigPath()
		if err != nil {
			return res, err
		}
	}
	res.Path = configPath

	data, mode, existed, err := readConfigFile(configPath)
	if err != nil {
		return res, fmt.Errorf("reading %s: %w", configPath, err)
	}

	var doc map[string]json.RawMessage
	if !existed {
		doc = make(map[string]json.RawMessage, 1)
	} else {
		if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
			if err == nil {
				err = errors.New("expected a JSON object")
			}
			return res, fmt.Errorf("parsing %s: %w", configPath, err)
		}
		if _, exists := doc["credsStore"]; exists {
			return res, nil
		}
		// Setting credsStore while plain-text credentials exist in "auths"
		// shadows them in docker's native store and logs the user out.
		if hasPlaintextAuths(doc["auths"]) {
			res.HasPlaintextAuths = true
			return res, nil
		}
	}

	doc["credsStore"] = json.RawMessage(`"` + CredStoreName + `"`)
	if err := writeConfigFile(configPath, doc, mode); err != nil {
		return res, fmt.Errorf("writing %s: %w", configPath, err)
	}
	res.Changed = true
	res.Created = !existed
	return res, nil
}

// RemoveCredStore removes "credsStore" from docker's config.json if and only
// if its value is still "wincred" and no other docker-credential-wincred
// binary resolves on PATH. When configPath is empty, DockerConfigPath is used;
// when lookPath is nil, exec.LookPath is used.
//
// Missing files and files with any other credsStore value are left untouched.
// Unreadable or invalid JSON is left untouched and reported via error.
func RemoveCredStore(configPath string, lookPath func(string) (string, error)) (CredStoreResult, error) {
	var res CredStoreResult
	if configPath == "" {
		var err error
		configPath, err = DockerConfigPath()
		if err != nil {
			return res, err
		}
	}
	res.Path = configPath

	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if _, err := lookPath(CredHelperBinary); err == nil {
		return res, nil
	}

	data, mode, existed, err := readConfigFile(configPath)
	if err != nil {
		return res, fmt.Errorf("reading %s: %w", configPath, err)
	}
	if !existed {
		return res, nil
	}

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		if err == nil {
			err = errors.New("expected a JSON object")
		}
		return res, fmt.Errorf("parsing %s: %w", configPath, err)
	}
	raw, exists := doc["credsStore"]
	if !exists {
		return res, nil
	}
	var store string
	if err := json.Unmarshal(raw, &store); err != nil || store != CredStoreName {
		return res, nil
	}

	delete(doc, "credsStore")
	if err := writeConfigFile(configPath, doc, mode); err != nil {
		return res, fmt.Errorf("writing %s: %w", configPath, err)
	}
	res.Changed = true
	return res, nil
}

// readConfigFile reads path and returns its contents, existing mode (0600 when
// absent), and whether the file existed. The descriptor is closed before
// returning so Windows callers can rename over path immediately afterwards.
func readConfigFile(path string) ([]byte, os.FileMode, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0o600, false, nil
		}
		return nil, 0, false, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, 0, true, err
	}
	if info.IsDir() {
		return nil, 0, true, fmt.Errorf("%s is a directory", path)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, 0, true, err
	}
	return data, info.Mode().Perm(), true, nil
}

// writeConfigFile encodes doc and replaces path atomically without widening
// permissions. Temp files start at 0600 (os.CreateTemp) and are chmodded after
// close so Windows does not reject (*os.File).Chmod.
func writeConfigFile(path string, doc map[string]json.RawMessage, mode os.FileMode) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// hasPlaintextAuths reports whether the "auths" section contains at least one
// registry entry carrying credentials directly in config.json. Empty objects
// (which docker writes when a credential store is active) do not count.
func hasPlaintextAuths(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var auths map[string]json.RawMessage
	if err := json.Unmarshal(raw, &auths); err != nil {
		return false
	}
	for _, entryRaw := range auths {
		var entry struct {
			Auth          string `json:"auth"`
			Password      string `json:"password"`
			IdentityToken string `json:"identitytoken"`
			RegistryToken string `json:"registrytoken"`
		}
		if err := json.Unmarshal(entryRaw, &entry); err != nil {
			continue
		}
		if entry.Auth != "" || entry.Password != "" ||
			entry.IdentityToken != "" || entry.RegistryToken != "" {
			return true
		}
	}
	return false
}
