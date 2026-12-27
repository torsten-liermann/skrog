//go:build windows

package upgrade

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

const msiInstallDirKey = `Software\Skrog`

// readMSIInstallDir returns the directory recorded by Skrog's per-user MSI in
// HKCU\Software\Skrog (value InstallDir), or "" when no MSI install is present.
func readMSIInstallDir() string {
	k, err := registry.OpenKey(registry.CURRENT_USER, msiInstallDirKey, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue("InstallDir")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(v)
}
