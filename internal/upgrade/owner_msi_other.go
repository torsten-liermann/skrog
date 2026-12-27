//go:build !windows

package upgrade

func readMSIInstallDir() string { return "" }
