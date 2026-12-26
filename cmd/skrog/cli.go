package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/wslkit/skrog/internal/dockercli"
	"github.com/wslkit/skrog/internal/provision"
	"github.com/wslkit/skrog/internal/version"
	"github.com/wslkit/skrog/internal/winproxy"
)

// runCLI is `skrog cli`: install the bundled docker CLI + compose + buildx +
// credential helper so Docker Desktop can be removed entirely (#66).
func runCLI(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: skrog cli <install|status|uninstall> [flags]")
		return exitUsage
	}
	switch args[0] {
	case "install":
		return runCLIInstall(args[1:])
	case "status":
		return runCLIStatus(args[1:])
	case "uninstall":
		return runCLIUninstall(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "skrog cli: unknown subcommand %q (install|status|uninstall)\n", args[0])
		return exitUsage
	}
}

// cliBinDir is where the bundled docker.exe and credential helper live: the
// directory Skrog puts on PATH.
func cliBinDir(stateDir string) string { return filepath.Join(stateDir, "bin") }

// Overridable in tests so CLI bundle tests stay hermetic.
var (
	loadCLIManifest    = dockercli.Load
	removeFromUserPath = dockercli.RemoveFromUserPath
	userPathContains   = dockercli.UserPathContains
)

// cliPluginDir is docker's cli-plugins directory, honoring DOCKER_CONFIG.
func cliPluginDir() string {
	if d := os.Getenv("DOCKER_CONFIG"); d != "" {
		return filepath.Join(d, "cli-plugins")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".docker", "cli-plugins")
}

func runCLIInstall(args []string) int {
	fs := flag.NewFlagSet("cli install", flag.ContinueOnError)
	var (
		stateDir = fs.String("state-dir", "", "override Skrog's state directory")
		noPath   = fs.Bool("no-path", false, "do not add the bundle to your user PATH")
	)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: skrog cli install [--no-path]

Downloads and installs the upstream Docker command-line tools pinned in this
build — the docker CLI, the compose, buildx and model plugins, and the wincred
credential helper — so you can uninstall Docker Desktop and still run docker on
Windows. Every download is checksum-verified against the embedded manifest;
nothing is fetched as "latest".

The docker CLI and the credential helper go in the bin/ directory under the
state dir (added to your user PATH unless --no-path); the plugins go in
docker's cli-plugins directory so `+"`docker compose`"+`, `+"`docker buildx`"+` and `+"`docker model`"+` work.
If docker's config.json has no credsStore or existing plain-text logins, credsStore is set to "wincred".

Exit codes: 0 ok, %d error, %d usage.

flags:
`, exitError, exitUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	opts := optsWithResolvedStateDir(provision.Options{StateDir: *stateDir})
	winproxy.SetStateDir(opts.StateDir)
	binDir := cliBinDir(opts.StateDir)
	pluginDir := cliPluginDir()
	log := cliLogger(false)

	m, err := loadCLIManifest()
	if err != nil {
		fmt.Fprintf(os.Stderr, "skrog: %v\n", err)
		return exitError
	}

	ctx, stop := interruptible()
	defer stop()

	res, err := dockercli.Stage(ctx, m, dockercli.Options{
		BinDir:    binDir,
		PluginDir: pluginDir,
		CacheDir:  filepath.Join(opts.StateDir, "cli", "cache"),
		Logger:    log,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "skrog: installing the docker CLI bundle: %v\n", err)
		return exitError
	}

	fmt.Printf("\nInstalled the Docker CLI bundle (%s):\n\n", dockercli.HostArch())
	for _, t := range res.Installed {
		fmt.Printf("  %-10s %-8s  %s\n", t.Name, t.Version, t.Path)
	}
	if len(res.Kept) > 0 {
		fmt.Println()
		for _, k := range res.Kept {
			fmt.Printf("Kept existing %s plugin (not installed by Skrog); remove %s and run `skrog cli install` again to install the bundled version.\n", k.Name, k.Path)
		}
	}
	if len(res.Skipped) > 0 {
		fmt.Printf("\nNot available for %s in this build: %s\n",
			dockercli.HostArch(), strings.Join(res.Skipped, ", "))
	}

	if !*noPath {
		added, err := dockercli.AddToUserPath(binDir)
		switch {
		case err != nil:
			fmt.Fprintf(os.Stderr, "\nskrog: could not update your PATH (%v).\n"+
				"Add this directory to PATH yourself:\n  %s\n", err, binDir)
		case added:
			fmt.Printf("\nAdded to your user PATH:\n  %s\n"+
				"Open a NEW terminal for `docker` to resolve here.\n", binDir)
		default:
			fmt.Printf("\nAlready on your user PATH:\n  %s\n", binDir)
		}
	} else {
		fmt.Printf("\nAdd this directory to your PATH to use the bundled docker:\n  %s\n", binDir)
	}

	configureCredStore(os.Stdout, os.Stderr, res.Installed, "")
	warnIfShadowed(binDir)
	fmt.Printf("\nVerify in a new terminal:  docker version   docker compose version   docker buildx version   docker model version\n")
	return exitOK
}

func runCLIStatus(args []string) int {
	fs := flag.NewFlagSet("cli status", flag.ContinueOnError)
	var (
		stateDir = fs.String("state-dir", "", "override Skrog's state directory")
		asJSON   = fs.Bool("json", false, "emit machine-readable JSON")
	)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	opts := optsWithResolvedStateDir(provision.Options{StateDir: *stateDir})
	binDir := cliBinDir(opts.StateDir)
	pluginDir := cliPluginDir()

	m, err := loadCLIManifest()
	if err != nil {
		fmt.Fprintf(os.Stderr, "skrog: %v\n", err)
		return exitError
	}

	arch := dockercli.HostArch()
	rec, _ := dockercli.LoadPluginRecord(binDir)
	report := cliStatusJSON{Arch: arch, BinDir: binDir, Tools: []cliToolJSON{}}
	userOwned := map[string]bool{}
	anyMissing := false
	for _, c := range m.Components {
		dir := binDir
		if c.Role == dockercli.RolePlugin {
			dir = pluginDir
		}
		path := filepath.Join(dir, c.Target)
		t := cliToolJSON{
			Name: c.Name, Version: c.Version, Role: string(c.Role), Path: path,
			Available: c.Published(arch),
		}
		if c.Role == dockercli.RolePlugin {
			switch rec.Ownership(c, pluginDir) {
			case dockercli.PluginSkrog:
				t.Installed = true
			case dockercli.PluginUser:
				userOwned[c.Name] = true
			default:
				if t.Available {
					anyMissing = true
				}
			}
		} else if _, err := os.Stat(path); err == nil {
			t.Installed = true
		} else if t.Available {
			anyMissing = true
		}
		report.Tools = append(report.Tools, t)
	}
	report.OnPath, _ = userPathContains(binDir)
	if active, err := exec.LookPath("docker"); err == nil {
		report.ActiveDocker = active
	}

	if *asJSON {
		if code := emitJSON(report); code != exitOK {
			return code
		}
		// Exit 3 still signals "something to install", like the human output.
		if anyMissing {
			return exitNotFound
		}
		return exitOK
	}

	fmt.Printf("Docker CLI bundle (%s):\n\n", arch)
	for _, t := range report.Tools {
		state := "missing"
		switch {
		case t.Installed:
			state = "installed"
		case userOwned[t.Name]:
			// The version is the bundle's, not that of the user's file.
			state, t.Version = "user-installed", "-"
		case !t.Available:
			state = "n/a for " + arch
		}
		fmt.Printf("  %-10s %-8s %-16s %s\n", t.Name, t.Version, state, t.Path)
	}
	fmt.Printf("\n  bin on user PATH: %v  (%s)\n", report.OnPath, binDir)
	if report.ActiveDocker != "" {
		fmt.Printf("  active docker:    %s\n", report.ActiveDocker)
	} else {
		fmt.Printf("  active docker:    none on PATH\n")
	}

	if anyMissing {
		fmt.Printf("\nRun `skrog cli install` to install the missing tools.\n")
		return exitNotFound
	}
	return exitOK
}

func runCLIUninstall(args []string) int {
	fs := flag.NewFlagSet("cli uninstall", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "", "override Skrog's state directory")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	opts := optsWithResolvedStateDir(provision.Options{StateDir: *stateDir})
	if removeCLIBundle(opts.StateDir) != nil {
		return exitError
	}
	fmt.Println("Docker CLI bundle removed.")
	return exitOK
}

type cliBundleRemoval struct {
	out            io.Writer
	errOut         io.Writer
	pluginDir      string
	configPath     string
	removeFromPath func(string) (bool, error)
	removeAll      func(string) error
	lookPath       func(string) (string, error)
}

// removeCLIBundle undoes `skrog cli install`: the plugins it placed, its PATH
// entry and its bin dir. Shared with `skrog uninstall --purge` (#577), which
// must not delete bin/ and leave a PATH entry pointing at nothing.
func removeCLIBundle(stateDir string) error {
	return removeCLIBundleWith(stateDir, cliBundleRemoval{
		out:            os.Stdout,
		errOut:         os.Stderr,
		pluginDir:      cliPluginDir(),
		removeFromPath: removeFromUserPath,
		removeAll:      os.RemoveAll,
		lookPath:       exec.LookPath,
	})
}

func removeCLIBundleWith(stateDir string, deps cliBundleRemoval) error {
	binDir := cliBinDir(stateDir)

	m, _ := loadCLIManifest()

	// Check before removing binDir so `skrog uninstall --purge` does not touch
	// credsStore on machines where `skrog cli install` was never run.
	helperPath := bundledHelperPath(m, binDir)
	_, err := os.Stat(helperPath)
	hadHelper := err == nil

	// Remove only the plugins we placed; leave any the user installed or
	// replaced themselves. Must run before binDir (and its plugins.json) is
	// removed.
	for _, k := range dockercli.RemovePlugins(m, binDir, deps.pluginDir) {
		fmt.Fprintf(deps.out, "Kept %s (not installed by Skrog).\n", k.Path)
	}
	// Take our bin dir off PATH, then remove it.
	if removed, err := deps.removeFromPath(binDir); err != nil {
		fmt.Fprintf(deps.errOut, "skrog: could not update PATH: %v\n", err)
	} else if removed {
		fmt.Fprintf(deps.out, "Removed from user PATH: %s\n", binDir)
	}
	removeErr := deps.removeAll(binDir)
	if removeErr != nil {
		fmt.Fprintf(deps.errOut, "skrog: removing %s: %v\n", binDir, removeErr)
	}
	// Even if RemoveAll fails partway through (e.g. docker.exe still running),
	// clear credsStore when the helper itself is already gone; a retry will no
	// longer see it and would leave credsStore pointing at a missing binary.
	helperGone := hadHelper
	if helperGone && removeErr != nil {
		_, statErr := os.Stat(helperPath)
		helperGone = errors.Is(statErr, os.ErrNotExist)
	}
	unconfigureCredStore(deps.out, deps.errOut, helperGone, deps.configPath, deps.lookPath)
	return removeErr
}

func hasInstalledHelper(installed []dockercli.InstalledTool) bool {
	for _, t := range installed {
		if t.Role == dockercli.RoleHelper && t.Name == dockercli.CredStoreName {
			return true
		}
	}
	return false
}

func bundledHelperPath(m *dockercli.Manifest, binDir string) string {
	target := dockercli.CredHelperBinary + ".exe"
	if m != nil {
		if c, err := m.Component(dockercli.CredStoreName); err == nil && c.Target != "" {
			target = c.Target
		}
	}
	return filepath.Join(binDir, target)
}

func configureCredStore(out, errOut io.Writer, installed []dockercli.InstalledTool, configPath string) {
	if !hasInstalledHelper(installed) {
		return
	}
	res, err := dockercli.EnsureCredStore(configPath)
	switch {
	case err != nil:
		target := res.Path
		if target == "" {
			target = "docker config.json"
		}
		fmt.Fprintf(errOut, "\nskrog: warning: could not update %s (%v); leaving it untouched.\n",
			target, err)
	case res.Changed:
		fmt.Fprintf(out, "\nConfigured \"credsStore\": %q in %s\n",
			dockercli.CredStoreName, res.Path)
	case res.HasPlaintextAuths:
		fmt.Fprintf(out, "\nNote: the registry passwords in %s are stored unencrypted; leaving it untouched.\n"+
			"      To move them to Windows Credential Manager, add \"credsStore\": %q to that file and run `docker login` again for each registry.\n",
			res.Path, dockercli.CredStoreName)
	}
}

func unconfigureCredStore(out, errOut io.Writer, hadHelper bool, configPath string, lookPath func(string) (string, error)) {
	if !hadHelper {
		return
	}
	res, err := dockercli.RemoveCredStore(configPath, lookPath)
	switch {
	case err != nil:
		target := res.Path
		if target == "" {
			target = "docker config.json"
		}
		fmt.Fprintf(errOut, "skrog: warning: could not update %s (%v); leaving it untouched.\n",
			target, err)
	case res.Changed:
		fmt.Fprintf(out, "Removed \"credsStore\": %q from %s\n",
			dockercli.CredStoreName, res.Path)
	}
}

// warnIfShadowed notes when the docker that resolves on PATH is NOT the one we
// just installed, and says what will actually fix it. Which depends on where
// the shadowing entry lives: a machine-PATH one cannot be out-ordered from the
// user PATH at all, and the old text promised it would be (#282).
func warnIfShadowed(binDir string) {
	active, err := exec.LookPath("docker")
	if err != nil {
		return
	}
	activeDir := filepath.Dir(active)
	if strings.EqualFold(activeDir, filepath.Clean(binDir)) {
		return
	}
	// The origin travels so the advice can name what it is rather than guess
	// Docker Desktop; empty when this docker matches no install we recognise.
	origin := ""
	for _, b := range version.FindDockerBinaries(version.Env{SkrogBin: binDir}) {
		if strings.EqualFold(b.Path, active) {
			origin = string(b.Origin)
			break
		}
	}
	fmt.Printf("\nNote: `docker` currently resolves to %s\n      %s\n",
		active, dockercli.ShadowAdvice(dockercli.PathScopeOf(activeDir), activeDir, origin))
}
