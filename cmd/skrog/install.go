package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/wslkit/skrog/internal/autostart"
	"github.com/wslkit/skrog/internal/config"
	"github.com/wslkit/skrog/internal/dockerctx"
	"github.com/wslkit/skrog/internal/integrate"
	"github.com/wslkit/skrog/internal/logging"
	"github.com/wslkit/skrog/internal/pipeproxy"
	"github.com/wslkit/skrog/internal/provision"
	"github.com/wslkit/skrog/internal/supervise"
	tgt "github.com/wslkit/skrog/internal/target"
	"github.com/wslkit/skrog/internal/winproxy"
	"github.com/wslkit/skrog/internal/wsl"
)

// cliLogger prints progress as plain lines rather than structured logfmt: this
// is a person watching an install, not a log aggregator.
func cliLogger(quiet bool) *slog.Logger {
	level := slog.LevelInfo
	if quiet {
		level = slog.LevelWarn
	}
	return slog.New(newConsoleHandler(os.Stderr, level))
}

// interruptible returns a context cancelled on Ctrl-C, so a long download stops
// promptly and leaves no partial file behind (the provisioner handles cleanup).
func interruptible() (context.Context, func()) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}

func runInstall(args []string) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	var (
		engineVersion = fs.String("engine-version", "", "engine version to install (default: this build's default)")
		distro        = fs.String("distro", "", "WSL distro name (default: "+provision.DefaultDistro+")")
		dataDir       = fs.String("data-dir", "", "where the distro's VHDX lives (default: under the state dir)")
		stateDir      = fs.String("state-dir", "", "override Skrog's state directory")
		headless      = fs.Bool("headless", false, "never prompt; for unattended and CI installs")
		noAutostart   = fs.Bool("no-autostart", false, "do not register the supervisor to start at logon")
		noVerifySig   = fs.Bool("no-verify-signature", false, "skip the rootfs signature check for this install (the SHA-256 pin still applies)")
		rootfsURL     = fs.String("rootfs-url", "", "override the rootfs URL (development)")
		rootfsSHA     = fs.String("rootfs-sha256", "", "expected rootfs SHA-256; required with --rootfs-url")
		asJSON        = fs.Bool("json", false, "emit the resulting manifest as JSON")
		configPath    = fs.String("config", "", "declarative install from a skrog.yaml (see `skrog config export`)")
		locked        = fs.String("locked", "", "install the exact engine pinned in a skrog.lock (see `skrog lock`)")
		offline       = fs.String("offline", "", "install entirely from an air-gap bundle .zip (see `skrog bundle`)")
	)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: skrog install [flags]

Provisions the Skrog engine distro: checks the host, downloads and verifies the
rootfs, imports it as a WSL2 distro, and starts the engine.

The rootfs is always checksum-verified. Version pinning is a contract: this
build installs exactly the components in its embedded manifest, and nothing is
fetched as "latest".

Exit codes: 0 ok, %d error, %d usage, %d unsupported platform (the engine
rootfs is amd64-only; see issue #388).

flags:
`, exitError, exitUsage, exitUnsupported)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	log := cliLogger(*asJSON)

	if *configPath != "" {
		return runInstallFromConfig(*configPath, provision.Options{
			Distro:   *distro,
			StateDir: *stateDir,
			DataDir:  *dataDir,
			Headless: *headless,
		}, *engineVersion, *noAutostart, *asJSON, log)
	}

	ctx, stop := interruptible()
	defer stop()

	opts, cleanup, code := prepareInstallOptions(ctx, provision.Options{
		Distro:   *distro,
		StateDir: *stateDir,
		DataDir:  *dataDir,
		Headless: *headless,
	}, installSource{
		engineVersion: *engineVersion,
		locked:        *locked,
		offline:       *offline,
		rootfsURL:     *rootfsURL,
		rootfsSHA:     *rootfsSHA,
	}, *noVerifySig, log)
	defer cleanup()
	if code != exitOK {
		return code
	}

	winproxy.SetStateDir(opts.StateDir)

	p := &provision.Provisioner{Logger: log}
	manifest, err := p.Install(ctx, opts)
	if err != nil {
		// A preflight failure is the user's to act on, and its remedies are
		// already formatted; anything else is reported plainly.
		var pfe *provision.PreflightError
		if errors.As(err, &pfe) {
			fmt.Fprint(os.Stderr, "skrog: cannot install yet.\n\n")
			for _, p := range pfe.Report.Problems {
				fmt.Fprintf(os.Stderr, "  %s\n    fix: %s\n\n", p.Summary, p.Remedy)
			}
			return exitError
		}
		fmt.Fprintf(os.Stderr, "skrog: install failed: %v\n", err)
		return exitError
	}

	return completeInstall(ctx, os.Stdout, p, opts, manifest, *noAutostart, *asJSON, installHost{}, log)
}

// installHost holds the host integrations touched after provisioning. Zero
// fields use the real Windows implementations; tests inject fakes so wiring
// can be exercised without touching the registry, Event Log, pipes or docker.
type installHost struct {
	selectPipe          func() (name, reason string)
	enableAutostart     func() error
	disableAutostart    func() error
	registerEventSource func() error
	dockerCtx           *dockerctx.Manager
}

func (h installHost) pipe(stateDir string) (string, string) {
	// When this install's supervisor is already running, use the endpoint it
	// bound rather than probing pipes: SelectPipeName would see our own
	// supervisor holding the default pipe and fall back to skrog_engine.
	// Gated on the lock because endpoint.json outlives a supervisor killed hard.
	if stateDir != "" && supervise.Held(stateDir) {
		if e, ok := supervise.ReadEndpoint(stateDir); ok {
			return e.Pipe, e.Reason
		}
	}
	if h.selectPipe != nil {
		return h.selectPipe()
	}
	return pipeproxy.SelectPipeName("")
}

func (h installHost) enableLogon() error {
	if h.enableAutostart != nil {
		return h.enableAutostart()
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return autostart.Enable(exe)
}

func (h installHost) disableLogon() error {
	if h.disableAutostart != nil {
		return h.disableAutostart()
	}
	return autostart.Disable()
}

func (h installHost) eventSource() error {
	if h.registerEventSource != nil {
		return h.registerEventSource()
	}
	return logging.RegisterEventSource()
}

func (h installHost) contextManager() *dockerctx.Manager {
	if h.dockerCtx != nil {
		return h.dockerCtx
	}
	return &dockerctx.Manager{}
}

// installOutcome carries what post-install wiring established so the JSON
// emitter and human printer render the same run without duplicating steps.
type installOutcome struct {
	manifest            *provision.Manifest
	pipe                string
	pipeReason          string
	dockerHost          string
	contextReady        bool
	autostartRegistered bool
}

func (o installOutcome) asJSON() installJSON {
	var m provision.Manifest
	if o.manifest != nil {
		m = *o.manifest
	}
	return installJSON{
		Manifest:      m,
		Pipe:          o.pipe,
		DockerHost:    o.dockerHost,
		DockerContext: o.contextReady,
		Autostart:     o.autostartRegistered,
	}
}

// wireDockerContext ensures the shared `skrog` docker context points at
// dockerHost, records the endpoint (and any prior owner) on manifest, and
// saves the updated manifest. Failures downgrade to warnings through log: a
// missing docker CLI is not a reason to fail a working install.
func wireDockerContext(ctx context.Context, p *provision.Provisioner, opts provision.Options, manifest *provision.Manifest, dockerHost string, mgr *dockerctx.Manager, log *slog.Logger) bool {
	// What the context pointed at before, so repointing an existing one is
	// visible rather than silent: the `skrog` context is a single global
	// object, and on a machine with a second install this is another
	// install's engine being taken over (#217).
	previousHost, _ := mgr.Endpoint(ctx)
	if err := mgr.Ensure(ctx, dockerHost); err != nil {
		// A missing docker CLI is not a reason to fail a working install.
		var noCLI *dockerctx.ErrNoDockerCLI
		if errors.As(err, &noCLI) {
			log.Warn("docker context not created", "reason", err)
		} else {
			log.Warn("could not wire the docker context", "error", err)
		}
		return false
	}
	if manifest != nil {
		ownHost := manifest.DockerContextHost
		servedHost := ""
		if served := supervise.ReadServedPipe(optsWithResolvedStateDir(opts).StateDir); served != "" {
			servedHost = pipeproxy.DockerHostFor(served)
		}
		manifest.DockerContextHost = dockerHost
		if previousHost != "" && previousHost != dockerHost &&
			previousHost != ownHost && previousHost != servedHost {
			// Another install had it. Say so, and remember where to put it
			// back — uninstalling this one must not leave that install with
			// no context (#217).
			log.Warn("the `skrog` docker context now points at this install",
				"was", previousHost, "now", dockerHost,
				"note", "uninstalling this install restores it")
			manifest.DockerContextPrevious = previousHost
		}
		if err := p.SaveManifest(opts, manifest); err != nil {
			log.Warn("could not record the docker context endpoint", "error", err)
		}
	}
	return true
}

// finishInstall runs the host wiring that completes an install: pipe
// selection, logon autostart registration and intent recording, Event Log
// source registration, and `skrog` docker context wiring.
func finishInstall(ctx context.Context, p *provision.Provisioner, opts provision.Options, manifest *provision.Manifest, noAutostart bool, host installHost, log *slog.Logger) installOutcome {
	// The context points at whichever pipe the bridge will serve, decided the
	// same way `skrog proxy` decides it so the two cannot disagree.
	stateDir := optsWithResolvedStateDir(opts).StateDir
	pipe, pipeReason := host.pipe(stateDir)
	dockerHost := pipeproxy.DockerHostFor(pipe)

	// Autostart is registered by default: "install once, docker ps works
	// forever" is the headline promise, and a supervisor that only runs when
	// launched by hand does not deliver it. Refusal is honest, not fatal —
	// missing skrogw.exe (a bare go-build binary rather than a release zip)
	// downgrades to a warning with the manual alternative named.
	autostartRegistered := false
	if !noAutostart {
		if err := host.enableLogon(); err != nil {
			log.Warn("autostart not registered", "reason", err,
				"fix", "run `skrog start` after each logon, or `skrog autostart enable` from a release install")
		} else {
			autostartRegistered = true
			log.Info("supervisor will start at logon", "disable", "skrog autostart disable")
		}
	}
	// The choice is recorded either way (#515), including when registration
	// just failed: "you asked for autostart and do not have it" is what doctor
	// should then say. --no-autostart records off WITHOUT removing an existing
	// entry, because the Run entry is per user while this install's state is
	// per state dir -- a second install beside a real one (the e2e suite runs
	// exactly that) must not unregister the first.
	if err := recordAutostart(optsWithResolvedStateDir(opts).StateDir, !noAutostart); err != nil {
		log.Warn("autostart choice not recorded", "error", err)
	}

	// Registering the Event Log source needs elevation; cosmetic when absent
	// (entries render with a boilerplate prefix), so best-effort by design.
	if err := host.eventSource(); err != nil {
		log.Debug("event log source not registered (needs elevation; cosmetic)", "error", err)
	}

	contextReady := wireDockerContext(ctx, p, opts, manifest, dockerHost, host.contextManager(), log)

	return installOutcome{
		manifest:            manifest,
		pipe:                pipe,
		pipeReason:          pipeReason,
		dockerHost:          dockerHost,
		contextReady:        contextReady,
		autostartRegistered: autostartRegistered,
	}
}

// completeInstall performs the post-install host wiring and writes either the
// JSON document or the human summary to stdout. Both output modes run the same
// steps and differ only in what they print.
func completeInstall(ctx context.Context, stdout io.Writer, p *provision.Provisioner, opts provision.Options, manifest *provision.Manifest, noAutostart, asJSON bool, host installHost, log *slog.Logger) int {
	outcome := finishInstall(ctx, p, opts, manifest, noAutostart, host, log)
	if asJSON {
		return emitJSONTo(stdout, outcome.asJSON())
	}
	printInstallSummary(ctx, stdout, p, opts, outcome, noAutostart)
	printCLIHintIfMissing(stdout)
	return exitOK
}

func printInstallSummary(ctx context.Context, w io.Writer, p *provision.Provisioner, opts provision.Options, out installOutcome, noAutostart bool) {
	fmt.Fprintf(w, `
Engine installed and running.

  distro   %s
  engine   %s
  data     %s
  pipe     %s  (%s)

`, out.manifest.Distro, out.manifest.EngineVersion, out.manifest.DataDir, out.pipe, out.pipeReason)

	fmt.Fprintf(w, `Start the always-on bridge:

  skrog start

`)
	if out.contextReady {
		// Which command to show depends on which pipe we took, and the old
		// message ignored that: it said "use docker normally" and then handed
		// the user `--context skrog`, a flag most of them never need (#272).
		//
		// When the default pipe was free we are serving the endpoint
		// `docker.exe` already talks to, so plain `docker run` works and the
		// context is only there for switching between engines. Showing the
		// flag as the happy path made the product look like it needs ceremony
		// it does not, on exactly the machine it is built for — one without
		// Docker Desktop.
		if out.pipe == pipeproxy.DefaultPipeName {
			fmt.Fprintf(w, `Then use docker normally:

  docker run --rm hello-world

Skrog is serving the pipe docker already talks to, so no flag is needed. The
%q context points here explicitly, for switching between engines:

  docker --context %s run --rm hello-world

`, dockerctx.Name, dockerctx.Name)
		} else {
			fmt.Fprintf(w, `Docker Desktop is serving the default pipe, so Skrog took its own. Reach it
with the %q context:

  docker --context %s run --rm hello-world

Or make it the default for every shell:

  docker context use %s

`, dockerctx.Name, dockerctx.Name, dockerctx.Name)
		}
	} else {
		fmt.Fprintf(w, `Then point a docker client at it:

  $env:DOCKER_HOST = "%s"
  docker run --rm hello-world

`, out.dockerHost)
	}
	if !noAutostart {
		fmt.Fprintln(w, "From your next logon the supervisor starts automatically;")
		fmt.Fprintln(w, "`skrog autostart disable` turns that off.")
	}
	fmt.Fprintln(w)
	// The live mount, read the way doctor reads it: the engine is running
	// here, and ~/.wslconfig is the guess that is wrong in the cases that
	// matter (see provision.MountTransport).
	fmt.Fprint(w, virtiofsHint(p.MountTransport(ctx, opts), out.manifest.WSLVersion))
}

// prepareInstallOptions builds the provision.Options for `skrog install`:
// resolves the state directory, selects the rootfs source, applies the
// signature-verification setting and folds in per-start engine settings so
// the engine Install starts has them on its first start.
func prepareInstallOptions(ctx context.Context, opts provision.Options, src installSource, noVerifySig bool, log *slog.Logger) (provision.Options, func(), int) {
	opts = optsWithResolvedStateDir(opts)

	opts, cleanup, code := applyInstallSource(opts, src, log)
	if code != exitOK {
		return opts, cleanup, code
	}

	// Signature verification is opt-in (#147) and lives in config so a fleet
	// sets it once. --no-verify-signature turns it off for one install and says
	// so out loud, because an unlogged bypass of a security check is worse than
	// not having the check.
	if c, err := config.Load(opts.StateDir); err == nil && c.VerifySignature {
		if noVerifySig {
			log.Warn("skipping the rootfs signature check (--no-verify-signature); " +
				"the SHA-256 pin is still enforced")
		} else {
			opts.VerifySignature = true
		}
	}

	return startOptions(ctx, opts), cleanup, exitOK
}

// boolCount returns how many of its arguments are true.
func boolCount(bs ...bool) int {
	n := 0
	for _, b := range bs {
		if b {
			n++
		}
	}
	return n
}

func runUninstall(args []string) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	var (
		distro    = fs.String("distro", "", "WSL distro name (default: from the install manifest)")
		stateDir  = fs.String("state-dir", "", "override Skrog's state directory")
		yes       = fs.Bool("yes", false, "skip the confirmation prompt")
		keepCache = fs.Bool("keep-cache", false, "keep the downloaded engine image, so a reinstall skips the download")
		purge     = fs.Bool("purge", false, "also delete snapshots, the audit log and the docker CLI bundle")
	)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: skrog uninstall [--yes] [--keep-cache] [--purge]

Stops the supervisor, unregisters the engine distro and removes Skrog's own
state: settings, logs, secrets and the downloaded engine image. Nothing else
on the system is touched.

This DELETES the distro, and with it every image, container and volume it
holds. Export anything you want to keep first.

Three things in the state directory are yours rather than the engine's, and
stay unless you pass --purge:

  snapshots\   images and volumes exported with `+"`skrog snapshot`"+`
  audit.log    the audit record, if `+"`config set audit on`"+` was used
  bin\         the docker CLI from `+"`skrog cli install`"+`, which may drive
               other engines (`+"`skrog cli uninstall`"+` removes just that)

Uninstall lists what it kept. Files in the state directory that Skrog did not
create are never deleted.

Named engines (`+"`skrog target create`"+`) under the same state directory are
removed too, and the prompt lists them. Their snapshots and audit logs are
kept the same way, in kept-engines\, unless you pass --purge. To remove just
one, use `+"`skrog target remove <name>`"+`.

The distro to remove comes from the install manifest. With no manifest, an
explicit --distro is removed as named; otherwise skrog-engine is removed only
if its disk is in this state directory, so uninstalling one --state-dir can
never take another install's engine.

Exit codes: 0 ok, %d error, %d refused (the distro is not this install's).

flags:
`, exitError, exitUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	opts := provision.Options{Distro: *distro, StateDir: *stateDir}
	log := cliLogger(false)
	p := &provision.Provisioner{Logger: log}
	if refuseDistroConflict(p, opts) {
		return exitUsage
	}

	// A named engine is removed with `skrog target remove`; uninstalling one as
	// if it were an install would leave its context and logon entry behind.
	baseDir := optsWithResolvedStateDir(opts).StateDir
	if name, ok := tgt.NameOf(baseDir); ok {
		fmt.Fprintf(os.Stderr, "skrog: %s is the state of the engine %q; remove it with `skrog target remove %s`\n",
			baseDir, name, name)
		return exitUsage
	}
	// The default engine's uninstall promises to remove everything Skrog created,
	// and the named engines under this state dir are Skrog's. They go too, and the
	// prompt says so.
	namedEngines, _ := tgt.List(baseDir)

	// Say what will actually be destroyed, using the recorded manifest rather
	// than a guess, before asking.
	ownManifest, _ := p.ReadManifest(opts)
	// And refuse here, before the prompt and before anything below is
	// removed, if the distro is only a guess by name that is not this state
	// dir's (#610). Uninstall enforces it again, but by then the named
	// engines, autostart entry and context would already be gone.
	var (
		resolved provision.UninstallTarget
		err      error
	)
	if uninstallStep(context.Background(), uninstallStepTimeout, func(ctx context.Context) {
		resolved, err = p.UninstallTarget(ctx, opts)
	}) {
		wedgedWSLHelp("listing the WSL distros", uninstallStepTimeout)
		return exitError
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "skrog: %v\n", err)
		return exitUsage
	}
	target := resolved.Distro

	if !*yes {
		fmt.Printf("This will unregister the WSL distro %q and delete all images, "+
			"containers and volumes in it,\nand remove Skrog's settings, logs and "+
			"downloads from %s.\n", target, baseDir)
		if len(namedEngines) > 0 {
			fmt.Printf("It will also remove the %d named engine(s) %s, with everything in them.\n",
				len(namedEngines), strings.Join(namedEngines, ", "))
		}
		fmt.Print("This cannot be undone. Continue? [y/N] ")
		var answer string
		fmt.Scanln(&answer)
		if answer != "y" && answer != "Y" {
			fmt.Println("aborted")
			return exitOK
		}
	}

	ctx, stop := interruptible()
	defer stop()

	for _, name := range namedEngines {
		code := exitOK
		if uninstallStep(ctx, uninstallDistroTimeout, func(ctx context.Context) {
			code = targetRemove(ctx, baseDir, name, true, *purge)
		}) {
			wedgedWSLHelp(fmt.Sprintf("removing engine %q", name), uninstallDistroTimeout)
			return exitError
		}
		if code != exitOK {
			fmt.Fprintf(os.Stderr, "skrog: could not remove engine %q; the default engine was not uninstalled\n", name)
			return code
		}
	}

	// Autostart goes first: a Run entry pointing at a binary that is about to
	// stop having anything to supervise would relaunch a supervisor into an
	// empty install at next logon. Ownership-checked, so uninstalling a
	// secondary install (the e2e suite beside a real one) cannot delete the
	// primary install's entry.
	if exe, err := os.Executable(); err == nil {
		if removed, err := autostart.DisableIfOwned(filepath.Dir(exe)); err != nil {
			log.Warn("could not remove the autostart entry", "error", err)
		} else if removed {
			log.Info("autostart entry removed")
		}
	}
	if err := logging.UnregisterEventSource(); err != nil {
		log.Debug("event log source not unregistered (needs elevation; cosmetic)", "error", err)
	}

	// Then the supervisor, and it has to be here rather than nowhere (#474).
	//
	// Nothing was stopping it before. On a real install it is a DETACHED
	// process — `skrog start` spawns it and releases it, autostart launches
	// it at logon, skrogw.exe relaunches it after a crash — so uninstall is
	// not its parent and never was. The only uninstall that ever ran beside a
	// live supervisor and looked clean was the e2e suite's, which kills its
	// own child by handle first.
	//
	// What the leftover does is why this is not tidiness: it serves a pipe
	// into a distro about to be unregistered, it rewrites endpoint records
	// into the state dir being emptied, and it re-points the shared `skrog`
	// docker context — which is exactly the object the step below is deciding
	// whether it may remove (#217, #471). Hence the order: a supervisor
	// stopped after that step could hand the context straight back.
	//
	// It must not be able to abort an uninstall, though. A wedged supervisor
	// is a warning; everything else still has to go.
	if err := stopSupervisor(optsWithResolvedStateDir(opts).StateDir); err != nil {
		log.Warn("continuing the uninstall with the supervisor still running", "error", err)
	}

	// Unwire every distro wsl-integrate touched: "nothing else on the system
	// was modified" must include profile scripts in the user's own distros.
	//
	// Bounded, and a timeout here is a warning: these are the user's own
	// distros, and a wedged one must not keep Skrog's engine installed.
	if uninstallStep(ctx, uninstallStepTimeout, func(ctx context.Context) {
		unwireIntegrations(ctx, opts, &wsl.Local{}, log)
	}) {
		log.Warn("unwiring wsl-integrate distros did not finish in time; profile scripts may remain",
			"timeout", uninstallStepTimeout)
	}

	// Remove the context before the distro: leaving a context pointed at a
	// pipe nobody serves would make every later docker command fail, which is
	// not "nothing else on the system was modified".
	//
	// But the `skrog` context is a single global object, and a machine can
	// have more than one install — the e2e suite runs one beside a real one.
	// Removing it unconditionally took the first install's context away when
	// the second was uninstalled, and the symptom (`context "skrog": context
	// not found`) looked like Skrog was broken rather than like a cleanup
	// that reached too far (#217). So: only if it is still ours.
	// docker.exe has no deadline either.
	cctx, ccancel := context.WithTimeout(ctx, uninstallStepTimeout)
	defer ccancel()
	mgr := &dockerctx.Manager{}
	switch ours, why := contextIsOurs(cctx, mgr, ownManifest, optsWithResolvedStateDir(opts).StateDir); {
	case !ours:
		log.Info("leaving the `skrog` docker context alone", "reason", why)

	case ownManifest != nil && ownManifest.DockerContextPrevious != "":
		// This install took the context over from another one. Hand it back
		// instead of deleting it: that install is still running, and its
		// docker commands go through this exact context.
		if err := mgr.Ensure(cctx, ownManifest.DockerContextPrevious); err != nil {
			log.Warn("could not restore the docker context", "error", err,
				"to", ownManifest.DockerContextPrevious)
		} else {
			log.Info("docker context handed back to the install that had it",
				"endpoint", ownManifest.DockerContextPrevious)
		}

	default:
		if err := mgr.Remove(cctx, ""); err != nil {
			var noCLI *dockerctx.ErrNoDockerCLI
			if errors.As(err, &noCLI) {
				log.Debug("no docker CLI, nothing to unwire", "reason", err)
			} else {
				log.Warn("could not remove the docker context", "error", err)
			}
		}
	}

	var uerr error
	if uninstallStep(ctx, uninstallDistroTimeout, func(ctx context.Context) {
		uerr = p.Uninstall(ctx, opts)
	}) {
		wedgedWSLHelp(fmt.Sprintf("removing the %s distro", target), uninstallDistroTimeout)
		return exitError
	}
	if uerr != nil {
		fmt.Fprintf(os.Stderr, "skrog: %v\n", uerr)
		return exitError
	}

	// Then the state dir itself (#577). Uninstall used to stop at the distro
	// and the manifest, and still say "nothing else was modified" over the
	// agent secret and ~200 MB of rootfs tarballs.
	if *purge {
		// Through the CLI's own uninstall, so its PATH entry goes with it.
		if err := removeCLIBundle(baseDir); err != nil {
			fmt.Fprintln(os.Stderr, "skrog: the docker CLI bundle was not removed")
		}
	}
	res, err := provision.RemoveState(baseDir, *keepCache, *purge)
	if err != nil {
		fmt.Fprintf(os.Stderr, "skrog: %v\n", err)
	}
	printStateCleanup(baseDir, res)
	if err != nil {
		return exitError
	}
	return exitOK
}

// unwireIntegrations reverses every `skrog wsl-integrate` entry recorded for
// opts, resolving the default state directory when --state-dir was not given.
func unwireIntegrations(ctx context.Context, opts provision.Options, w wsl.WSL, log *slog.Logger) {
	(&integrate.Manager{
		WSL:      w,
		StateDir: optsWithResolvedStateDir(opts).StateDir,
		Logger:   log,
	}).RemoveAll(ctx)
}

// printStateCleanup ends an uninstall by saying what is still on disk and
// why, instead of a blanket "nothing else was modified" (#577).
func printStateCleanup(stateDir string, res provision.StateCleanup) {
	fmt.Println("Removed. Nothing else on the system was modified.")
	if len(res.Kept) == 0 && len(res.Unknown) == 0 {
		return
	}
	fmt.Printf("\nStill in %s:\n", stateDir)
	for _, k := range res.Kept {
		fmt.Printf("  %-12s %s\n", k, keptReason(k))
	}
	for _, u := range res.Unknown {
		fmt.Printf("  %-12s not created by Skrog, left alone\n", u)
	}
	if len(res.Kept) > 0 {
		fmt.Println("\n`skrog uninstall --purge` removes the kept items too; it is safe to run again.")
	}
}

func keptReason(name string) string {
	switch {
	case name == "snapshots":
		return "your exported images and volumes"
	case strings.HasPrefix(name, "audit.log"):
		return "the audit record"
	case name == "bin":
		return "the docker CLI (`skrog cli uninstall` removes it)"
	case name == tgt.KeptEnginesDir:
		return "snapshots and audit logs of removed named engines"
	case name == "rootfs":
		return "the engine download, kept by --keep-cache"
	}
	return "kept"
}

// contextIsOurs decides whether `skrog uninstall` may remove the shared
// `skrog` docker context (#217), and says why when it may not.
//
// The rule: the context is ours if it still points where this install wired
// it. If another install has since repointed it, that install is using it and
// it is not ours to delete — removing it there is how uninstalling a second
// install broke the first one.
//
// An install that predates the recorded endpoint gets the old behaviour. That
// is deliberate: those machines were installed when one install was the only
// possibility, so the context almost certainly is theirs, and leaving a
// context pointed at a pipe nobody serves would break every later docker
// command — the worse of the two failures.
func contextIsOurs(ctx context.Context, mgr *dockerctx.Manager, m *provision.Manifest, stateDir string) (bool, string) {
	if m == nil || m.DockerContextHost == "" {
		return true, ""
	}
	current, err := mgr.Endpoint(ctx)
	if err != nil {
		// No docker CLI, or no context: Remove handles both, and guessing
		// "not ours" here would leave a dangling context behind instead.
		return true, ""
	}
	if current == m.DockerContextHost {
		return true, ""
	}
	// The manifest records what INSTALL wired, and the supervisor can have
	// re-pointed the same context since: `skrog supervise --pipe custom`
	// calls Ensure with its own endpoint, and nothing writes that back to the
	// manifest.
	//
	// Uninstall then compared a context its own supervisor had set against
	// the install-time value, decided another install owned it, and left a
	// context pointing at a pipe it was about to delete. "Nothing left
	// behind" (#217) was reaching too far in one direction and not far
	// enough in the other.
	//
	// served-pipe is the durable record of what this install last asked to
	// serve (#429) -- written at supervisor start and deliberately not
	// cleared on exit, which is exactly what makes it readable here, after
	// the supervisor has gone.
	if served := supervise.ReadServedPipe(stateDir); served != "" {
		if current == pipeproxy.DockerHostFor(served) {
			return true, ""
		}
	}
	return false, fmt.Sprintf(
		"it points at %s, not this install's %s — another install owns it now",
		current, m.DockerContextHost)
}
