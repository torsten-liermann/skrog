package supervise_test

import (
	"context"
	"testing"
	"time"

	"github.com/wslkit/skrog/internal/supervise"
	"github.com/wslkit/skrog/internal/wsl"
)

// procRunner records the context wsl.Local.Start ties its process to.
type procRunner struct{ ctx context.Context }

func (r *procRunner) Run(context.Context, string, ...string) ([]byte, error) { return nil, nil }

func (r *procRunner) Start(ctx context.Context, _ string, _ ...string) (func(), error) {
	r.ctx = ctx
	return func() {}, nil
}

// An engine start runs wsl.exe under the supervisor's lock, so it needs a
// deadline like the stop and the container probe have, or a wedged wslservice
// blocks the tick and every Demand. And dockerd, launched during that start,
// must outlive the deadline: its wsl.exe process is tied to the start's context.
func TestEngineStartHasADeadlineThatDockerdOutlives(t *testing.T) {
	dir := t.TempDir()
	if err := supervise.WriteDesired(dir, supervise.DesiredRunning); err != nil {
		t.Fatal(err)
	}
	e := &fakeEngine{}
	s := &supervise.Supervisor{Engine: e, Config: supervise.Config{StateDir: dir}, Log: quiet()}

	life, endLife := context.WithCancel(context.Background())
	defer endLife()
	began := time.Now()
	s.TickForTest(life)

	e.mu.Lock()
	startCtx := e.startCtx
	e.mu.Unlock()
	if startCtx == nil {
		t.Fatal("the tick did not start the down engine")
	}
	deadline, ok := startCtx.Deadline()
	if !ok {
		t.Fatal("Engine.Start ran with no deadline")
	}
	if got := deadline.Sub(began); got < 5*time.Minute-5*time.Second || got > 5*time.Minute+5*time.Second {
		t.Errorf("Engine.Start deadline %v after the tick, want about 5m", got.Round(time.Second))
	}
	if startCtx.Err() == nil {
		t.Error("the start's context is still live after Start returned")
	}

	// What dockerd's launch would see: the start is over, its context ended,
	// and the process must still be tied to the supervisor's lifetime.
	r := &procRunner{}
	if _, err := (&wsl.Local{Runner: r}).Start(startCtx, "d", "root", "dockerd"); err != nil {
		t.Fatal(err)
	}
	if err := r.ctx.Err(); err != nil {
		t.Fatalf("dockerd's process context ended with the start (%v); the deadline would kill the engine", err)
	}
	endLife()
	if r.ctx.Err() == nil {
		t.Error("dockerd's process context outlived the supervisor")
	}
}

// Adopting a running engine launches its agent again when the previous
// supervisor took it down, which every `skrog upgrade --apply` does. The agent
// must survive the end of the repair: tied to the repair's own context it was
// killed as soon as it was up, and docker commands stayed on the slow
// transport until the engine was restarted.
func TestAgentOfAnAdoptedEngineOutlivesTheRepair(t *testing.T) {
	dir := t.TempDir()
	if err := supervise.WriteDesired(dir, supervise.DesiredRunning); err != nil {
		t.Fatal(err)
	}
	e := &fakeEngine{running: true}
	s := &supervise.Supervisor{Engine: e, Config: supervise.Config{StateDir: dir}, Log: quiet()}

	life, endLife := context.WithCancel(context.Background())
	defer endLife()
	s.TickForTest(life)

	e.mu.Lock()
	reapplyCtx := e.reapplyCtx
	e.mu.Unlock()
	if reapplyCtx == nil {
		t.Fatal("the running engine was not re-applied")
	}
	if reapplyCtx.Err() == nil {
		t.Error("the repair's context is still live after it returned")
	}

	r := &procRunner{}
	if _, err := (&wsl.Local{Runner: r}).Start(reapplyCtx, "d", "root", "skrog-agent"); err != nil {
		t.Fatal(err)
	}
	if err := r.ctx.Err(); err != nil {
		t.Fatalf("the agent's process context ended with the repair (%v)", err)
	}
	endLife()
	if r.ctx.Err() == nil {
		t.Error("the agent's process context outlived the supervisor")
	}
}
