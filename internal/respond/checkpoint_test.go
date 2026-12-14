package respond

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/oit-cyber/fiach/internal/actionlog"
)

// Execute refuses to run without the head from the change ticket, before it
// reads or writes the log.
func TestExecute_RequiresCheckpoint(t *testing.T) {
	fx := newFixture(t)
	before, err := os.ReadFile(fx.cfg.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	fx.cfg.Checkpoint = actionlog.Head{}
	if _, err := Execute(context.Background(), fx.cfg); err == nil {
		t.Fatal("Execute ran with no checkpoint")
	}
	if fx.sink.calls != 0 {
		t.Errorf("sink calls = %d, want 0", fx.sink.calls)
	}
	after, err := os.ReadFile(fx.cfg.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Error("the log changed")
	}
}

// The attack: after a run, a person puts back the copy of the log from
// before the intent, and replays the used token. The head that the ticket
// holds after the run stops it.
func TestExecute_RefusesRolledBackLog(t *testing.T) {
	fx := newFixture(t)
	old, err := os.ReadFile(fx.cfg.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	oldHead := fx.cfg.Checkpoint
	out, err := Execute(context.Background(), fx.cfg)
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	rollBack := func() {
		t.Helper()
		if err := os.WriteFile(fx.cfg.LogPath, old, 0o600); err != nil { //nolint:gosec // G703: a path under t.TempDir.
			t.Fatal(err)
		}
	}

	rollBack()
	fx.cfg.Checkpoint = out.Head // the ticket holds the head after the run
	_, err = Execute(context.Background(), fx.cfg)
	if !errors.Is(err, actionlog.ErrCheckpointMissing) {
		t.Fatalf("replay on a rolled-back log: err = %v, want ErrCheckpointMissing", err)
	}
	if fx.sink.calls != 1 {
		t.Errorf("sink calls = %d, want 1 (the first run only)", fx.sink.calls)
	}

	// Positive control: with the old head the same replay passes, so the
	// attack is real and the checkpoint is what stops it.
	rollBack()
	fx.cfg.Checkpoint = oldHead
	if _, err := Execute(context.Background(), fx.cfg); err != nil {
		t.Fatalf("control: the replay with the old head failed, so the test proves nothing: %v", err)
	}
}
