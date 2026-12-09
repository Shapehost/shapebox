package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func transitionDeadExecutionFixture(t *testing.T) (*PersistentManager, TransitionTerminalExecution) {
	t.Helper()
	m, r, o := transitionExecutionOnDiskFixture(t)
	now := time.Now().UTC()
	c := TransitionTerminalCommand{Version: 1, OperationID: strings.Repeat("e", 32), Resume: r.Command, ExpectedOwnership: o, Kind: "dead_exit", IssuedAt: now}
	prepared, err := readPersistentPrepared(m.p.Workspace, r.Command.Identity.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	launched, err := readPersistentLaunched(m.p.Workspace, r.Command.Identity.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	p := TransitionTerminalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: strings.Repeat("a", 64), SessionID: strings.Repeat("b", 32), InventorySHA256: transitionDeadInventory(c, prepared, launched), PreparedAt: now, ExpiresAt: now.Add(time.Minute)}
	e := TransitionTerminalExecution{Command: c, Preparation: p}
	if !e.Valid() {
		t.Fatal("invalid dead execution")
	}
	return m, e
}
func TestTransitionDeadExecutorRecordsExactExitAndReplays(t *testing.T) {
	m, e := transitionDeadExecutionFixture(t)
	calls := 0
	check := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { calls++; return nil }
	result, err := m.executeTransitionDeadLocked(context.Background(), e, check, check)
	if err != nil || !e.AcceptsResult(result) || calls != 3 {
		t.Fatal("terminal", err, calls)
	}
	store, err := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	owner, found, err := store.LookupTransitionOwnership(context.Background(), e.Command.Resume.Manifest.CheckpointID, e.Command.Resume.ManifestSHA256)
	if err != nil || !found || owner.Phase != "transition_exited" || owner.ResumeExit == nil || *owner.ResumeExit != *result.Exit || owner.Transition != e.Command.ExpectedOwnership.Transition {
		t.Fatal("wrong durable exit", err)
	}
	calls = 0
	replay, err := m.executeTransitionDeadLocked(context.Background(), e, check, check)
	if err != nil || replay.SHA256() != result.SHA256() || calls != 2 {
		t.Fatal("lost reply replay", err, calls)
	}
	g, err := readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil || !g.active || g.diskMiB == 0 {
		t.Fatal("terminal alone released debt", err)
	}
	if _, err = store.Verify(context.Background(), e.Command.Resume.Manifest.CheckpointID, e.Command.Resume.ManifestSHA256); err != nil {
		t.Fatal("source payload changed", err)
	}
}
func TestTransitionDeadExecutorRefusesBeforeMutation(t *testing.T) {
	for _, kind := range []string{"wrong-inventory", "resource-refused", "cancellation", "shutdown", "no-owner-lock"} {
		t.Run(kind, func(t *testing.T) {
			m, e := transitionDeadExecutionFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			check := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { return nil }
			switch kind {
			case "wrong-inventory":
				e.Preparation.InventorySHA256 = strings.Repeat("f", 64)
			case "resource-refused":
				check = func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
					return ErrRecoveryRequired
				}
			case "cancellation":
				check = func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { cancel(); return nil }
			case "no-owner-lock":
				// A preparation that failed to take the owner lock (CKP-16).
				m.releaseLock()
			case "shutdown":
				dir, err := checkpointDirectory(m.p.Workspace, "persistent-shutdown")
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(dir, e.Command.Resume.Identity.OperationID+".intent.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			drain := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
				t.Fatal("drain before authority proof")
				return nil
			}
			if _, err := m.executeTransitionDeadLocked(ctx, e, check, drain); err == nil {
				t.Fatal("unsafe execution accepted")
			}
			for _, suffix := range []string{".transition-terminal-intent.json", ".transition-terminal.json", ".resume-exited.json"} {
				if _, err := os.Stat(filepath.Join(m.p.Workspace, "persistent-checkpoints", e.Command.Resume.Identity.OperationID+suffix)); !os.IsNotExist(err) {
					t.Fatal("refusal published receipt", suffix)
				}
			}
		})
	}
}

// CKP-100 (review): the dead-exit executor has no crash hooks, so its injected
// drain proofs mark the points around the completion stamp. Cancellation in
// the drain before the stamp leaves no receipt; cancellation after the
// receipt (in the second drain) does not turn the durable receipt into a
// failure, and the exit record still completes under the local allowance.
func TestTransitionDeadExecutorDecidesCancellationAtCompletionStamp(t *testing.T) {
	for _, mode := range []string{"before_stamp", "after_receipt"} {
		t.Run(mode, func(t *testing.T) {
			m, e := transitionDeadExecutionFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			check := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { return nil }
			drains := 0
			drain := func(c context.Context, _ Profile, _ PersistentOwnership, _ LaunchedOwnership) error {
				drains++
				if mode == "before_stamp" && drains == 1 {
					cancel()
				}
				if mode == "after_receipt" && drains == 2 {
					cancel()
					if c.Err() != nil {
						return c.Err()
					}
					deadline, ok := c.Deadline()
					if left := time.Until(deadline); !ok || left > receiptCommitAllowance || left < receiptCommitAllowance-10*time.Second {
						t.Error("post-receipt drain bound", deadline, ok)
					}
				}
				return nil
			}
			result, err := m.executeTransitionDeadLocked(ctx, e, check, drain)
			receipt := filepath.Join(m.p.Workspace, "persistent-checkpoints", e.Command.Resume.Identity.OperationID+".transition-terminal.json")
			exited := filepath.Join(m.p.Workspace, "persistent-checkpoints", e.Command.Resume.Identity.OperationID+".resume-exited.json")
			if mode == "before_stamp" {
				if err == nil || drains != 1 {
					t.Fatal("cancellation before the stamp accepted", err, drains)
				}
				for _, path := range []string{receipt, exited} {
					if _, err := os.Stat(path); !os.IsNotExist(err) {
						t.Fatal("refusal published receipt", path)
					}
				}
				return
			}
			if err != nil || !e.AcceptsResult(result) || drains != 2 {
				t.Fatal("durable receipt reported failed after cancellation", err, drains)
			}
			for _, path := range []string{receipt, exited} {
				if _, err := os.Stat(path); err != nil {
					t.Fatal("receipt or exit record missing", path, err)
				}
			}
			store, err := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			owner, found, err := store.LookupTransitionOwnership(context.Background(), e.Command.Resume.Manifest.CheckpointID, e.Command.Resume.ManifestSHA256)
			if err != nil || !found || owner.Phase != "transition_exited" || owner.ResumeExit == nil || *owner.ResumeExit != *result.Exit {
				t.Fatal("exit not recorded after cancellation", err, found)
			}
		})
	}
}
