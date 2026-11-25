package hostruntime

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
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
	for _, kind := range []string{"wrong-inventory", "resource-refused", "cancellation", "shutdown"} {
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
