package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A fresh manager has no in-memory fence after helper loss. Its owner-loss
// receipt cannot account for an earlier signed shutdown of the same start.
func TestRecoverStoppedRefusesShutdownBeforeProof(t *testing.T) {
	for _, phase := range []string{"intent", "request", "fallback", "complete", "dangling", "unsafe-directory"} {
		t.Run(phase, func(t *testing.T) {
			m, r := recoveryFixture(t)
			dir := filepath.Join(m.p.Workspace, persistentShutdownFamily)
			switch phase {
			case "unsafe-directory":
				if err := os.Symlink(t.TempDir(), dir); err != nil {
					t.Fatal(err)
				}
			case "dangling":
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("missing", filepath.Join(dir, r.OperationID+".intent.json")); err != nil {
					t.Fatal(err)
				}
			case "complete":
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, r.OperationID+".complete.json"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			default:
				evidence := ShutdownEvidence{Version: 1, StartOperationID: r.OperationID, StartCommandSHA256: r.CommandSHA256, StopOperationID: strings.Repeat("d", 32), GuestBootID: observationFixture().GuestBootID}
				if err := m.recordShutdown(phase, evidence); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			proof := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { calls++; return nil }
			receipt, err := m.recoverStopped(t.Context(), r, proof, proof)
			if !errors.Is(err, ErrRecoveryRequired) || receipt.Valid() || calls != 0 {
				t.Fatalf("err=%v valid=%v proofs=%d", err, receipt.Valid(), calls)
			}
			for _, name := range []string{"persistent-recovery", "persistent/" + r.OperationID + ".stopped.json"} {
				if _, err := os.Lstat(filepath.Join(m.p.Workspace, name)); !os.IsNotExist(err) {
					t.Fatal("unexpected recovery publication", name, err)
				}
			}
		})
	}
}

func TestRecoverStoppedAllowsAnotherStartsShutdown(t *testing.T) {
	m, r := recoveryFixture(t)
	evidence := ShutdownEvidence{Version: 1, StartOperationID: strings.Repeat("c", 32), StartCommandSHA256: r.CommandSHA256, StopOperationID: strings.Repeat("d", 32), GuestBootID: observationFixture().GuestBootID}
	if err := m.recordShutdown("intent", evidence); err != nil {
		t.Fatal(err)
	}
	receipt, err := m.recoverStopped(t.Context(), r, recoveryOK, recoveryOK)
	if err != nil || !receipt.Valid() {
		t.Fatal("unrelated start prevented recovery", err)
	}
}

func TestRecoverStoppedRefusesRepairAcrossShutdown(t *testing.T) {
	m, r := recoveryFixture(t)
	if _, err := m.recoverStopped(t.Context(), r, recoveryOK, recoveryOK); err != nil {
		t.Fatal(err)
	}
	// Model an interrupted terminal publication after receipt sync, then
	// supply conflicting shutdown evidence before a fresh recovery attempt.
	terminal := filepath.Join(m.p.Workspace, "persistent", r.OperationID+".stopped.json")
	if err := os.Truncate(terminal, 0); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(terminal)
	if err != nil {
		t.Fatal(err)
	}
	evidence := ShutdownEvidence{Version: 1, StartOperationID: r.OperationID, StartCommandSHA256: r.CommandSHA256, StopOperationID: strings.Repeat("d", 32), GuestBootID: observationFixture().GuestBootID}
	if err := m.recordShutdown("intent", evidence); err != nil {
		t.Fatal(err)
	}
	deny := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
		t.Fatal("unexpected proof")
		return ErrRecoveryRequired
	}
	if _, err := m.recoverStopped(t.Context(), r, deny, deny); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("recovery repair accepted", err)
	}
	after, err := os.Lstat(terminal)
	if err != nil || !os.SameFile(before, after) || after.Size() != 0 {
		t.Fatal("changed interrupted terminal", err)
	}
}
