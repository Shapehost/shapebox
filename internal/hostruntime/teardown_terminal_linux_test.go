package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestObserveTeardownTerminalsAt(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned inventory fixture")
	}
	for _, kind := range []string{"ordinary", "restart", "warm"} {
		t.Run(kind, func(t *testing.T) {
			var q RecoveryInventoryRequest
			var owner, head, command string
			if kind == "warm" {
				var st PersistentStatus
				q, _, st = teardownWarmFixture(t, false)
				owner, head = q.Owners[0].OwnerOperationID, st.OperationID
			} else {
				q, owner, head = deletedOwnerFixture(t, kind == "restart")
				receipt, err := deleteInFixture(t, q, owner, head)
				command = receipt.CommandSHA256
				deletedPairCheck(t, err)
			}
			root := q.FleetProfile.Workspace
			ws, err := os.Open(root)
			deletedPairCheck(t, err)
			defer ws.Close()
			observe := func(ctx context.Context, want error, ids ...string) []TeardownTerminal {
				t.Helper()
				before := deletedOwnerTree(t, root)
				got, err := ObserveTeardownTerminalsAt(ctx, ws, ids)
				if !errors.Is(err, want) || (want != nil && got != nil) || deletedOwnerTree(t, root) != before {
					t.Fatalf("observed %v, error %v, expected %v, or tree changed", got, err, want)
				}
				return got
			}
			got := observe(t.Context(), nil, owner)
			if len(got) != 1 || got[0].OwnerOperationID != owner || got[0].HeadOperationID != head || got[0].OrdinaryCommandSHA256 != command {
				t.Fatal(got)
			}
			base := filepath.Join(root, "fleet", owner)
			stop := filepath.Join(base, persistentJournalName, head+".stopped.json")
			completed := filepath.Join(root, RebootDeletedOwnerRecordPath(owner, head, "receipt"))
			conflict := filepath.Join(base, checkpointCleanupFamily)
			if kind == "warm" {
				stop = filepath.Join(base, checkpointJournalName, head+teardownStopped)
				completed = filepath.Join(root, RebootCheckpointDeletedOwnerRecordPath(owner, "completed.json"))
				conflict = filepath.Join(base, persistentDeletionFamily)
				if got[0].ProjectID != q.Owners[0].ProjectID || got[0].MachineID != q.Owners[0].MachineID || got[0].GenerationSHA256 != q.OldGeneration.hash() || got[0].NodeID != q.NodeID {
					t.Fatal("foreign warm owner", got)
				}
			}
			for name, digest := range map[string]string{stop: got[0].StopSHA256, completed: got[0].DeleteSHA256} {
				raw, err := os.ReadFile(name)
				deletedPairCheck(t, err)
				if generationDigest(raw) != digest {
					t.Fatal("wrong raw digest", name)
				}
				deletedPairCheck(t, os.WriteFile(name, append(raw, ' '), 0600))
				observe(t.Context(), ErrRecoveryRequired, owner)
				deletedPairCheck(t, os.WriteFile(name, raw, 0600))
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			observe(ctx, context.Canceled, owner)
			observe(t.Context(), ErrInvalid, owner, owner)
			observe(t.Context(), ErrRecoveryRequired, owner, strings.Repeat("f", 32))
			deletedPairCheck(t, os.Mkdir(conflict, 0700))
			observe(t.Context(), ErrRecoveryRequired, owner)
			_, err = ws.Stat()
			deletedPairCheck(t, err)
		})
	}
}

func TestObserveTeardownTerminalsAtWarmAndFork(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned inventory fixture")
	}
	q, _, st := teardownWarmFixture(t, true)
	ws, err := os.Open(q.FleetProfile.Workspace)
	deletedPairCheck(t, err)
	defer ws.Close()
	warm, fork := q.Owners[0].OwnerOperationID, q.Owners[1].OwnerOperationID
	ids := []string{fork, warm}
	got, err := ObserveTeardownTerminalsAt(t.Context(), ws, ids)
	if err != nil || len(got) != 2 || got[0].OwnerOperationID != fork || got[0].HeadOperationID != fork ||
		got[1].OwnerOperationID != warm || got[1].HeadOperationID != st.OperationID {
		t.Fatal(got, err)
	}
}
