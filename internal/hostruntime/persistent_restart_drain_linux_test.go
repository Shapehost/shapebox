//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeletedRestartDrainRequiresCompleteExactTerminalChain(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	root, e := os.MkdirTemp("/run", "agents-cloud-restart-drain-")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(root, 0700); e != nil {
		os.RemoveAll(root)
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	t.Setenv("TMPDIR", root)
	for _, change := range []string{"valid", "missing_delete", "missing_phase", "changed_phase", "missing_stop", "wrong_command", "retained_disk", "symlink", "hardlink", "canceled"} {
		t.Run(change, func(t *testing.T) {
			m, r := restartFixture(t)
			if e := prepareRestartHandoffWithClone(context.Background(), m.p, restartPhaseForTest(t, m, r.Spec.OperationID), copyCloneForTest); e != nil {
				t.Fatal(e)
			}
			fakeStoppedRestart(t, m, r)
			receipt, e := m.Delete(context.Background(), r.Spec.OperationID, r.Spec.CommandSHA256, strings.Repeat("e", 32))
			if e != nil {
				t.Fatal(e)
			}
			// Existing fake stop fixtures use now+1s; normalize their terminal deletion
			// timestamp without sleeping, preserving the actual handoff/Delete topology.
			receipt.DeletedAt = time.Now().UTC().Add(2 * time.Second)
			rewrite := func(path string, v any) {
				t.Helper()
				raw, e := json.Marshal(v)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(path, raw, 0600); e != nil {
					t.Fatal(e)
				}
			}
			deletion := filepath.Join(m.p.Workspace, "persistent-deletions", r.Spec.OperationID)
			rewrite(deletion+".intent.json", receipt)
			rewrite(deletion+".receipt.json", receipt)
			phase := filepath.Join(m.p.Workspace, "persistent-lineage", r.Spec.OperationID+".prepared.json")
			switch change {
			case "missing_delete":
				if e = os.Remove(deletion + ".receipt.json"); e != nil {
					t.Fatal(e)
				}
			case "missing_phase":
				if e = os.Remove(phase); e != nil {
					t.Fatal(e)
				}
			case "changed_phase":
				altered := r
				altered.Spec.CommandSHA256 = strings.Repeat("f", 64)
				rewrite(phase, altered)
			case "missing_stop":
				if e = os.Remove(filepath.Join(m.p.Workspace, "persistent", r.Spec.OperationID+".stopped.json")); e != nil {
					t.Fatal(e)
				}
			case "wrong_command":
				receipt.CommandSHA256 = strings.Repeat("f", 64)
				rewrite(deletion+".intent.json", receipt)
				rewrite(deletion+".receipt.json", receipt)
			case "retained_disk":
				if e = os.Mkdir(filepath.Join(m.p.Workspace, "persistent-disks", r.Spec.OperationID), 0700); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				if e = os.Rename(phase, phase+".saved"); e != nil {
					t.Fatal(e)
				}
				if e = os.Symlink(phase+".saved", phase); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e = os.Link(phase, filepath.Join(t.TempDir(), "link")); e != nil {
					t.Fatal(e)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if change == "canceled" {
				cancel()
			}
			e = VerifyDeletedRestartHistory(ctx, m.p.Workspace)
			if (e == nil) != (change == "valid") {
				t.Fatalf("case %s accepted=%v error=%v", change, e == nil, e)
			}
		})
	}
}
