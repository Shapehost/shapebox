//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

func TestOrdinaryCleanupTypedPublicationRepair(t *testing.T) {
	for _, kind := range []string{"exact", "foreign"} {
		t.Run(kind, func(t *testing.T) {
			f, c := ordinaryCleanupDiskFixture(t)
			e := prepareOrdinaryCleanupDisk(t, f, c)
			_, err := f.executeOrdinaryResumeCleanup(context.Background(), e, func(stage string) error {
				if stage == "plan_published" {
					return ErrRecoveryRequired
				}
				return nil
			})
			if err == nil {
				t.Fatal("interruption missing")
			}
			recovery := c.Disposal.Command.Recovery
			authority := checkpoint.OrdinaryTerminalCollectionAuthority{Version: 1, OperationID: c.OperationID, OwnershipSHA256: checkpoint.OwnershipSHA256(recovery.Command.ExpectedOwnership), RecoverySHA256: recovery.SHA256(), DisposalSHA256: c.Disposal.SHA256(), TerminalAt: c.Disposal.CompletedAt}
			if kind == "foreign" {
				authority.RecoverySHA256 = strings.Repeat("e", 64)
			}
			stage := checkpoint.OrdinaryTerminalPublicationStages(recovery.Command.Resume.Manifest.CheckpointID, authority)[0]
			path := filepath.Join(f.managers[c.DiskOwnerOperationID].p.Workspace, "checkpoint-artifacts", stage)
			if err = os.WriteFile(path, nil, 0600); err != nil {
				t.Fatal(err)
			}
			f = reopenOrdinaryCleanupFixture(t, f, c)
			repair := OrdinaryResumeCleanupRepair{Generation: 2, OperationID: strings.Repeat("2f", 16), PriorExecutionSHA256: e.SHA256()}
			if kind == "foreign" {
				now := time.Now().UTC()
				_, err = f.PrepareOrdinaryResumeCleanup(context.Background(), OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: c, Repair: repair, IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
				if err == nil {
					t.Fatal("foreign stage accepted")
				}
				if _, err = os.Lstat(path); err != nil {
					t.Fatal("foreign stage removed", err)
				}
				return
			}
			retry := prepareOrdinaryCleanupDisk(t, f, c, repair)
			result, err := f.ExecuteOrdinaryResumeCleanup(context.Background(), retry)
			if err != nil || !retry.AcceptsResult(result) {
				t.Fatal("repair", err)
			}
			f = reopenOrdinaryCleanupFixture(t, f, c)
			got, found, err := f.LookupOrdinaryResumeCleanup(context.Background(), c)
			if err != nil || !found || got.SHA256() != result.SHA256() {
				t.Fatal("lookup", err)
			}
		})
	}
}
