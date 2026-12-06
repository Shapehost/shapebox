//go:build integration

package machines

import (
	"errors"
	"testing"
)

// Publication staging must participate in existing capacity consumers, not just
// in the upload admission path. Otherwise a concurrent machine could consume it.
func TestPublicationStagingFencesMachineAdmission(t *testing.T) {
	for _, scope := range []string{"project", "node"} {
		t.Run(scope, func(t *testing.T) {
			s, db, ctx, _, snap, backend := publicationFixture(t)
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			base, err := usage(ctx, tx, "project_id", "project")
			tx.Rollback()
			if err != nil {
				t.Fatal(err)
			}
			var machineDisk int64
			if err = db.QueryRowContext(ctx, `SELECT disk_mib+snapshot_mib FROM machine_templates WHERE id=$1`, snap.TemplateID).Scan(&machineDisk); err != nil {
				t.Fatal(err)
			}
			cap := Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: base.DiskMiB + machineDisk}
			quota := Quota{Pool: "lab", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: base.DiskMiB + machineDisk}
			if scope == "node" {
				err = s.ConfigureCapacity(ctx, "admin", "node-a", cap)
			} else {
				err = s.ConfigureQuota(ctx, "admin", "project", quota)
			}
			if err != nil {
				t.Fatal(err)
			}
			pub, _, err := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend)
			if err != nil {
				t.Fatal(err)
			}
			expected := ErrQuotaExceeded
			if scope == "node" {
				expected = ErrNoCapacity
			}
			if _, _, err = s.Create(ctx, "operator", "project", "next", snap.TemplateID); !errors.Is(err, expected) {
				t.Fatalf("staging not charged to %s admission: %v", scope, err)
			}
			// Administrators cannot reduce a limit below the held staging charge either.
			cap.DiskMiB = base.DiskMiB
			quota.DiskMiB = base.DiskMiB
			if scope == "node" {
				err = s.ConfigureCapacity(ctx, "admin", "node-a", cap)
			} else {
				err = s.ConfigureQuota(ctx, "admin", "project", quota)
			}
			if !errors.Is(err, ErrConflict) {
				t.Fatalf("capacity reduction ignored staging: %v", err)
			}
			canceled, _, err := s.CancelPublication(ctx, "operator", "project", pub.ID, "cancel")
			if err != nil {
				t.Fatal(err)
			}
			if ev := wantAudit(t, ctx, db, "publication.cancel", "operator", "project", pub.ID, canceled.CancelOperationID); ev.Outcome != "succeeded" {
				t.Fatal("undispatched cancel event", ev)
			}
			if _, _, err = s.Create(ctx, "operator", "project", "next", snap.TemplateID); err != nil {
				t.Fatalf("cancel did not restore exact capacity: %v", err)
			}
		})
	}
}
