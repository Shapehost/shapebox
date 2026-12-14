//go:build integration

package machines

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestUpgradeTargetPolicy(t *testing.T) {
	_, db, ctx, _ := admissionFixture(t)
	target := hostruntime.RuntimeArtifacts{
		Architecture: "amd64", Helper: strings.Repeat("a", 64),
		Firecracker: strings.Repeat("2", 64), Jailer: strings.Repeat("3", 64),
		Kernel: strings.Repeat("4", 64), RootFS: strings.Repeat("5", 64), DataDisk: strings.Repeat("6", 64),
	}
	p, err := enrollment.NewStore(db, nil).ApproveArtifacts(ctx, "admin", "lab", strings.Repeat("b", 32), target)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, mutation string }{
		{"wrong pool", "pool='other'"},
		{"revoked", "revoked_at=clock_timestamp()"},
		{"digest", "manifest_sha256=repeat('0',64)"},
		{"extra field", `manifest=manifest || '{"extra":true}'::jsonb`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := upgradeMaintenanceTx(t, db, ctx)
			if _, err := tx.ExecContext(ctx, "UPDATE node_artifact_policies SET "+tc.mutation+" WHERE id=$1", p.ID); err != nil {
				t.Fatal(err)
			}
			lock, err := lockUpgradeMaintenance(ctx, tx, "admin", "node-a")
			if err != nil {
				t.Fatal(err)
			}
			if err := lock.lockTargetPolicy(ctx, p.ID, target); !errors.Is(err, ErrConflict) {
				t.Fatal(err)
			}
		})
	}
	tx := upgradeMaintenanceTx(t, db, ctx)
	lock, err := lockUpgradeMaintenance(ctx, tx, "admin", "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := lock.lockTargetPolicy(ctx, p.ID, target); err != nil {
		t.Fatal(err)
	}
	if err := lock.lockTargetPolicy(ctx, "bad", target); !errors.Is(err, ErrInvalid) {
		t.Fatal("malformed policy id", err)
	}
	other := target
	other.Helper = strings.Repeat("b", 64)
	if err := lock.lockTargetPolicy(ctx, p.ID, other); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if err := lock.lockTargetPolicy(ctx, p.ID, hostruntime.RuntimeArtifacts{}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	const probe = "SELECT id FROM node_artifact_policies WHERE id=$1 FOR NO KEY UPDATE NOWAIT"
	var id string
	var pgErr *pgconn.PgError
	if err := db.QueryRowContext(ctx, probe, p.ID).Scan(&id); !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatal("revocation lock available during assessment", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, probe, p.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}

	// Reverse the order. The assessment must re-evaluate revoked_at after
	// waiting for the writer, even though its statement began before commit.
	writer := upgradeMaintenanceTx(t, db, ctx)
	var blocker, waiter int
	if err := writer.QueryRowContext(ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp() WHERE id=$1 RETURNING pg_backend_pid()`, p.ID).Scan(&blocker); err != nil {
		t.Fatal(err)
	}
	reader := upgradeMaintenanceTx(t, db, ctx)
	lock, err = lockUpgradeMaintenance(ctx, reader, "admin", "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&waiter); err != nil {
		t.Fatal(err)
	}
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- lock.lockTargetPolicy(wait, p.ID, target) }()
	waitForUpgradeBlock(t, db, wait, blocker, waiter, done)
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrConflict) {
		t.Fatal("accepted revoked policy after lock wait", err)
	}
}

func TestUpgradeTargetBinaryOnly(t *testing.T) {
	s, db, ctx, _ := admissionFixture(t)
	source := *restartReceiptFixture(t).HostGeneration
	source.CgroupDevice, source.CgroupInode = 1, 2
	if _, err := db.ExecContext(ctx, "UPDATE nodes SET reported_generation=$1 WHERE id='node-a'", source.SHA256()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetNodeMaintenanceMode(ctx, "admin", "node-a", NodeMaintenanceTransition{From: NodeModeActive, To: NodeModeCordoned}); err != nil {
		t.Fatal(err)
	}
	target := *source.Artifacts
	target.Helper = strings.Repeat("b", 64)
	approval := enrollment.NewStore(db, nil)
	p, err := approval.ApproveArtifacts(ctx, "admin", "lab", strings.Repeat("b", 32), target)
	if err != nil {
		t.Fatal(err)
	}
	changed := target
	changed.Kernel = strings.Repeat("d", 64)
	other, err := approval.ApproveArtifacts(ctx, "admin", "lab", strings.Repeat("d", 32), changed)
	if err != nil {
		t.Fatal(err)
	}
	tx := upgradeMaintenanceTx(t, db, ctx)
	lock, err := lockUpgradeMaintenance(ctx, tx, "admin", "node-a")
	if err != nil {
		t.Fatal(err)
	}
	stale := source
	stale.CgroupInode++
	legacy := source
	legacy.CgroupDevice, legacy.CgroupInode = 0, 0
	for _, tc := range []struct {
		name           string
		g              hostruntime.HostGeneration
		policy, helper string
		want           error
	}{
		{"missing cgroup", legacy, p.ID, target.Helper, ErrInvalid},
		{"unchanged", source, p.ID, source.HelperSHA256, ErrInvalid},
		{"invalid digest", source, p.ID, "bad", ErrInvalid},
		{"changed kernel", source, other.ID, target.Helper, ErrConflict},
		{"stale source", stale, p.ID, target.Helper, ErrConflict},
	} {
		plan, got, err := lock.assessBinaryUpgrade(ctx, tc.g, tc.policy, tc.helper)
		if !errors.Is(err, tc.want) || plan.NodeID != "" || got != (hostruntime.RuntimeArtifacts{}) {
			t.Fatal(tc.name, err)
		}
	}
	plan, got, err := lock.assessBinaryUpgrade(ctx, source, p.ID, target.Helper)
	if err != nil || got != target || plan.ReportedGenerationSHA256 != source.SHA256() || !plan.Upgrade.Allowed || source.Artifacts.Helper != source.HelperSHA256 {
		t.Fatal("binary-only assessment", err)
	}
}
