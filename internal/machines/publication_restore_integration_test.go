//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func publicationRestoreFixture(t *testing.T) (*Store, *sql.DB, context.Context, *x509.Certificate, Snapshot, SnapshotPublication, PublicationBackend) {
	t.Helper()
	return publicationRestoreSourceFixture(t, true)
}

func publicationRestoreSourceFixture(t *testing.T, release bool) (*Store, *sql.DB, context.Context, *x509.Certificate, Snapshot, SnapshotPublication, PublicationBackend) {
	t.Helper()
	s, db, ctx, cert, c := snapshotFixture(t, true, true)
	snap := snapshotReady(t, s, ctx, cert, c, "publication-restore-source")
	if e := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 8}); e != nil {
		t.Fatal(e)
	}
	backend := PublicationBackend{ID: "lab-store", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend)
	if e != nil {
		t.Fatal(e)
	}
	export, e := s.NextPublication(ctx, cert, backend)
	if e != nil || export == nil {
		t.Fatal(e)
	}
	completion, _, e := s.CompletePublication(ctx, cert, PublicationResult{Command: *export, ManifestSHA256: strings.Repeat("e", 64)})
	if e != nil {
		t.Fatal(e)
	}
	if !release {
		return s, db, ctx, cert, snap, p, backend
	}
	receipt := hostruntime.ExportStatus{Version: 1, Command: *export, CommandSHA256: export.SHA256(), State: "released", Decision: &completion.Decision}
	if _, _, e = s.CompletePublicationRelease(ctx, cert, receipt); e != nil {
		t.Fatal(e)
	}
	return s, db, ctx, cert, snap, p, backend
}
func TestPublicationRestoreSourceUnavailableTargetIdentityAndLifecycle(t *testing.T) {
	s, db, ctx, sourceCert, snap, p, backend := publicationRestoreFixture(t)
	deletion, _, e := s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "remove-local")
	if e != nil {
		t.Fatal(e)
	}
	result := hostruntime.SnapshotResult{Version: 1, OperationID: deletion.OperationID, CommandSHA256: deletion.CommandSHA256, SnapshotID: snap.ID, State: "deleted", Manifest: snap.Manifest, ManifestSHA256: snap.ManifestSHA256}
	if _, _, e = s.CompleteSnapshot(ctx, sourceCert, result); e != nil {
		t.Fatal(e)
	}
	var artifacts []byte
	if e = db.QueryRowContext(ctx, `SELECT manifest FROM node_artifact_policies WHERE id=$1`, snap.Command.ArtifactPolicyID).Scan(&artifacts); e != nil {
		t.Fatal(e)
	}
	addQualifiedNode(t, db, ctx, "node-b", strings.Repeat("b", 32), "bb", string(artifacts))
	if e = s.ConfigureCapacity(ctx, "admin", "node-b", Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); e != nil {
		t.Fatal(e)
	}
	cert := deliveryCert(t, db, ctx, "node-b")
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '1 hour',reported_generation=repeat('8',64) WHERE id='node-a'`); e != nil {
		t.Fatal(e)
	}
	m, replay, e := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend)
	if e != nil || replay || m.NodeID != "node-b" || m.ID == snap.SourceMachineID {
		t.Fatal("independent target admission", m, e)
	}
	disabled := backend
	disabled.Enabled = false
	if again, replay, e := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", disabled); e != nil || !replay || again.ID != m.ID {
		t.Fatal("exact admission replay", e)
	}
	changed := backend
	changed.ConfigSHA256 = strings.Repeat("b", 64)
	if _, _, e = s.RestorePublication(ctx, "operator", "project", p.ID, "restore", changed); !errors.Is(e, ErrConflict) {
		t.Fatal("changed identity replay", e)
	}
	c, e := s.NextCommand(ctx, cert)
	if e != nil || c == nil || c.Version != 4 || c.PublicationRestore == nil || c.RestoreIdentity == nil || c.RestoreIdentity.MachineID != m.ID {
		t.Fatal("command", c, e)
	}
	spec, e := c.PublicationRestoreSpec()
	if e != nil || !spec.Valid() || spec.Source.PublicationManifestSHA256 != strings.Repeat("e", 64) {
		t.Fatal("helper spec", e)
	}
	raw, _ := json.Marshal(c)
	if strings.Contains(string(raw), "/var/") {
		t.Fatal("path leaked")
	}
	if _, e = s.AuthorizePublicationRestore(ctx, cert, c.OperationID, c.SHA256(), executiongrant.PublicationRestoreBeginScope, backend); !errors.Is(e, ErrConflict) {
		t.Fatal("grant before receipt", e)
	}
	if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	for _, scope := range []string{executiongrant.PublicationRestoreBeginScope, executiongrant.PublicationRestoreWriteScope, executiongrant.PublicationRestoreSealScope} {
		grant, e := s.AuthorizePublicationRestore(ctx, cert, c.OperationID, c.SHA256(), scope, backend)
		if e != nil {
			t.Fatal(e)
		}
		if e = executiongrant.VerifyPublicationRestoreFor(s.signer.PublicKey(), grant, scope, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now()); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = s.AuthorizePublicationRestore(ctx, cert, c.OperationID, c.SHA256(), executiongrant.PublicationRestoreWriteScope, disabled); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("disabled backend import", e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL AND staging_mib=40 FROM publication_restore_references WHERE operation_id=$1`, c.OperationID).Scan(&held); e != nil || !held {
		t.Fatal("missing stage/ref", e)
	}
	running := runtimeReport(*c, "running", true)
	if _, _, e = s.ObserveRuntime(ctx, cert, running); e != nil {
		t.Fatal(e)
	}
	if _, replay, e = s.ObserveRuntime(ctx, cert, running); e != nil || !replay {
		t.Fatal("runtime replay", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NOT NULL FROM publication_restore_references WHERE operation_id=$1`, c.OperationID).Scan(&held); e != nil || !held {
		t.Fatal("success retained import holds", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT remote_released_at IS NULL FROM snapshot_publication_reservations WHERE publication_id=$1`, p.ID).Scan(&held); e != nil || !held {
		t.Fatal("restore released remote charge", e)
	}
	// Normal cold start keeps the new guest identity and descriptor without any
	// publication import authority, including when the backend is unavailable.
	stop, _, e := s.Stop(ctx, "operator", "project", m.ID, "stop-restored")
	if e != nil {
		t.Fatal(e)
	}
	stopped := running
	stopped.ReportKey = strings.Repeat("4", 32)
	stopped.ObservedAt = time.Now().UTC()
	stopped.Status.State = "stopped"
	stopped.Status.StoppedAt = &stopped.ObservedAt
	stopped.Status.Evidence.CleanupVerified = true
	if _, _, e = s.ObserveRuntime(ctx, cert, stopped); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: stopped.Status}); e != nil {
		t.Fatal(e)
	}
	next, _, e := s.Start(ctx, "operator", "project", m.ID, "coldstart")
	if e != nil {
		t.Fatal(e)
	}
	cold, e := s.NextCommand(ctx, cert)
	if e != nil || cold == nil || cold.OperationID != next.CurrentOperationID || cold.Version != 2 || cold.PublicationRestore == nil || *cold.RestoreIdentity != *c.RestoreIdentity {
		t.Fatal("coldstart origin", cold, e)
	}
	if _, e = cold.PublicationRestoreSpec(); !errors.Is(e, ErrInvalid) {
		t.Fatal("coldstart reimports", e)
	}
}
func TestPublicationRestoreFreshGrantsDenyRevocationAndDrift(t *testing.T) {
	for _, kind := range []string{"issuer", "backend", "generation", "certificate", "operation", "reference"} {
		t.Run(kind, func(t *testing.T) {
			s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
			m, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend)
			if e != nil {
				t.Fatal(e)
			}
			c, e := s.NextCommand(ctx, cert)
			if e != nil || c == nil {
				t.Fatal(e)
			}
			if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
				t.Fatal(e)
			}
			var q string
			switch kind {
			case "issuer":
				q = `UPDATE project_memberships SET role='viewer' WHERE user_id='operator'`
			case "backend":
				backend.ConfigSHA256 = strings.Repeat("9", 64)
			case "generation":
				q = `UPDATE nodes SET reported_generation=repeat('9',64)`
			case "certificate":
				q = `UPDATE node_certificates SET status='retired',overlap_until=NULL`
			case "operation":
				q = `UPDATE operations SET status='canceled',revision=1 WHERE id='` + m.OperationID + `'`
			case "reference":
				q = `UPDATE publication_restore_references SET released_at=clock_timestamp()`
			}
			if q != "" {
				if _, e = db.ExecContext(ctx, q); e != nil {
					t.Fatal(e)
				}
			}
			if _, e = s.AuthorizePublicationRestore(ctx, cert, c.OperationID, c.SHA256(), executiongrant.PublicationRestoreWriteScope, backend); e == nil {
				t.Fatal("fresh import permitted after", kind)
			}
		})
	}
}
func TestPublicationRestoreAdmissionRejectsInvalidSourcesAndQuota(t *testing.T) {
	for _, kind := range []string{"missing", "foreign", "pending", "canceled", "remote-released", "backend", "policy", "stage-quota", "stage-capacity"} {
		t.Run(kind, func(t *testing.T) {
			s, db, ctx, _, _, p, backend := publicationRestoreFixture(t)
			actor, project := "operator", "project"
			pub := p.ID
			var q string
			switch kind {
			case "missing":
				pub = strings.Repeat("0", 32)
			case "foreign":
				actor, project = "foreign", "foreign-project"
			case "pending":
				q = `UPDATE snapshot_publications SET state='pending'`
			case "canceled":
				q = `UPDATE snapshot_publications SET state='canceling',cancel_operation_id=operation_id`
			case "remote-released":
				q = `UPDATE snapshot_publication_reservations SET remote_released_at=clock_timestamp()`
			case "backend":
				backend.Enabled = false
			case "policy":
				q = `UPDATE node_artifact_policies SET revoked_at=clock_timestamp()`
			case "stage-quota":
				q = `UPDATE project_quotas SET disk_mib=(SELECT sum(disk_mib) FROM machine_reservations WHERE released_at IS NULL)+(SELECT sum(disk_mib) FROM snapshot_reservations WHERE released_at IS NULL)+768`
			case "stage-capacity":
				q = `UPDATE node_capacities SET disk_mib=(SELECT sum(disk_mib) FROM machine_reservations WHERE released_at IS NULL)+(SELECT sum(disk_mib) FROM snapshot_reservations WHERE released_at IS NULL)+768`
			}
			if q != "" {
				if _, e := db.ExecContext(ctx, q); e != nil {
					t.Fatal(e)
				}
			}
			if _, _, e := s.RestorePublication(ctx, actor, project, pub, "restore", backend); e == nil {
				t.Fatal("invalid admission", kind)
			}
			var n int
			if e := db.QueryRowContext(ctx, `SELECT count(*) FROM publication_restore_references`).Scan(&n); e != nil || n != 0 {
				t.Fatal("partial reservation", n, e)
			}
		})
	}
}
func TestPublicationRestoreOutboxRollbackAndFailedBootCleanup(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	if _, e := db.ExecContext(ctx, `ALTER TABLE outbox_events ADD CONSTRAINT restore_reject CHECK(false) NOT VALID`); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend); e == nil {
		t.Fatal("failed outbox admitted")
	}
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM publication_restore_references`).Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
	if _, e := db.ExecContext(ctx, `ALTER TABLE outbox_events DROP CONSTRAINT restore_reject`); e != nil {
		t.Fatal(e)
	}
	m, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextCommand(ctx, cert)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	stopped := runtimeReport(*c, "stopped", false)
	if _, _, e = s.ObserveRuntime(ctx, cert, stopped); e != nil {
		t.Fatal(e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL FROM publication_restore_references WHERE operation_id=$1`, c.OperationID).Scan(&held); e != nil || !held {
		t.Fatal("failed boot freed unknown import", e)
	}
	d, _, e := s.Delete(ctx, "operator", "project", m.ID, "cleanup")
	if e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL FROM publication_restore_references WHERE operation_id=$1`, c.OperationID).Scan(&held); e != nil || !held {
		t.Fatal("delete request released import", e)
	}
	if _, _, e = s.CompleteDelete(ctx, cert, deleteReceipt(*c, d, stopped)); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NOT NULL FROM publication_restore_references WHERE operation_id=$1`, c.OperationID).Scan(&held); e != nil || !held {
		t.Fatal("verified deletion retained import", e)
	}
}
