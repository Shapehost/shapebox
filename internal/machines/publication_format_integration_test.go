//go:build integration

package machines

import (
	"context"
	"crypto/sha256"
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

func TestPublicationFormatFreshDeniedWithoutHolds(t *testing.T) {
	s, db, ctx, cert, snap, b := publicationFixture(t)
	if _, _, e := s.CreatePublicationWithFormat(ctx, "operator", "project", snap.ID, "compressed", b, compressedPublicationFormat()); !errors.Is(e, ErrNoCapacity) {
		t.Fatal(e)
	}
	for _, table := range []string{"snapshot_publications", "snapshot_publication_reservations", "snapshot_transfer_references"} {
		var n int
		if e := db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n); e != nil || n != 0 {
			t.Fatal(table, n, e)
		}
	}
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "legacy", b)
	if e != nil {
		t.Fatal(e)
	}
	if p.PublicationFormat != nil {
		t.Fatal("legacy selector")
	}
	if _, _, e = s.CreatePublicationWithFormat(ctx, "operator", "project", snap.ID, "legacy", b, compressedPublicationFormat()); !errors.Is(e, ErrConflict) {
		t.Fatal("idempotency alias", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE snapshot_publications SET manifest_version=2,manifest_format=$2,encoder_profile=$3 WHERE id=$1`, p.ID, compressedPublicationFormat().Format, compressedPublicationFormat().EncoderProfile); e != nil {
		t.Fatal(e)
	}

	// Historical exact v2 admission retry is a lookup, not new authority.
	request, _ := json.Marshal(publicationAdmissionRequest{SnapshotID: snap.ID, Backend: b, PublicationFormat: compressedPublicationFormat()})
	hash := sha256.Sum256(request)
	if _, e = db.ExecContext(ctx, `UPDATE operations SET request_sha256=$2,desired_state=$3 WHERE id=$1`, p.OperationID, hash[:], string(request)); e != nil {
		t.Fatal(e)
	}
	if old, replay, e := s.CreatePublicationWithFormat(ctx, "operator", "project", snap.ID, "legacy", b, compressedPublicationFormat()); e != nil || !replay || old.ID != p.ID || old.PublicationFormat == nil {
		t.Fatal("historical admission retry", e)
	}
	if _, _, e = s.CreatePublication(ctx, "operator", "project", snap.ID, "legacy", b); !errors.Is(e, ErrConflict) {
		t.Fatal("historical selector alias", e)
	}
	if c, e := s.NextPublication(ctx, cert, b); e != nil || c != nil {
		t.Fatal("v2 dispatched", c, e)
	}
	if _, _, e = s.RestorePublication(ctx, "operator", "project", p.ID, "restore", b); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("v2 restore admitted", e)
	}
	var marker bool
	if e = db.QueryRowContext(ctx, `SELECT dispatch_started_at IS NOT NULL FROM snapshot_publications WHERE id=$1`, p.ID).Scan(&marker); e != nil || marker {
		t.Fatal("dispatch marker", marker, e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE snapshot_publications SET encoder_profile='unknown' WHERE id=$1`, p.ID); e == nil {
		t.Fatal("invalid tuple accepted")
	}
}
func TestPublicationFormatHistoricalV2CompletionAndRelease(t *testing.T) {
	s, db, ctx, cert, snap, b := publicationFixture(t)
	historicalV2Publication(t, s, db, ctx, cert, snap, b)
}

func historicalV2Publication(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, snap Snapshot, b PublicationBackend) string {
	t.Helper()
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "historical", b)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextPublication(ctx, cert, b)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	// Seed a previously dispatched v2 command. Fresh v2 dispatch is intentionally disabled.
	c.Version = 2
	c.PublicationFormat = compressedPublicationFormat()
	raw, _ := json.Marshal(c)
	if _, e = db.ExecContext(ctx, `UPDATE snapshot_publications SET manifest_version=2,manifest_format=$2,encoder_profile=$3 WHERE id=$1`, p.ID, c.PublicationFormat.Format, c.PublicationFormat.EncoderProfile); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE snapshot_publication_dispatch SET command=$2,command_sha256=$3 WHERE publication_id=$1`, p.ID, string(raw), c.SHA256()); e != nil {
		t.Fatal(e)
	}
	for _, scope := range []string{executiongrant.SnapshotExportBeginScope, executiongrant.SnapshotExportReadScope} {
		if _, e = s.AuthorizePublication(ctx, cert, p.ID, c.SHA256(), scope, b); !errors.Is(e, ErrNoCapacity) {
			t.Fatal("fresh export authority", scope, e)
		}
	}
	b.Enabled = false
	result := PublicationResult{Command: *c, ManifestSHA256: strings.Repeat("e", 64)}
	v, _, e := s.CompletePublication(ctx, cert, result)
	if e != nil || !v.ValidFor(*c) {
		t.Fatal("historical completion", e)
	}
	if _, replay, e := s.CompletePublication(ctx, cert, result); e != nil || !replay {
		t.Fatal("historical replay", e)
	}
	if _, e = s.AuthorizePublication(ctx, cert, p.ID, c.SHA256(), executiongrant.SnapshotExportReleaseScope, b); e != nil {
		t.Fatal("release denied", e)
	}
	status := hostruntime.ExportStatus{Version: 1, CommandSHA256: c.SHA256(), Command: *c, State: "released", Decision: &v.Decision}
	if _, _, e = s.CompletePublicationRelease(ctx, cert, status); e != nil {
		t.Fatal("release", e)
	}
	var remote, staging bool
	if e = db.QueryRowContext(ctx, `SELECT remote_released_at IS NULL,staging_released_at IS NOT NULL FROM snapshot_publication_reservations WHERE publication_id=$1`, p.ID).Scan(&remote, &staging); e != nil || !remote || !staging {
		t.Fatal("charge lifecycle", e)
	}
	return p.ID
}

func TestPublicationFormatHistoricalV2Cancellation(t *testing.T) {
	s, db, ctx, cert, snap, b := publicationFixture(t)
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "historical-cancel", b)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextPublication(ctx, cert, b)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	c.Version = 2
	c.PublicationFormat = compressedPublicationFormat()
	raw, _ := json.Marshal(c)
	if _, e = db.ExecContext(ctx, `UPDATE snapshot_publications SET manifest_version=2,manifest_format=$2,encoder_profile=$3 WHERE id=$1`, p.ID, c.PublicationFormat.Format, c.PublicationFormat.EncoderProfile); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE snapshot_publication_dispatch SET command=$2,command_sha256=$3 WHERE publication_id=$1`, p.ID, string(raw), c.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CancelPublication(ctx, "operator", "project", p.ID, "cancel-v2"); e != nil {
		t.Fatal(e)
	}
	cancel, found, e := s.NextPublicationCancellation(ctx, cert)
	if e != nil || !found || !cancel.ValidFor(*c) {
		t.Fatal("discover", e)
	}
	drained, _, e := s.CompletePublicationDrain(ctx, cert, cancel)
	if e != nil {
		t.Fatal(e)
	}
	b.Enabled = false
	if _, e = s.AuthorizePublication(ctx, cert, p.ID, c.SHA256(), executiongrant.SnapshotExportReleaseScope, b); e != nil {
		t.Fatal("cancel release authority", e)
	}
	receipt := hostruntime.ExportStatus{Version: 1, Command: *c, CommandSHA256: c.SHA256(), State: "released", Decision: &drained.Decision}
	if _, _, e = s.CompletePublicationCancellationRelease(ctx, cert, cancel, receipt); e != nil {
		t.Fatal(e)
	}
	got, e := s.GetPublication(ctx, "operator", "project", p.ID)
	if e != nil || got.State != "canceled_dispatched" || !got.RemoteCleanupRequired || got.PublicationFormat == nil {
		t.Fatal("canceled history", e)
	}
}

// TST-019: an acknowledged import can need cleanup even when new v2
// transfers are forbidden. The control plane has no separate "imported"
// state before runtime observation. Seed an acknowledged import without starting the guest.
func TestPublicationFormatHistoricalV2RestoreAbort(t *testing.T) {
	s, db, ctx, cert, snap, legacy, b := publicationRestoreFixture(t)
	pub := historicalV2Publication(t, s, db, ctx, cert, snap, b)
	if _, _, e := s.RestorePublication(ctx, "operator", "project", pub, "fresh", b); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("fresh v2 restore", e)
	}

	// Obtain real placement and holds using the same snapshot and backend.
	// Rebind this pending restore to the released historical v2 publication.
	m, _, e := s.RestorePublication(ctx, "operator", "project", legacy.ID, "restore", b)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextCommand(ctx, cert)
	if e != nil || c == nil || c.OperationID != m.OperationID || c.PublicationRestore == nil {
		t.Fatal("restore command", e)
	}
	c.PublicationRestore.PublicationID = pub
	c.PublicationRestore.PublicationFormat = compressedPublicationFormat()
	if !c.Valid() {
		t.Fatal("invalid historical command")
	}
	raw, e := json.Marshal(c)
	if e != nil {
		t.Fatal(e)
	}
	request, e := json.Marshal(map[string]string{"publication_id": pub, "backend_id": b.ID, "backend_config_sha256": b.ConfigSHA256, "backend_scope": b.Scope})
	if e != nil {
		t.Fatal(e)
	}
	hash := sha256.Sum256(request)
	if _, e = db.ExecContext(ctx, `UPDATE operations SET request_sha256=$2,desired_state=$3 WHERE id=$1`, m.OperationID, hash[:], string(request)); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE publication_restore_references SET publication_id=$2 WHERE operation_id=$1`, m.OperationID, pub); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE outbox_events SET payload=$2 WHERE operation_id=$1 AND event_type='operation.requested'`, m.OperationID, string(raw)); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO machine_command_receipts(operation_id,machine_id,assignment_id,node_id,command_sha256) VALUES($1,$2,$3,$4,$5)`, c.OperationID, c.MachineID, c.AssignmentID, c.NodeID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	if old, replay, e := s.RestorePublication(ctx, "operator", "project", pub, "restore", b); e != nil || !replay || old.ID != m.ID {
		t.Fatal("historical admission replay", e)
	}
	if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal("historical acknowledgement replay", e)
	}
	for _, scope := range []string{executiongrant.PublicationRestoreBeginScope, executiongrant.PublicationRestoreWriteScope, executiongrant.PublicationRestoreSealScope} {
		if _, e = s.AuthorizePublicationRestore(ctx, cert, c.OperationID, c.SHA256(), scope, b); !errors.Is(e, ErrNoCapacity) {
			t.Fatal("fresh import authority", scope, e)
		}
	}
	a, replay, e := s.AbortPublicationRestore(ctx, "operator", "project", m.ID, "abort")
	if e != nil || replay || a.State != "requested" || !a.ValidFor(*c) || !samePublicationFormat(a.Abort.Spec.Source.PublicationFormat, compressedPublicationFormat()) {
		t.Fatal("v2 abort request", e)
	}
	drained, e := s.DrainPublicationRestoreAbort(ctx, cert, a.Abort)
	if e != nil || drained.State != "drained" || !drained.ValidFor(*c) {
		t.Fatal("v2 abort drain", e)
	}
	grant, e := s.AuthorizePublicationRestoreAbort(ctx, cert, a.Abort)
	if e != nil {
		t.Fatal(e)
	}
	if e = executiongrant.VerifyPublicationRestoreAbortFor(s.signer.PublicKey(), grant, a.Abort.SHA256(), c.NodeID, c.NodeGeneration, a.Abort.AbortOperationID, time.Now()); e != nil {
		t.Fatal(e)
	}
	checkHolds := func(released bool) {
		t.Helper()
		var ok bool
		e := db.QueryRowContext(ctx, `SELECT (r.released_at IS NOT NULL)=$3 AND (r.compute_released_at IS NOT NULL)=$3
			AND (f.released_at IS NOT NULL)=$3 AND (m.observed_state='deleted')=$3
			AND m.runtime_started_at IS NULL AND p.remote_released_at IS NULL
			FROM machine_reservations r JOIN machines m ON m.id=r.machine_id
			JOIN publication_restore_references f ON f.machine_id=m.id
			JOIN snapshot_publication_reservations p ON p.publication_id=f.publication_id
			WHERE m.id=$1 AND f.publication_id=$2`, m.ID, pub, released).Scan(&ok)
		if e != nil || !ok {
			t.Fatal("unexpected restore or publication accounting", released, e)
		}
	}
	receipt := publicationAbortTestReceipt(t, drained)
	downgrade := receipt
	downgrade.Abort.Spec.Source.PublicationFormat = nil
	if _, e = s.CompletePublicationRestoreAbort(ctx, cert, downgrade); !errors.Is(e, ErrConflict) {
		t.Fatal("v1 substitution", e)
	}
	checkHolds(false)
	released, e := s.CompletePublicationRestoreAbort(ctx, cert, receipt)
	if e != nil || released.State != "released" || !released.ValidFor(*c) {
		t.Fatal("v2 abort release", e)
	}
	again, e := s.CompletePublicationRestoreAbort(ctx, cert, receipt)
	if e != nil || !again.ValidFor(*c) || again.State != "released" || !again.ReleasedAt.Equal(*released.ReleasedAt) {
		t.Fatal("v2 release replay", e)
	}
	checkHolds(true)
}
