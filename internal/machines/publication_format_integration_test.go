//go:build integration

package machines

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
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
	if _, e = s.AuthorizePublication(ctx, cert, p.ID, c.SHA256(), executiongrant.SnapshotExportReadScope, b); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("fresh read allowed", e)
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
