//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// expireGrace is fixture-only time travel: production grace is bounded to at
// least one hour, and tests do not wait for it.
func expireGrace(t *testing.T, db *sql.DB, ctx context.Context, publication string) {
	t.Helper()
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_tombstones SET grace_until=tombstoned_at,next_check_at=tombstoned_at WHERE publication_id=$1 AND revoked_at IS NULL`, publication); e != nil {
		t.Fatal(e)
	}
}
func recheckNow(t *testing.T, db *sql.DB, ctx context.Context, publication string) {
	t.Helper()
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_tombstones SET next_check_at=tombstoned_at WHERE publication_id=$1 AND revoked_at IS NULL`, publication); e != nil {
		t.Fatal(e)
	}
}
func deferredReason(t *testing.T, db *sql.DB, ctx context.Context, publication string) string {
	t.Helper()
	var reason sql.NullString
	if e := db.QueryRowContext(ctx, `SELECT deferred_reason FROM snapshot_publication_tombstones WHERE publication_id=$1 AND revoked_at IS NULL`, publication).Scan(&reason); e != nil {
		t.Fatal(e)
	}
	return reason.String
}
func remoteHeld(t *testing.T, db *sql.DB, ctx context.Context, publication string) bool {
	t.Helper()
	var held bool
	if e := db.QueryRowContext(ctx, `SELECT remote_released_at IS NULL FROM snapshot_publication_reservations WHERE publication_id=$1`, publication).Scan(&held); e != nil {
		t.Fatal(e)
	}
	return held
}

// publishReleased drives one more snapshot through admission, verification and
// helper release on node-a with the fixture backend.
func publishReleased(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, c Command, backend PublicationBackend, name, manifest string) SnapshotPublication {
	t.Helper()
	snap := snapshotReady(t, s, ctx, cert, c, name)
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, name+"-publish", backend)
	if e != nil {
		t.Fatal(e)
	}
	export, e := s.NextPublication(ctx, cert, backend)
	if e != nil || export == nil || export.PublicationID != p.ID {
		t.Fatal("dispatch", export, e)
	}
	completion, _, e := s.CompletePublication(ctx, cert, PublicationResult{Command: *export, ManifestSHA256: manifest})
	if e != nil {
		t.Fatal(e)
	}
	receipt := hostruntime.ExportStatus{Version: 1, Command: *export, CommandSHA256: export.SHA256(), State: "released", Decision: &completion.Decision}
	if _, _, e = s.CompletePublicationRelease(ctx, cert, receipt); e != nil {
		t.Fatal(e)
	}
	return p
}
func completedReport(c PublicationCollection) PublicationCollectionResult {
	report := snapshotpublication.CollectionReport{PublicationID: c.PublicationID, ManifestSHA256: c.Plan.Target.ManifestSHA256, TargetChunks: 2, DeletedChunks: 2, ProtectorsRead: len(c.Plan.Protectors), ManifestDeleted: true, ManifestAbsenceChecked: true}
	return PublicationCollectionResult{PublicationID: c.PublicationID, TombstoneOperationID: c.TombstoneOperationID, PlanSHA256: c.PlanSHA256, Report: report}
}

func TestPublicationRetentionReviewedUndoPreservesReplacement(t *testing.T) {
	s, _, ctx, _, _, p, backend := publicationRestoreFixture(t)
	checkTarget := func(want string) {
		t.Helper()
		view, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
		if err != nil || len(view.Publications) != 1 {
			t.Fatal("publication recovery", err)
		}
		item := view.Publications[0]
		undo, ok := item.Actions["delete-revoke"]
		if item.Publication.ID != p.ID || item.TombstoneOperationID != want || !ok || undo.Eligible != (want != "") ||
			item.RemoteReservedMiB != p.RemoteMiB || item.RemoteReleasedAt != nil {
			t.Fatalf("undo target %q, want %q, action %+v, remote %d MiB", item.TombstoneOperationID, want, undo, item.RemoteReservedMiB)
		}
	}
	remove := func(key string) string {
		t.Helper()
		tomb, replay, err := s.TombstonePublication(ctx, "operator", "project", p.ID, key, time.Hour)
		if err != nil || replay || tomb.OperationID == "" {
			t.Fatal("delete", key, replay, err)
		}
		checkTarget(tomb.OperationID)
		return tomb.OperationID
	}
	undo := func(key, target string) (PublicationTombstone, bool, error) {
		return s.RevokeReviewedPublicationTombstone(ctx, "operator", "project", p.ID, key, target)
	}
	first := remove("delete-first")
	result, replay, err := undo("undo-first", first)
	if err != nil || replay || result.OperationID != first || result.RevokedAt == nil || result.RevokeOperationID == "" {
		t.Fatal("reviewed undo", result, replay, err)
	}
	checkTarget("")
	second := remove("delete-second")
	if second == first {
		t.Fatal("replacement reused the original tombstone")
	}
	// A lost response can be replayed after another deletion. The prior
	// receipt must describe the reviewed tombstone and leave its successor live.
	again, replay, err := undo("undo-first", first)
	if err != nil || !replay || again.OperationID != first || again.RevokeOperationID != result.RevokeOperationID {
		t.Fatal("reviewed undo replay", again, replay, err)
	}
	checkTarget(second)
	for _, request := range []struct{ key, target string }{{"undo-first", second}, {"undo-stale", first}} {
		if got, replay, err := undo(request.key, request.target); !errors.Is(err, ErrConflict) || replay || got.RevokeOperationID != "" {
			t.Fatal("accepted changed or stale target", request, got, replay, err)
		}
		checkTarget(second)
	}
	if got, replay, err := undo("undo-second", second); err != nil || replay || got.OperationID != second || got.RevokedAt == nil {
		t.Fatal("replacement undo", got, replay, err)
	}
	checkTarget("")
}

func TestPublicationRetentionTombstoneGraceCollectionAndUploadFence(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Minute); !errors.Is(e, ErrInvalid) {
		t.Fatal("sub-hour grace accepted", e)
	}
	if _, _, e := s.TombstonePublication(ctx, "viewer", "project", p.ID, "delete", time.Hour); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer tombstoned", e)
	}
	tomb, replay, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour)
	if e != nil || replay || tomb.PublicationID != p.ID || tomb.GraceUntil.Sub(tomb.TombstonedAt) != time.Hour || tomb.CollectionStartedAt != nil {
		t.Fatal("tombstone", tomb, e)
	}
	if again, replay, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); e != nil || !replay || again.OperationID != tomb.OperationID {
		t.Fatal("replay", e)
	}
	if _, _, e = s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", 2*time.Hour); !errors.Is(e, ErrConflict) {
		t.Fatal("changed replay", e)
	}
	if _, _, e = s.TombstonePublication(ctx, "operator", "project", p.ID, "delete-twice", time.Hour); !errors.Is(e, ErrConflict) {
		t.Fatal("second live tombstone", e)
	}
	var status string
	if e = db.QueryRowContext(ctx, `SELECT status FROM operations WHERE id=$1`, tomb.OperationID).Scan(&status); e != nil || status != "succeeded" {
		t.Fatal("tombstone operation", status, e)
	}
	if view, e := s.SnapshotRecovery(ctx, "operator", "project", backend); e != nil || len(view.Publications) != 1 || view.Publications[0].Retention != "tombstoned" || view.Publications[0].Actions["restore"].Eligible {
		t.Fatal("recovery view does not show tombstone", view, e)
	}
	// A tombstone fences new restore admission at once.
	if _, _, e = s.RestorePublication(ctx, "operator", "project", p.ID, "restore-after-delete", backend); !errors.Is(e, ErrConflict) {
		t.Fatal("restore of tombstoned publication", e)
	}
	// Within grace nothing is handed out and the charge stays.
	if c, e := s.NextPublicationCollection(ctx, cert, backend); e != nil || c != nil {
		t.Fatal("collection during grace", c, e)
	}
	// Grace allows revocation; a new tombstone can follow.
	if r, _, e := s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "undo"); e != nil || r.RevokedAt == nil {
		t.Fatal("revoke", e)
	}
	if v, e := s.GetPublicationTombstone(ctx, "viewer", "project", p.ID); e != nil || v == nil || v.RevokedAt == nil {
		t.Fatal("retention view", v, e)
	}
	tomb, _, e = s.TombstonePublication(ctx, "operator", "project", p.ID, "delete-again", time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, p.ID)
	// A control plane whose configured backend differs defers without handing out work.
	other := backend
	other.ConfigSHA256 = strings.Repeat("c", 64)
	if c, e := s.NextPublicationCollection(ctx, cert, other); e != nil || c != nil || deferredReason(t, db, ctx, p.ID) != "backend_unavailable" {
		t.Fatal("foreign backend handed out collection", c, e)
	}
	// Deferral is rate limited: no immediate retry without the recheck time passing.
	if c, e := s.NextPublicationCollection(ctx, cert, backend); e != nil || c != nil {
		t.Fatal("deferral not honored", c, e)
	}
	recheckNow(t, db, ctx, p.ID)
	c, e := s.NextPublicationCollection(ctx, cert, backend)
	if e != nil || c == nil || !c.Valid() || c.PublicationID != p.ID || c.Plan.Target.ManifestSHA256 != strings.Repeat("e", 64) || len(c.Plan.Protectors) != 0 {
		t.Fatal("collection", c, e)
	}
	// Started collections are irrevocable and fence fresh upload authority in
	// the project: admission may proceed but dispatch waits.
	if _, _, e = s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "undo-late"); !errors.Is(e, ErrConflict) {
		t.Fatal("revoked a started collection", e)
	}
	source := sourceMachine(t, s, ctx)
	pendingSnap := snapshotReady(t, s, ctx, cert, source, "pending-during-gc")
	pending, _, e := s.CreatePublication(ctx, "operator", "project", pendingSnap.ID, "pending-during-gc", backend)
	if e != nil {
		t.Fatal(e)
	}
	if export, e := s.NextPublication(ctx, cert, backend); e != nil || export != nil {
		t.Fatal("upload dispatched during collection", export, e)
	}
	// Replayed claims return the same plan.
	if again, e := s.NextPublicationCollection(ctx, cert, backend); e != nil || again == nil || again.PlanSHA256 != c.PlanSHA256 {
		t.Fatal("claim replay", again, e)
	}
	result := completedReport(*c)
	bad := result
	bad.PlanSHA256 = strings.Repeat("0", 64)
	if _, _, e = s.CompletePublicationCollection(ctx, cert, bad); !errors.Is(e, ErrConflict) {
		t.Fatal("stale plan accepted", e)
	}
	bad = result
	bad.Report.ManifestAbsenceChecked = false
	if _, _, e = s.CompletePublicationCollection(ctx, cert, bad); !errors.Is(e, ErrConflict) {
		t.Fatal("unverified manifest absence accepted", e)
	}
	if !remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("charge released before collection")
	}
	done, replay, e := s.CompletePublicationCollection(ctx, cert, result)
	if e != nil || replay || done.CollectedAt == nil || remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("completion", done, e)
	}
	if _, replay, e = s.CompletePublicationCollection(ctx, cert, result); e != nil || !replay {
		t.Fatal("completion replay", e)
	}
	bad = result
	bad.Report.TargetChunks, bad.Report.DeletedChunks = 3, 3
	if _, _, e = s.CompletePublicationCollection(ctx, cert, bad); !errors.Is(e, ErrConflict) {
		t.Fatal("different completion accepted", e)
	}
	// The project fence lifts once collection is recorded.
	if export, e := s.NextPublication(ctx, cert, backend); e != nil || export == nil || export.PublicationID != pending.ID {
		t.Fatal("dispatch after collection", export, e)
	}
	if view, e := s.SnapshotRecovery(ctx, "operator", "project", backend); e != nil || view.Publications[0].Retention != "collected" || view.Publications[0].RemoteReservedMiB != 0 {
		t.Fatal("recovery view after collection", e)
	}
	if _, _, e = s.RestorePublication(ctx, "operator", "project", p.ID, "restore-after-gc", backend); !errors.Is(e, ErrConflict) {
		t.Fatal("restore after collection", e)
	}
	if _, _, e = s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "undo-collected"); !errors.Is(e, ErrConflict) {
		t.Fatal("revoked a collected tombstone", e)
	}
}

// sourceMachine returns the fixture source machine so tests can take further
// snapshots on node-a; snapshotReady uses only the machine identity.
func sourceMachine(t *testing.T, s *Store, ctx context.Context) Command {
	t.Helper()
	var machine string
	if e := s.db.QueryRowContext(ctx, `SELECT id FROM machines WHERE project_id='project' AND node_id='node-a' ORDER BY created_at LIMIT 1`).Scan(&machine); e != nil {
		t.Fatal(e)
	}
	return Command{MachineID: machine}
}

func TestPublicationCollectionProtectorsAndInFlightFence(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	source := sourceMachine(t, s, ctx)
	b := publishReleased(t, s, ctx, cert, source, backend, "protector", strings.Repeat("f", 64))
	inflightSnap := snapshotReady(t, s, ctx, cert, source, "inflight")
	inflight, _, e := s.CreatePublication(ctx, "operator", "project", inflightSnap.ID, "inflight", backend)
	if e != nil {
		t.Fatal(e)
	}
	export, e := s.NextPublication(ctx, cert, backend)
	if e != nil || export == nil || export.PublicationID != inflight.ID {
		t.Fatal("dispatch inflight", export, e)
	}
	if _, _, e = s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, p.ID)
	// A dispatched upload may still write or verify shared chunks.
	if c, e := s.NextPublicationCollection(ctx, cert, backend); e != nil || c != nil || deferredReason(t, db, ctx, p.ID) != "upload_in_flight" {
		t.Fatal("collection during in-flight upload", c, e)
	}
	completion, _, e := s.CompletePublication(ctx, cert, PublicationResult{Command: *export, ManifestSHA256: strings.Repeat("d", 64)})
	if e != nil {
		t.Fatal(e)
	}
	// Verified but not yet helper-released publications protect but do not block.
	recheckNow(t, db, ctx, p.ID)
	c, e := s.NextPublicationCollection(ctx, cert, backend)
	if e != nil || c == nil {
		t.Fatal("collection after upload verified", e)
	}
	pins := map[string]string{}
	for _, ref := range c.Plan.Protectors {
		pins[ref.ID] = ref.ManifestSHA256
	}
	if len(pins) != 2 || pins[b.ID] != strings.Repeat("f", 64) || pins[inflight.ID] != completion.Decision.ManifestSHA256 {
		t.Fatal("protectors", c.Plan.Protectors)
	}
	// A second tombstone in the same project waits for the active collection.
	if _, _, e = s.TombstonePublication(ctx, "operator", "project", b.ID, "delete-b", time.Hour); e != nil {
		t.Fatal(e)
	}
	expireGrace(t, db, ctx, b.ID)
	if again, e := s.NextPublicationCollection(ctx, cert, backend); e != nil || again == nil || again.PublicationID != p.ID {
		t.Fatal("started collection must be resumed first", again, e)
	}
	if _, _, e = s.CompletePublicationCollection(ctx, cert, completedReport(*c)); e != nil {
		t.Fatal(e)
	}
	// The collected publication no longer protects; the tombstoned but not yet
	// collected one is now the target.
	next, e := s.NextPublicationCollection(ctx, cert, backend)
	if e != nil || next == nil || next.PublicationID != b.ID || len(next.Plan.Protectors) != 1 || next.Plan.Protectors[0].ID != inflight.ID {
		t.Fatal("second collection", next, e)
	}
}

func TestPublicationDeleteRestoreRace(t *testing.T) {
	for _, mode := range []string{"restore-first", "delete-first", "concurrent", "concurrent", "concurrent"} {
		t.Run(mode, func(t *testing.T) {
			s, db, ctx, sourceCert, _, p, backend := publicationRestoreFixture(t)
			addPublicationRestoreTarget(t, db, ctx, s)
			var restoreErr, deleteErr error
			restore := func() {
				_, _, restoreErr = s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend)
			}
			tombstone := func() {
				_, _, deleteErr = s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour)
			}
			switch mode {
			case "restore-first":
				restore()
				tombstone()
			case "delete-first":
				tombstone()
				restore()
			default:
				var wg sync.WaitGroup
				wg.Add(2)
				go func() { defer wg.Done(); restore() }()
				go func() { defer wg.Done(); tombstone() }()
				wg.Wait()
			}
			if (mode == "restore-first" && restoreErr != nil) || (mode == "delete-first" && !errors.Is(restoreErr, ErrConflict)) {
				t.Fatal("sequential outcome", mode, restoreErr)
			}
			t.Logf("%s: restore admitted=%v", mode, restoreErr == nil)
			if deleteErr != nil {
				t.Fatal("tombstone must win or defer, never fail", deleteErr)
			}
			if restoreErr != nil && !errors.Is(restoreErr, ErrConflict) {
				t.Fatal("unexpected restore error", restoreErr)
			}
			var active int
			if e := db.QueryRowContext(ctx, `SELECT count(*) FROM publication_restore_references WHERE publication_id=$1 AND released_at IS NULL`, p.ID).Scan(&active); e != nil {
				t.Fatal(e)
			}
			if (restoreErr == nil) != (active == 1) {
				t.Fatal("restore admission and reference disagree", restoreErr, active)
			}
			expireGrace(t, db, ctx, p.ID)
			c, e := s.NextPublicationCollection(ctx, sourceCert, backend)
			if e != nil {
				t.Fatal(e)
			}
			if active == 1 {
				// Delete during restore is deferred: the reference blocks GC.
				if c != nil || deferredReason(t, db, ctx, p.ID) != "restore_reference" || !remoteHeld(t, db, ctx, p.ID) {
					t.Fatal("collection handed out while restore holds a reference", c)
				}
				// The admitted restore keeps import authority after the tombstone.
				var op, target string
				if e := db.QueryRowContext(ctx, `SELECT operation_id,node_id FROM publication_restore_references WHERE publication_id=$1`, p.ID).Scan(&op, &target); e != nil {
					t.Fatal(e)
				}
				hasAuthority := func() bool {
					tx, e := db.BeginTx(ctx, nil)
					if e != nil {
						t.Fatal(e)
					}
					defer tx.Rollback()
					cmd, e := loadCommand(ctx, tx, target, op)
					if e != nil {
						t.Error(e)
						return false
					}
					return publicationRestoreAuthority(ctx, tx, cmd) == nil
				}()
				if !hasAuthority {
					t.Fatal("tombstone revoked an admitted restore")
				}
				// Fixture-only release stands in for import completion/abort.
				if _, e = db.ExecContext(ctx, `UPDATE publication_restore_references SET released_at=clock_timestamp() WHERE publication_id=$1`, p.ID); e != nil {
					t.Fatal(e)
				}
				recheckNow(t, db, ctx, p.ID)
				if c, e = s.NextPublicationCollection(ctx, sourceCert, backend); e != nil || c == nil {
					t.Fatal("collection after restore released", c, e)
				}
			} else if c == nil {
				t.Fatal("refused restore must not defer collection")
			}
			// The trigger independently refuses a tombstoned restore reference.
			if _, e = db.ExecContext(ctx, `INSERT INTO publication_restore_references(operation_id,publication_id,machine_id,node_id,project_id,issuer_user_id,staging_mib) VALUES('x',$1,'x','node-a','project','operator',40)`, p.ID); e == nil || !strings.Contains(e.Error(), "tombstoned") {
				t.Fatal("trigger did not fence", e)
			}
		})
	}
}

// A control-plane backup must not require artifacts that a live tombstone may
// let the original installation collect after the backup: verifying them could
// fail a correct restore. Revocation makes the publication required again.
func TestPublicationTombstoneExcludedFromRecoveryArtifacts(t *testing.T) {
	s, db, ctx, _, _, p, _ := publicationRestoreFixture(t)
	artifacts := func() cprecovery.ArtifactSet {
		t.Helper()
		tx, e := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		var schema string
		if e = tx.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schema); e != nil {
			t.Fatal(e)
		}
		set, e := cprecovery.CollectArtifacts(ctx, tx, schema)
		if e != nil {
			t.Fatal(e)
		}
		return set
	}
	if set := artifacts(); len(set.References) != 1 || set.References[0].PublicationID != p.ID || set.Excluded["tombstoned"] != 0 {
		t.Fatal("released publication not required", set)
	}
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); e != nil {
		t.Fatal(e)
	}
	if set := artifacts(); len(set.References) != 0 || set.Excluded["tombstoned"] != 1 {
		t.Fatal("tombstoned publication still required", set)
	}
	if _, _, e := s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "undo"); e != nil {
		t.Fatal(e)
	}
	if set := artifacts(); len(set.References) != 1 || set.Excluded["tombstoned"] != 0 {
		t.Fatal("revoked tombstone still excluded", set)
	}
}

// SEC-56: delete-revoke refuses an unknown publication id, or another
// project's, exactly like GetPublicationTombstone (403 unauthorized), even
// when the caller's project has publication quota rows. A publication of the
// caller's project without a live tombstone stays a state conflict (409).
func TestPublicationDeleteRevokeUnknownOrForeignIDAnswersLikeUnknown(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	// The foreign owner's project has machine and publication quota, so its
	// quota locks succeed and only the ownership check can refuse.
	if e := s.ConfigureQuota(ctx, "admin", "foreign-project", Quota{Pool: "lab", Machines: 1, VCPUs: 1, MemoryMiB: 512, DiskMiB: 512}); e != nil {
		t.Fatal(e)
	}
	if e := s.ConfigurePublicationQuota(ctx, "admin", "foreign-project", PublicationQuota{RemoteMiB: 1024, PendingLimit: 1}); e != nil {
		t.Fatal(e)
	}
	ghost := strings.Repeat("d", 32)
	revokes := func() int {
		t.Helper()
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM operations WHERE action='snapshot.publication.delete.revoke'`).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	refused := func(when string) {
		t.Helper()
		for _, c := range []struct{ name, actor, project, publication string }{
			{"project owner/own-ghost", "operator", "project", ghost},
			{"foreign owner/cross-real", "foreign", "foreign-project", p.ID},
			{"foreign owner/cross-ghost", "foreign", "foreign-project", ghost},
			{"viewer/own-real", "viewer", "project", p.ID},
			{"non-member/real", "foreign", "project", p.ID},
		} {
			if _, _, e := s.RevokePublicationTombstone(ctx, c.actor, c.project, c.publication, "probe-"+when); !errors.Is(e, ErrUnauthorized) {
				t.Errorf("%s: %s delete-revoke: %v, want ErrUnauthorized", when, c.name, e)
			}
			if c.actor == "viewer" {
				continue // read membership: the retention read is allowed
			}
			if _, e := s.GetPublicationTombstone(ctx, c.actor, c.project, c.publication); !errors.Is(e, ErrUnauthorized) {
				t.Errorf("%s: %s retention read: %v, want ErrUnauthorized", when, c.name, e)
			}
		}
	}
	// Own real publication, never tombstoned: a state conflict.
	if _, _, e := s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "own-not-live"); !errors.Is(e, ErrConflict) {
		t.Fatal("own publication without a tombstone", e)
	}
	refused("no tombstone")
	tomb, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	// A live tombstone on the real id changes nothing for a foreign caller,
	// and a refused revoke leaves it live.
	refused("live tombstone")
	if v, e := s.GetPublicationTombstone(ctx, "operator", "project", p.ID); e != nil || v == nil || v.OperationID != tomb.OperationID || v.RevokedAt != nil {
		t.Fatal("refused revoke changed the tombstone", v, e)
	}
	if n := revokes(); n != 0 {
		t.Fatal("refused revokes recorded operations", n)
	}
	r, replay, e := s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "undo")
	if e != nil || replay || r.RevokedAt == nil {
		t.Fatal("own revoke", r, e)
	}
	if again, replay, e := s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "undo"); e != nil || !replay || again.RevokeOperationID != r.RevokeOperationID {
		t.Fatal("own revoke replay", again, e)
	}
	// Ownership is checked before the idempotency record: reusing the key for
	// an unknown id answers like an unknown id, not as a changed replay.
	if _, _, e = s.RevokePublicationTombstone(ctx, "operator", "project", ghost, "undo"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("key reused for an unknown id", e)
	}
	// Own real publication whose tombstone is revoked (none live): conflict.
	if _, _, e = s.RevokePublicationTombstone(ctx, "operator", "project", p.ID, "undo-again"); !errors.Is(e, ErrConflict) {
		t.Fatal("own publication without a live tombstone", e)
	}
	refused("revoked tombstone")
	if n := revokes(); n != 1 {
		t.Fatal("revoke operations", n)
	}
	// Reusing the key for another own publication is a changed request
	// (409), not a replay of the first revoke; and the deletion of a
	// canceled_dispatched publication passes the ownership check and is
	// revocable like any other.
	q := cancelDispatched(t, s, ctx, cert, backend, "debt")
	if _, _, e = s.TombstonePublication(ctx, "operator", "project", q.ID, "delete-debt", time.Hour); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.RevokePublicationTombstone(ctx, "operator", "project", q.ID, "undo"); !errors.Is(e, ErrConflict) {
		t.Fatal("key reused for another own publication", e)
	}
	if v, replay, e := s.RevokePublicationTombstone(ctx, "operator", "project", q.ID, "undo-debt"); e != nil || replay || v.PublicationID != q.ID || v.RevokedAt == nil {
		t.Fatal("revoke canceled_dispatched deletion", v, e)
	}
	if n := revokes(); n != 2 {
		t.Fatal("revoke operations", n)
	}
}

func addPublicationRestoreTarget(t *testing.T, db *sql.DB, ctx context.Context, s *Store) {
	t.Helper()
	var artifacts []byte
	if e := db.QueryRowContext(ctx, `SELECT manifest FROM node_artifact_policies LIMIT 1`).Scan(&artifacts); e != nil {
		t.Fatal(e)
	}
	addQualifiedNode(t, db, ctx, "node-b", strings.Repeat("b", 32), "bb", string(artifacts))
	if e := s.ConfigureCapacity(ctx, "admin", "node-b", Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); e != nil {
		t.Fatal(e)
	}
}

// A drained abort still needs a removal receipt. A successful import releases
// its staging reference but keeps its machine. Either receipt may arrive last.
func TestPublicationCollectionWaitsForLastRestoreReceipt(t *testing.T) {
	for _, order := range []string{"running-first", "abort-first"} {
		t.Run(order, func(t *testing.T) {
			s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
			// Admission permits only one active import per node.
			addPublicationRestoreTarget(t, db, ctx, s)
			other := deliveryCert(t, db, ctx, "node-b")
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			admit := func(key string, cert *x509.Certificate) *Command {
				t.Helper()
				m, replay, err := s.RestorePublication(ctx, "operator", "project", p.ID, key, backend)
				if err != nil || replay {
					t.Fatal("admission", key, err)
				}
				c, err := s.NextCommand(ctx, cert)
				if err != nil || c == nil || c.OperationID != m.OperationID {
					t.Fatal("dispatch", key, c, err)
				}
				if _, err := s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); err != nil {
					t.Fatal(err)
				}
				return c
			}
			// Keep the last receipt on node-b so the collector on node-a
			// can authenticate while the receipt holds its node identity lock.
			success, aborted := admit("restore-a", cert), admit("restore-b", other)
			runningCert, abortCert := cert, other
			if order == "abort-first" {
				success, aborted = aborted, success
				runningCert, abortCert = other, cert
			}
			if _, _, err := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); err != nil {
				t.Fatal(err)
			}
			expireGrace(t, db, ctx, p.ID)
			a, _, err := s.AbortPublicationRestore(ctx, "operator", "project", aborted.MachineID, "abort")
			if err != nil {
				t.Fatal(err)
			}
			drained, err := s.DrainPublicationRestoreAbort(ctx, abortCert, a.Abort)
			if err != nil {
				t.Fatal(err)
			}
			receipt := publicationAbortTestReceipt(t, drained)
			running := runtimeReport(*success, "running", true)
			checkHolds := func(active ...*Command) {
				t.Helper()
				var n int
				if err := db.QueryRowContext(ctx, `SELECT count(*) FROM publication_restore_references WHERE publication_id=$1 AND released_at IS NULL`, p.ID).Scan(&n); err != nil || n != len(active) {
					t.Fatal("active restore references", n, "want", len(active), err)
				}
				for _, c := range active {
					if !restoreHoldsHeld(t, db, c.MachineID) {
						t.Fatal("missing import reservation", c.OperationID)
					}
				}
				if !remoteHeld(t, db, ctx, p.ID) {
					t.Fatal("remote storage released before collection")
				}
				if n > 0 {
					// Require a fresh deferral, even if the previous poll had the same reason.
					if _, err := db.ExecContext(ctx, `UPDATE snapshot_publication_tombstones SET next_check_at=tombstoned_at,deferred_reason=NULL WHERE publication_id=$1 AND revoked_at IS NULL`, p.ID); err != nil {
						t.Fatal(err)
					}
					if claim, err := s.NextPublicationCollection(ctx, cert, backend); err != nil || claim != nil || deferredReason(t, db, ctx, p.ID) != "restore_reference" {
						t.Fatal("collection must defer for active imports", claim, err)
					}
				}
			}
			checkHolds(success, aborted)
			finishRunning := func() error {
				_, _, err := s.ObserveRuntime(ctx, runningCert, running)
				return err
			}
			finishAbort := func() error {
				_, err := s.CompletePublicationRestoreAbort(ctx, abortCert, receipt)
				return err
			}
			first, last, pending := finishRunning, finishAbort, aborted
			if order == "abort-first" {
				first, last, pending = finishAbort, finishRunning, success
			}
			if err := first(); err != nil {
				t.Fatal(err)
			}
			checkHolds(pending)

			// Park the last receipt at its reference update. Wait for PostgreSQL
			// to confirm the overlap before asking for a fresh collection decision.
			gate := holdRow(t, db, ctx, `SELECT operation_id FROM publication_restore_references WHERE operation_id=$1 FOR UPDATE`, pending.OperationID)
			var blocker int
			if err := gate.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&blocker); err != nil {
				t.Fatal(err)
			}

			done := make(chan error, 1)
			go func() { done <- last() }()
			for {
				var blocked bool
				if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid)))`, blocker).Scan(&blocked); err != nil {
					t.Fatal(err)
				}
				if blocked {
					break
				}
				select {
				case err := <-done:
					t.Fatal("receipt bypassed reference lock", err)
				case <-time.After(5 * time.Millisecond):
				}
			}
			checkHolds(pending)
			if err := gate.Rollback(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal("last receipt", err)
			}
			checkHolds()
			recheckNow(t, db, ctx, p.ID)
			claim, err := s.NextPublicationCollection(ctx, cert, backend)
			if err != nil || claim == nil || !claim.Valid() || claim.PublicationID != p.ID {
				t.Fatal("collection after last receipt", claim, err)
			}
			for _, wantReplay := range []bool{false, true} {
				result, replay, err := s.CompletePublicationCollection(ctx, cert, completedReport(*claim))
				if err != nil || replay != wantReplay || result.CollectedAt == nil || remoteHeld(t, db, ctx, p.ID) {
					t.Fatal("collection completion", replay, err)
				}
			}
			var intact bool
			if err := db.QueryRowContext(ctx, `SELECT live.released_at IS NULL AND live.compute_released_at IS NULL AND aborted.released_at IS NOT NULL AND aborted.compute_released_at IS NOT NULL
				FROM machine_reservations live, machine_reservations aborted
				WHERE live.machine_id=$1 AND aborted.machine_id=$2`, success.MachineID, aborted.MachineID).Scan(&intact); err != nil || !intact {
				t.Fatal("incorrect machine reservations after collection", err)
			}
		})
	}
}

func TestPublicationRetentionMismatchedCancellationOperation(t *testing.T) {
	s, db, ctx, cert, _, _, backend := publicationRestoreFixture(t)
	p := cancelDispatched(t, s, ctx, cert, backend, "mismatched-release")
	// Keep the real release receipt, but associate it with a different operation.
	if _, err := db.ExecContext(ctx, `UPDATE snapshot_publication_cancellations
 SET cancel_operation_id=$2 WHERE publication_id=$1`, p.ID, p.OperationID); err != nil {
		t.Fatal(err)
	}
	view, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range view.Publications {
		if item.Publication.ID == p.ID {
			found = true
			if item.Actions["delete"].Eligible || item.RemoteReservedMiB != p.RemoteMiB || item.Retention != "" {
				t.Fatal("mismatched cancellation exposed deletion or changed retention", item)
			}
		}
	}
	if !found {
		t.Fatal("missing canceled publication")
	}
	if v, replay, err := s.TombstonePublication(ctx, "operator", "project", p.ID, "blocked-delete", time.Hour); !errors.Is(err, ErrConflict) || replay || v.OperationID != "" {
		t.Fatal("accepted a release from another operation", v, replay, err)
	}
	if tombstone, err := s.GetPublicationTombstone(ctx, "operator", "project", p.ID); err != nil || tombstone != nil || !remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("refusal changed retention", tombstone, err)
	}
}
