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

// SNP-33 progress: the control plane confirms that a node may free a journal
// record only for a settled outcome with the exact stored helper release
// receipt, records the confirmation immutably, and from then on refuses
// every node export request for the publication.

// storedReceipt returns the dispatched command and the helper release
// receipt the control plane stored for publication id (the success receipt,
// or the cancellation receipt when canceled).
func storedReceipt(t *testing.T, db *sql.DB, ctx context.Context, id string, canceled bool) (hostruntime.ExportCommand, hostruntime.ExportStatus) {
	t.Helper()
	var command hostruntime.ExportCommand
	var raw []byte
	if e := db.QueryRowContext(ctx, `SELECT command FROM snapshot_publication_dispatch WHERE publication_id=$1`, id).Scan(&raw); e != nil || json.Unmarshal(raw, &command) != nil {
		t.Fatal("command", e)
	}
	q := `SELECT release_receipt FROM snapshot_publication_dispatch WHERE publication_id=$1`
	if canceled {
		q = `SELECT release_receipt FROM snapshot_publication_cancellations WHERE publication_id=$1`
	}
	var receipt hostruntime.ExportStatus
	if e := db.QueryRowContext(ctx, q, id).Scan(&raw); e != nil || json.Unmarshal(raw, &receipt) != nil {
		t.Fatal("receipt", e)
	}
	return command, receipt
}

func retirementCount(t *testing.T, db *sql.DB, ctx context.Context) int {
	t.Helper()
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publication_journal_retirements`).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

func TestPublicationJournalRetirementRequiresSettledOutcomeAndFences(t *testing.T) {
	s, db, ctx, cert, snap, backend := publicationFixture(t)
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextPublication(ctx, cert, backend)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	decision := hostruntime.ExportDecision{Version: 1, PublicationID: p.ID, OperationID: p.OperationID, CommandSHA256: c.SHA256(), Outcome: "verified", ManifestSHA256: strings.Repeat("e", 64)}
	early := PublicationJournalRetirementRequest{PublicationID: p.ID, CommandSHA256: c.SHA256(), Outcome: "released", Receipt: hostruntime.ExportStatus{Version: 1, Command: *c, CommandSHA256: c.SHA256(), State: "released", Decision: &decision}}
	// Dispatched, then verified: the outcome is not settled.
	if _, _, e = s.RetirePublicationJournal(ctx, cert, early); !errors.Is(e, ErrConflict) {
		t.Fatal("dispatched publication retired", e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO snapshot_publication_journal_retirements(publication_id,node_id,command_sha256,outcome,receipt_sha256) VALUES($1,'node-a',$2,'released',decode(repeat('ab',32),'hex'))`, p.ID, c.SHA256()); e == nil {
		t.Fatal("database accepted a retirement of an unsettled publication")
	}
	completion, _, e := s.CompletePublication(ctx, cert, PublicationResult{Command: *c, ManifestSHA256: decision.ManifestSHA256})
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.RetirePublicationJournal(ctx, cert, early); !errors.Is(e, ErrConflict) {
		t.Fatal("verified publication retired before helper release", e)
	}
	receipt := hostruntime.ExportStatus{Version: 1, Command: *c, CommandSHA256: c.SHA256(), State: "released", Decision: &completion.Decision}
	if _, _, e = s.CompletePublicationRelease(ctx, cert, receipt); e != nil {
		t.Fatal(e)
	}
	_, stored := storedReceipt(t, db, ctx, p.ID, false)
	in := PublicationJournalRetirementRequest{PublicationID: p.ID, CommandSHA256: c.SHA256(), Outcome: "released", Receipt: stored}
	// Malformed requests never reach the database.
	for name, bad := range map[string]PublicationJournalRetirementRequest{
		"outcome":     {PublicationID: in.PublicationID, CommandSHA256: in.CommandSHA256, Outcome: "deleted", Receipt: stored},
		"command":     {PublicationID: in.PublicationID, CommandSHA256: strings.Repeat("0", 64), Outcome: in.Outcome, Receipt: stored},
		"publication": {PublicationID: strings.Repeat("0", 32), CommandSHA256: in.CommandSHA256, Outcome: in.Outcome, Receipt: stored},
		"decision":    {PublicationID: in.PublicationID, CommandSHA256: in.CommandSHA256, Outcome: "canceled", Receipt: stored},
	} {
		if _, _, e = s.RetirePublicationJournal(ctx, cert, bad); !errors.Is(e, ErrInvalid) {
			t.Fatal("malformed retirement", name, e)
		}
	}
	// Another receipt for the same command and decision outcome is not the
	// stored one.
	other := stored
	otherDecision := *stored.Decision
	otherDecision.ManifestSHA256 = strings.Repeat("f", 64)
	other.Decision = &otherDecision
	if _, _, e = s.RetirePublicationJournal(ctx, cert, PublicationJournalRetirementRequest{PublicationID: p.ID, CommandSHA256: c.SHA256(), Outcome: "released", Receipt: other}); !errors.Is(e, ErrConflict) {
		t.Fatal("unstored receipt accepted", e)
	}
	// A canceled outcome for a released publication conflicts.
	canceledDecision := hostruntime.ExportDecision{Version: 1, PublicationID: p.ID, OperationID: p.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	canceledReceipt := hostruntime.ExportStatus{Version: 1, Command: *c, CommandSHA256: c.SHA256(), State: "released", Decision: &canceledDecision}
	if _, _, e = s.RetirePublicationJournal(ctx, cert, PublicationJournalRetirementRequest{PublicationID: p.ID, CommandSHA256: c.SHA256(), Outcome: "canceled", Receipt: canceledReceipt}); !errors.Is(e, ErrConflict) {
		t.Fatal("wrong outcome accepted", e)
	}
	// Before retirement the release acknowledgement replays.
	if _, replay, e := s.CompletePublicationRelease(ctx, cert, receipt); e != nil || !replay {
		t.Fatal("release replay before retirement", e)
	}
	if retirementCount(t, db, ctx) != 0 {
		t.Fatal("refused requests recorded a retirement")
	}
	v, replay, e := s.RetirePublicationJournal(ctx, cert, in)
	if e != nil || replay || !v.ValidFor(in) || v.ReceiptSHA256 != PublicationReceiptSHA256(stored) {
		t.Fatal("retirement", v, replay, e)
	}
	again, replay, e := s.RetirePublicationJournal(ctx, cert, in)
	if e != nil || !replay || again != v {
		t.Fatal("retirement replay", again, replay, e)
	}
	if _, _, e = s.RetirePublicationJournal(ctx, cert, PublicationJournalRetirementRequest{PublicationID: p.ID, CommandSHA256: c.SHA256(), Outcome: "released", Receipt: other}); !errors.Is(e, ErrConflict) {
		t.Fatal("changed retirement replay", e)
	}
	// The fence: every node export request for the publication is refused.
	if _, _, e = s.CompletePublicationRelease(ctx, cert, receipt); !errors.Is(e, ErrConflict) {
		t.Fatal("release replay after retirement", e)
	}
	if _, _, e = s.CompletePublication(ctx, cert, PublicationResult{Command: *c, ManifestSHA256: decision.ManifestSHA256}); !errors.Is(e, ErrConflict) {
		t.Fatal("completion replay after retirement", e)
	}
	if _, e = s.AuthorizePublication(ctx, cert, p.ID, c.SHA256(), executiongrant.SnapshotExportReleaseScope, backend); !errors.Is(e, ErrConflict) {
		t.Fatal("authority after retirement", e)
	}
	if _, _, e = s.GetPublicationCancellation(ctx, cert, p.ID, c.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("cancellation lookup after retirement", e)
	}
	if next, e := s.NextPublication(ctx, cert, backend); e != nil || next != nil {
		t.Fatal("retired publication handed out", next, e)
	}
	// The database freezes the publication and its receipts, and the
	// retirement itself.
	for name, q := range map[string]string{
		"state":      `UPDATE snapshot_publications SET state='verified' WHERE id=$1`,
		"dispatch":   `UPDATE snapshot_publication_dispatch SET released_completion=released_completion WHERE publication_id=$1`,
		"update":     `UPDATE snapshot_publication_journal_retirements SET retired_at=retired_at WHERE publication_id=$1`,
		"delete":     `DELETE FROM snapshot_publication_journal_retirements WHERE publication_id=$1`,
		"dispatchrm": `DELETE FROM snapshot_publication_dispatch WHERE publication_id=$1`,
	} {
		if _, e = db.ExecContext(ctx, q, p.ID); e == nil {
			t.Fatal("database allowed a change to a retired publication", name)
		}
	}
	if _, e = db.ExecContext(ctx, `TRUNCATE snapshot_publication_journal_retirements CASCADE`); e == nil {
		t.Fatal("retirements truncated")
	}
	// Unrelated columns (here, none of the fenced ones) may still change: a
	// tombstone and its collection never need the node journal.
	if _, _, e = s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); e != nil {
		t.Fatal("tombstone after retirement", e)
	}
	// Another node cannot retire this node's publication.
	certB := reassignmentFixture(t, db, ctx)
	if _, _, e = s.RetirePublicationJournal(ctx, certB, in); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("foreign node retirement", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_certificates SET status='retired',overlap_until=NULL WHERE node_id='node-a'`); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.RetirePublicationJournal(ctx, cert, in); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("retired certificate retirement", e)
	}
}

// cancelDispatched dispatches a publication of snap and cancels it; it
// returns the publication, its command and the cancellation.
func journalCancelDispatched(t *testing.T, s *Store, ctx context.Context, leaf *x509.Certificate, snap Snapshot, key string, backend PublicationBackend) (SnapshotPublication, hostruntime.ExportCommand, PublicationCancellation) {
	t.Helper()
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, key, backend)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextPublication(ctx, leaf, backend)
	if e != nil || c == nil || c.PublicationID != p.ID {
		t.Fatal("dispatch", c, e)
	}
	if _, _, e = s.CancelPublication(ctx, "operator", "project", p.ID, key+"-cancel"); e != nil {
		t.Fatal(e)
	}
	got, found, e := s.GetPublicationCancellation(ctx, leaf, p.ID, c.SHA256())
	if e != nil || !found {
		t.Fatal("cancellation", e)
	}
	return p, *c, got
}

func TestPublicationJournalRetirementOfCanceledDispatch(t *testing.T) {
	s, db, ctx, cert, snap, backend := publicationFixture(t)
	p, c, cancellation := journalCancelDispatched(t, s, ctx, cert, snap, "publish", backend)
	decision := hostruntime.ExportDecision{Version: 1, PublicationID: p.ID, OperationID: p.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	receipt := hostruntime.ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "released", Decision: &decision}
	in := PublicationJournalRetirementRequest{PublicationID: p.ID, CommandSHA256: c.SHA256(), Outcome: "canceled", Receipt: receipt}
	if _, _, e := s.RetirePublicationJournal(ctx, cert, in); !errors.Is(e, ErrConflict) {
		t.Fatal("canceling publication retired", e)
	}
	if _, _, e := s.CompletePublicationDrain(ctx, cert, cancellation); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.RetirePublicationJournal(ctx, cert, in); !errors.Is(e, ErrConflict) {
		t.Fatal("drained publication retired before release", e)
	}
	if _, _, e := s.CompletePublicationCancellationRelease(ctx, cert, cancellation, receipt); e != nil {
		t.Fatal(e)
	}
	_, stored := storedReceipt(t, db, ctx, p.ID, true)
	in.Receipt = stored
	// The database guard alone refuses a retirement row naming another node,
	// or another receipt digest, for the settled publication.
	reassignmentFixture(t, db, ctx)
	for name, row := range map[string][]any{
		"node":    {p.ID, "node-b", c.SHA256(), PublicationReceiptSHA256(stored)},
		"receipt": {p.ID, "node-a", c.SHA256(), strings.Repeat("ab", 32)},
	} {
		if _, e := db.ExecContext(ctx, `INSERT INTO snapshot_publication_journal_retirements(publication_id,node_id,command_sha256,outcome,receipt_sha256) VALUES($1,$2,$3,'canceled',decode($4,'hex'))`, row...); e == nil {
			t.Fatal("database accepted a retirement with a wrong", name)
		}
	}
	if v, replay, e := s.RetirePublicationJournal(ctx, cert, in); e != nil || replay || v.Outcome != "canceled" {
		t.Fatal("canceled retirement", v, e)
	}
	if _, _, e := s.CompletePublicationCancellationRelease(ctx, cert, cancellation, receipt); !errors.Is(e, ErrConflict) {
		t.Fatal("cancellation release replay after retirement", e)
	}
	if _, _, e := s.CompletePublicationDrain(ctx, cert, cancellation); !errors.Is(e, ErrConflict) {
		t.Fatal("drain replay after retirement", e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_cancellations SET release_receipt=release_receipt WHERE publication_id=$1`, p.ID); e == nil {
		t.Fatal("database allowed a cancellation receipt change after retirement")
	}
	// The released publication's debt is still collectable after retirement.
	got, e := s.GetPublication(ctx, "operator", "project", p.ID)
	if e != nil || got.State != "canceled_dispatched" || !got.RemoteCleanupRequired {
		t.Fatal(got, e)
	}
}

// Today admission keeps at most one dispatched, unreleased publication per
// node, so a node has at most one canceling publication. The hand-out order
// is still made safe for more: this fixture lifts the node bound for a
// second admission.
func TestPublicationCancellationRefusalIsTypedAndHandedOutLast(t *testing.T) {
	s, db, ctx, cert, snap, backend := publicationFixture(t)
	a, ca, cancelA := journalCancelDispatched(t, s, ctx, cert, snap, "first", backend)
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_reservations SET staging_released_at=clock_timestamp() WHERE publication_id=$1`, a.ID); e != nil {
		t.Fatal(e)
	}
	b, _, cancelB := journalCancelDispatched(t, s, ctx, cert, snap, "second", backend)
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_reservations SET staging_released_at=NULL WHERE publication_id=$1`, a.ID); e != nil {
		t.Fatal(e)
	}
	next := func() string {
		t.Helper()
		v, found, e := s.NextPublicationCancellation(ctx, cert)
		if e != nil || !found {
			t.Fatal("next cancellation", e)
		}
		return v.Command.PublicationID
	}
	if got := next(); got != a.ID {
		t.Fatal("oldest cancellation not first", got)
	}
	full := PublicationCancellationRefusalRequest{Cancellation: cancelA, Reason: "node_journal_full", JournalRecords: 1024}
	for name, bad := range map[string]PublicationCancellationRefusalRequest{
		"reason":  {Cancellation: cancelA, Reason: "busy", JournalRecords: 1024},
		"records": {Cancellation: cancelA, Reason: "node_journal_full", JournalRecords: 1025},
		"binding": {Cancellation: PublicationCancellation{Command: ca, CancelOperationID: ca.OperationID, RequestedAt: cancelA.RequestedAt}, Reason: "node_journal_full", JournalRecords: 1},
	} {
		if _, e := s.RefusePublicationCancellation(ctx, cert, bad); !errors.Is(e, ErrInvalid) {
			t.Fatal("malformed refusal", name, e)
		}
	}
	stale := cancelA
	stale.RequestedAt = stale.RequestedAt.Add(time.Second)
	if _, e := s.RefusePublicationCancellation(ctx, cert, PublicationCancellationRefusalRequest{Cancellation: stale, Reason: "node_journal_full", JournalRecords: 1024}); !errors.Is(e, ErrConflict) {
		t.Fatal("refusal of another cancellation", e)
	}
	v, e := s.RefusePublicationCancellation(ctx, cert, full)
	if e != nil || v.Reason != "node_journal_full" || v.Refusals != 1 || v.JournalRecords != 1024 || v.CancelOperationID != cancelA.CancelOperationID || v.NodeID != "node-a" {
		t.Fatal("refusal", v, e)
	}
	// The recordable cancellation is no longer blocked behind it.
	if got := next(); got != b.ID {
		t.Fatal("refused cancellation still handed out first", got)
	}
	if _, e = s.RefusePublicationCancellation(ctx, cert, PublicationCancellationRefusalRequest{Cancellation: cancelB, Reason: "node_journal_full", JournalRecords: 1024}); e != nil {
		t.Fatal(e)
	}
	// With both refused, the least recently refused comes back first.
	if got := next(); got != a.ID {
		t.Fatal("refusals not rotated", got)
	}
	again, e := s.RefusePublicationCancellation(ctx, cert, full)
	if e != nil || again.Refusals != 2 || !again.FirstRefusedAt.Equal(v.FirstRefusedAt) || !again.LastRefusedAt.After(v.LastRefusedAt) {
		t.Fatal("repeat refusal", again, e)
	}
	if got := next(); got != b.ID {
		t.Fatal("refusals not rotated", got)
	}
	// Operators see the typed state on the publication and in the metric.
	view, e := s.GetPublication(ctx, "operator", "project", a.ID)
	if e != nil || view.CancellationRefusal == nil || view.CancellationRefusal.Reason != "node_journal_full" || view.CancellationRefusal.Refusals != 2 {
		t.Fatal("refusal not visible", view.CancellationRefusal, e)
	}
	refused := func() int64 {
		t.Helper()
		counts, e := s.ObservabilitySnapshot(ctx)
		if e != nil {
			t.Fatal(e)
		}
		for _, c := range counts.PublicationCancellationsRefused {
			if c.State == "node_journal_full" {
				return c.Count
			}
		}
		t.Fatal("refusal gauge missing")
		return 0
	}
	if n := refused(); n != 2 {
		t.Fatal("refusal gauge", n)
	}
	// Draining ends the refusal: the node journaled the cancellation.
	if _, _, e = s.CompletePublicationDrain(ctx, cert, cancelA); e != nil {
		t.Fatal(e)
	}
	if view, e = s.GetPublication(ctx, "operator", "project", a.ID); e != nil || view.CancellationRefusal != nil {
		t.Fatal("drained cancellation still shown refused", view.CancellationRefusal, e)
	}
	if n := refused(); n != 1 {
		t.Fatal("refusal gauge after drain", n)
	}
	if _, e = s.RefusePublicationCancellation(ctx, cert, full); !errors.Is(e, ErrConflict) {
		t.Fatal("refusal after drain", e)
	}
	certB := reassignmentFixture(t, db, ctx)
	if _, e = s.RefusePublicationCancellation(ctx, certB, PublicationCancellationRefusalRequest{Cancellation: cancelB, Reason: "node_journal_full", JournalRecords: 1}); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("foreign node refusal", e)
	}
}

// strandedCount returns the stranded gauge for reason, or the total over
// every reason when reason is empty. It fails on any other non-zero reason.
func strandedCount(t *testing.T, s *Store, ctx context.Context, reason string) int64 {
	t.Helper()
	counts, e := s.ObservabilitySnapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if len(counts.PublicationTombstonesStranded) != len(PublicationStrandedReasons) {
		t.Fatal("stranded gauge not exported for every reason", counts.PublicationTombstonesStranded)
	}
	var n int64
	for _, c := range counts.PublicationTombstonesStranded {
		switch {
		case reason == "" || c.State == reason:
			n += c.Count
		case c.Count != 0:
			t.Fatalf("unexpected stranded reason %s=%d", c.State, c.Count)
		}
	}
	return n
}

func strandedReason(t *testing.T, s *Store, ctx context.Context, publication string) string {
	t.Helper()
	tomb, e := s.GetPublicationTombstone(ctx, "operator", "project", publication)
	if e != nil || tomb == nil {
		t.Fatal(e)
	}
	return tomb.StrandedReason
}

// A due tombstone the hand-out skips without a write (#637, SNP-09) now has
// a derived reason in publication-retention and in the stranded gauge.
func TestPublicationStrandedTombstoneReasons(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete-p", time.Hour); e != nil {
		t.Fatal(e)
	}
	// In grace: waiting by design, not stranded.
	if r := strandedReason(t, s, ctx, p.ID); r != "" {
		t.Fatal("tombstone in grace reported stranded", r)
	}
	expireGrace(t, db, ctx, p.ID)
	if r := strandedReason(t, s, ctx, p.ID); r != "collector_not_reporting" {
		t.Fatal("never-reporting collector", r)
	}
	if n := strandedCount(t, s, ctx, "collector_not_reporting"); n != 1 {
		t.Fatal("gauge", n)
	}
	before := tombstoneState(t, db, ctx, p.ID)
	other := backend
	other.ConfigSHA256 = strings.Repeat("b", 64)
	if c, e := s.NextPublicationCollectionFor(ctx, cert, other, &other); e != nil || c != nil {
		t.Fatal("mismatched identity handed work", c, e)
	}
	if after := tombstoneState(t, db, ctx, p.ID); after != before {
		t.Fatal("report changed the tombstone")
	}
	if r := strandedReason(t, s, ctx, p.ID); r != "collector_identity_mismatch" {
		t.Fatal("identity mismatch", r)
	}
	if n := strandedCount(t, s, ctx, "collector_identity_mismatch"); n != 1 {
		t.Fatal("gauge", n)
	}
	// The report is written at most once a minute unless the identity changes.
	var first time.Time
	if e := db.QueryRowContext(ctx, `SELECT reported_at FROM snapshot_publication_collector_reports WHERE node_id='node-a'`).Scan(&first); e != nil {
		t.Fatal(e)
	}
	if _, e := s.NextPublicationCollectionFor(ctx, cert, other, &other); e != nil {
		t.Fatal(e)
	}
	var second time.Time
	if e := db.QueryRowContext(ctx, `SELECT reported_at FROM snapshot_publication_collector_reports WHERE node_id='node-a'`).Scan(&second); e != nil || !second.Equal(first) {
		t.Fatal("unchanged report rewritten", first, second, e)
	}
	// A changed identity is written at once, within the minute.
	third := backend
	third.ConfigSHA256 = strings.Repeat("c", 64)
	if c, e := s.NextPublicationCollectionFor(ctx, cert, third, &third); e != nil || c != nil {
		t.Fatal("mismatched identity handed work", c, e)
	}
	var config string
	if e := db.QueryRowContext(ctx, `SELECT backend_config_sha256 FROM snapshot_publication_collector_reports WHERE node_id='node-a'`).Scan(&config); e != nil || config != third.ConfigSHA256 {
		t.Fatal("changed identity not recorded", config, e)
	}
	// A report older than the staleness bound is not reporting.
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_collector_reports SET reported_at=clock_timestamp()-interval '2 hours' WHERE node_id='node-a'`); e != nil {
		t.Fatal(e)
	}
	if r := strandedReason(t, s, ctx, p.ID); r != "collector_not_reporting" {
		t.Fatal("stale report", r)
	}
	// A current matching report: due, not stranded.
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_collector_reports SET backend_id=$1,backend_config_sha256=$2,backend_scope=$3,reported_at=clock_timestamp() WHERE node_id='node-a'`, backend.ID, backend.ConfigSHA256, backend.Scope); e != nil {
		t.Fatal(e)
	}
	if r := strandedReason(t, s, ctx, p.ID); r != "" {
		t.Fatal("matching collector reported stranded", r)
	}
	if n := strandedCount(t, s, ctx, ""); n != 0 {
		t.Fatal("gauge", n)
	}
	// The source collector reporting no identity is handed its own source
	// publications: not stranded.
	if _, e := db.ExecContext(ctx, `UPDATE snapshot_publication_collector_reports SET backend_id=NULL,backend_config_sha256=NULL,backend_scope=NULL,reported_at=clock_timestamp() WHERE node_id='node-a'`); e != nil {
		t.Fatal(e)
	}
	if r := strandedReason(t, s, ctx, p.ID); r != "" {
		t.Fatal("unreported source collector reported stranded", r)
	}
	// Reassigned to a collector that reports no identity.
	certB := reassignmentFixture(t, db, ctx)
	if _, _, e := s.ReassignPublicationCollection(ctx, "admin", "project", p.ID, "to-b", "node-b", CollectionSourceDeclaredLost, backend); e != nil {
		t.Fatal(e)
	}
	if c, e := s.NextPublicationCollectionFor(ctx, certB, backend, nil); e != nil || c != nil {
		t.Fatal("unreported reassigned collector handed work", c, e)
	}
	if r := strandedReason(t, s, ctx, p.ID); r != "collector_identity_unreported" {
		t.Fatal("unreported reassigned collector", r)
	}
	// The collector is revoked: it can never ask again.
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp() WHERE id='node-b'`); e != nil {
		t.Fatal(e)
	}
	if r := strandedReason(t, s, ctx, p.ID); r != "collector_revoked" {
		t.Fatal("revoked collector", r)
	}
	if n := strandedCount(t, s, ctx, "collector_revoked"); n != 1 {
		t.Fatal("gauge", n)
	}
	if _, e := s.NextPublicationCollectionFor(ctx, certB, backend, &backend); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked collector report", e)
	}
}
