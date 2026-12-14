//go:build integration

package machines

import (
	"errors"
	"testing"
	"time"
)

func TestPublicationJournalRetirementCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, _, p, _ := publicationRestoreFixture(t)
	c, receipt := storedReceipt(t, db, ctx, p.ID, false)
	in := PublicationJournalRetirementRequest{PublicationID: p.ID, CommandSHA256: c.SHA256(), Outcome: "released", Receipt: receipt}
	var first time.Time
	got := snapshotCommitSequence(t, ctx, s, func(store *Store) (PublicationJournalRetirement, bool, error) {
		return store.RetirePublicationJournal(ctx, cert, in)
	}, func(committed bool) {
		want := 0
		if committed {
			want = 1
		}
		if retirementCount(t, db, ctx) != want || !remoteHeld(t, db, ctx, p.ID) {
			t.Fatal("retirement count or remote hold")
		}
		if committed {
			var at time.Time
			err := db.QueryRowContext(ctx, `SELECT retired_at FROM snapshot_publication_journal_retirements WHERE publication_id=$1`, p.ID).Scan(&at)
			if err != nil || !first.IsZero() && !at.Equal(first) {
				t.Fatal("retirement changed", err)
			}
			first = at
		}
	})
	if !got.ValidFor(in) || !first.Equal(got.RetiredAt) {
		t.Fatal("wrong retirement replay")
	}
}

func TestPublicationCancellationRefusalCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, snap, backend := publicationFixture(t)
	p, _, cancel := journalCancelDispatched(t, s, ctx, cert, snap, "cancel", backend)
	in := PublicationCancellationRefusalRequest{Cancellation: cancel, Reason: "node_journal_full", JournalRecords: 1024}
	var first time.Time
	// A refusal is an observation. Each committed observation is counted,
	// including when the node did not receive the response.
	for n, store := range []*Store{unconfirmedRelease(t, ctx, s, false), unconfirmedRelease(t, ctx, s, true), s} {
		got, err := store.RefusePublicationCancellation(ctx, cert, in)
		if store != s {
			if !errors.Is(err, errReleaseCommit) || got != (PublicationCancellationRefusal{}) {
				t.Error("unconfirmed refusal", err)
			}
		} else if err != nil || got.Refusals != 2 || !first.Equal(got.FirstRefusedAt) {
			t.Fatal("confirmed refusal", err)
		}
		view, err := s.GetPublication(ctx, "operator", "project", p.ID)
		if err != nil || view.State != "canceling" || !remoteHeld(t, db, ctx, p.ID) {
			t.Fatal("refusal changed publication", err)
		}
		refusal := view.CancellationRefusal
		if n == 0 {
			if refusal != nil {
				t.Fatal("rolled back refusal remained visible")
			}
			continue
		}
		if refusal == nil || refusal.Refusals != int64(n) || refusal.JournalRecords != in.JournalRecords || refusal.CancelOperationID != cancel.CancelOperationID || refusal.Reason != in.Reason {
			t.Fatal("wrong observed refusal")
		}
		first = refusal.FirstRefusedAt
	}
}

func TestPublicationCollectionSelectionCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	if _, _, err := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); err != nil {
		t.Fatal(err)
	}
	expireGrace(t, db, ctx, p.ID)
	// Interrupt collector reporting, candidate selection and finally handout.
	// Only a committed handout can start the lease and consume an attempt.
	for _, skip := range []int64{0, 1, 2} {
		for _, commit := range []bool{false, true} {
			fault := unconfirmedAfter(t, ctx, s, commit, skip)
			plan, err := fault.NextPublicationCollectionSinglePageWithRole(ctx, cert, backend, &backend, PublicationRoleCollector)
			if !errors.Is(err, errReleaseCommit) || plan != nil {
				t.Fatal("unconfirmed handout", skip, commit, err)
			}
			var reports, attempts, runs int
			var started, leased bool
			err = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM snapshot_publication_collector_reports WHERE node_id=t.collector_node_id AND credential_role=$2), collection_attempts, collection_started_at IS NOT NULL,collection_lease_until IS NOT NULL,(SELECT count(*) FROM snapshot_publication_collection_runs WHERE tombstone_operation_id=t.operation_id) FROM snapshot_publication_tombstones t WHERE publication_id=$1`, p.ID, PublicationRoleCollector).Scan(&reports, &attempts, &started, &leased, &runs)
			want := 0
			if skip == 2 && commit {
				want = 1
			}
			if err != nil || (reports == 1) != (skip > 0 || commit) || attempts != want || runs != want || started != (want == 1) || leased != started || !remoteHeld(t, db, ctx, p.ID) {
				t.Fatal("collector handout", skip, commit, reports, attempts, started, leased, runs, err)
			}
		}
	}
	page, err := s.NextPublicationCollectionPageWithRole(ctx, cert, backend, &backend, PublicationRoleCollector)
	if err != nil || page == nil || page.Attempt != 2 || page.PublicationID != p.ID {
		t.Fatal("collection retry", err)
	}
}
