//go:build integration

package machines

import (
	"errors"
	"testing"
)

// An independent placement label grants neither compressed work nor durability.
// Historical v2 decisions remain visible and charged while legacy work proceeds.
func TestPublicationFormatIndependentAdmissionAndRecovery(t *testing.T) {
	s, db, ctx, cert, snap, legacy, local := publicationRestoreFixture(t)
	independent := local
	independent.Scope = "independent_unqualified"
	counts := func() map[string]int {
		t.Helper()
		n := map[string]int{}
		for _, table := range []string{
			"operations", "outbox_events", "snapshot_publications", "snapshot_publication_dispatch",
			"snapshot_publication_reservations", "snapshot_transfer_references",
			"publication_restore_references", "machine_reservations", "machine_incarnations",
		} {
			var count int
			if err := db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&count); err != nil {
				t.Fatal(table, err)
			}
			n[table] = count
		}
		return n
	}
	unchanged := func(before map[string]int) {
		t.Helper()
		for table, after := range counts() {
			if before[table] != after {
				t.Fatalf("%s changed on refusal: %d to %d", table, before[table], after)
			}
		}
	}
	before := counts()
	if _, replay, err := s.CreatePublicationWithFormat(ctx, "operator", "project", snap.ID, "historical", independent, compressedPublicationFormat()); !errors.Is(err, ErrNoCapacity) || replay {
		t.Fatal("independent v2 publication", replay, err)
	}
	unchanged(before)

	// Reuse the refused key for the fixture's legacy dispatch, then bind it to
	// a historical compressed command and complete/release that command.
	pub := historicalV2Publication(t, s, db, ctx, cert, snap, independent)
	before = counts()
	if _, replay, err := s.RestorePublication(ctx, "operator", "project", pub, "restore", independent); !errors.Is(err, ErrNoCapacity) || replay {
		t.Fatal("independent v2 restore", replay, err)
	}
	unchanged(before)
	view, err := s.SnapshotRecovery(ctx, "operator", "project", independent)
	if err != nil || len(view.Publications) != 2 {
		t.Fatal("recovery view", err)
	}
	found := false
	for _, item := range view.Publications {
		if item.Publication.ID != pub {
			if item.Publication.ID != legacy.ID || item.Actions["restore"].Eligible || item.Actions["restore"].Reason != "The matching publication backend is not enabled." {
				t.Fatal("wrong-scope legacy recovery action", item.Actions)
			}
			continue
		}
		found = true
		if item.OffHostDurable || item.StorageLabel != "Independent storage — unqualified" ||
			item.Publication.State != "released" || !samePublicationFormat(item.Publication.PublicationFormat, compressedPublicationFormat()) ||
			item.RemoteReservedMiB != item.Publication.RemoteMiB || item.RemoteReservedMiB <= 0 || item.StagingReservedMiB != 0 || item.SourceReferenceHeld || item.RestoreReferences != 0 {
			t.Fatal("incorrect durability, format or holds")
		}
		if action := item.Actions["restore"]; action.Eligible || action.Reason != "Compressed managed restore is not enabled." || !item.Actions["delete"].Eligible {
			t.Fatal("compressed recovery actions", item.Actions)
		}
	}
	if !found {
		t.Fatal("historical publication missing")
	}
	// The legacy publication has the same backend ID and digest. Its scope
	// still must match, and neither refusal may consume the idempotency key.
	if _, replay, err := s.RestorePublication(ctx, "operator", "project", legacy.ID, "restore", independent); !errors.Is(err, ErrNoCapacity) || replay {
		t.Fatal("wrong backend scope", replay, err)
	}
	unchanged(before)
	m, replay, err := s.RestorePublication(ctx, "operator", "project", legacy.ID, "restore", local)
	if err != nil || replay || m.ID == "" {
		t.Fatal("legacy restore", replay, err)
	}
	cmd, err := s.NextCommand(ctx, cert)
	if err != nil || cmd == nil || cmd.OperationID != m.OperationID || cmd.PublicationRestore == nil ||
		cmd.PublicationRestore.PublicationID != legacy.ID || cmd.PublicationRestore.PublicationFormat != nil || cmd.PublicationRestore.BackendScope != local.Scope {
		t.Fatal("legacy authority", err)
	}
}
