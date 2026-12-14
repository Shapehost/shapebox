//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestSnapshotDeletionReplaysOriginalPair(t *testing.T) {
	s, db, ctx, cert, source := snapshotFixture(t, true, true)
	pair := snapshotReady(t, s, ctx, cert, source, "pair")
	request := func() (SnapshotOperation, bool, error) {
		return s.DeleteSnapshot(ctx, "operator", "project", pair.ID, "retire")
	}
	op, replay, err := request()
	if err != nil || replay {
		t.Fatal("admission", err)
	}
	checkReplay := func() {
		t.Helper()
		got, replayed, err := request()
		if err != nil || !replayed || got.OperationID != op.OperationID || got.CommandSHA256 != op.CommandSHA256 || !got.RequestedAt.Equal(op.RequestedAt) {
			t.Fatal("changed admission", err)
		}
	}
	checkReplay()
	next, err := s.NextSnapshot(ctx, cert)
	if err != nil || next == nil || next.CommandSHA256 != op.CommandSHA256 {
		t.Fatal("delivery", err)
	}
	if _, err := s.AuthorizeSnapshot(ctx, cert, op.OperationID, op.CommandSHA256); err != nil {
		t.Fatal("grant", err)
	}
	result := hostruntime.SnapshotResult{Version: 1, OperationID: op.OperationID, CommandSHA256: op.CommandSHA256, SnapshotID: pair.ID, State: "deleted", Manifest: pair.Manifest, ManifestSHA256: pair.ManifestSHA256}
	failed := result
	failed.State = "failed"
	if got, replayed, err := s.CompleteSnapshot(ctx, cert, failed); !errors.Is(err, ErrInvalid) || replayed || got != (SnapshotCompletion{}) {
		t.Fatal("failed result accepted", err)
	}
	receipt, replay, err := s.CompleteSnapshot(ctx, cert, result)
	if err != nil || replay || receipt.DiskReservationHeld {
		t.Fatal("completion", err)
	}
	checkReplay()
	if _, err := s.AuthorizeSnapshot(ctx, cert, op.OperationID, op.CommandSHA256); !errors.Is(err, ErrConflict) {
		t.Fatal("completed operation granted", err)
	}
	// A different, internally consistent manifest on the snapshot must
	// disagree with the completed operation even if both timestamps match.
	put := func(manifest hostruntime.SnapshotManifest) {
		t.Helper()
		raw, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `UPDATE disk_snapshots SET manifest=$2,manifest_sha256=$3 WHERE id=$1`, pair.ID, string(raw), manifest.SHA256()); err != nil {
			t.Fatal(err)
		}
	}
	changed := *pair.Manifest
	changed.Root.SHA256 = strings.Repeat("c", 64)
	if !changed.Valid() || changed.SHA256() == pair.ManifestSHA256 {
		t.Fatal("invalid fixture")
	}
	capture := hostruntime.SnapshotResult{Version: 1, OperationID: pair.CreateOperationID, CommandSHA256: pair.Command.SHA256(), SnapshotID: pair.ID, State: "ready", Manifest: pair.Manifest, ManifestSHA256: pair.ManifestSHA256}
	original, replayed, err := s.CompleteSnapshot(ctx, cert, capture)
	if err != nil || !replayed || !original.DiskReservationHeld {
		t.Fatal("historical capture", err)
	}
	put(changed)
	if got, replayed, err := request(); !errors.Is(err, ErrConflict) || replayed || got.OperationID != "" {
		t.Error("admission accepted changed manifest", err)
	}
	for _, prior := range []hostruntime.SnapshotResult{capture, result} {
		if got, replayed, err := s.CompleteSnapshot(ctx, cert, prior); !errors.Is(err, ErrConflict) || replayed || got != (SnapshotCompletion{}) {
			t.Error(prior.State, "completion accepted changed manifest", err)
		}
	}
	put(*pair.Manifest)
	checkReplay()
	if got, replayed, err := s.CompleteSnapshot(ctx, cert, result); err != nil || !replayed || got != receipt {
		t.Error("original receipt", err)
	}
	if got, replayed, err := s.CompleteSnapshot(ctx, cert, capture); err != nil || !replayed || got != original {
		t.Error("original capture receipt", err)
	}
}
