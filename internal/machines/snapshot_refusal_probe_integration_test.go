//go:build integration

package machines

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
)

// Exercise the operator query against a completed capture in the private
// integration schema. psql handles input quoting and row count in the drill.
func TestSnapshotRefusalProbe(t *testing.T) {
	raw, err := os.ReadFile("../../scripts/lab/r8_restore_refusal.sql")
	if err != nil {
		t.Fatal(err)
	}
	_, body, ok := strings.Cut(string(raw), "WITH observation AS (")
	if !ok {
		t.Fatal("missing observation")
	}
	core, _, ok := strings.Cut(body, "\\gset refusal_")
	if !ok {
		t.Fatal("missing observation result")
	}
	query := strings.NewReplacer("public.", "", ":'request_key'", "$1", ":'project_id'", "$2", ":'snapshot_id'", "$3", ":'node_id'", "$4", ":'manifest_sha256'", "$5", ":'baseline'", "$6").Replace("WITH observation AS (" + core)
	s, db, ctx, cert, c := snapshotFixture(t, false, true)
	snap := snapshotReady(t, s, ctx, cert, c, "probe-source")
	key := strings.Repeat("1", 32)
	observe := func(k, baseline string, want bool) string {
		t.Helper()
		var digest string
		err := db.QueryRowContext(ctx, query, k, snap.ProjectID, snap.ID, snap.NodeID, snap.ManifestSHA256, baseline).Scan(&digest)
		if !want {
			if !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("expected no observation, got %v", err)
			}
			return ""
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := hex.DecodeString(digest); err != nil || len(digest) != 64 {
			t.Fatal("invalid observation")
		}
		return digest
	}
	before := observe(key, "new", true)
	observe(strings.Repeat("2", 32), before, false)
	for i := 0; i < 2; i++ {
		if _, _, err := s.RestoreSnapshot(ctx, "operator", "project", snap.ID, key); !errors.Is(err, ErrSnapshotInitramfsRequired) {
			t.Fatal("missing prerequisite refusal", err)
		}
		if observe(key, before, true) != before {
			t.Fatal("snapshot backing changed")
		}
	}
	if _, err := db.ExecContext(ctx, "UPDATE snapshot_reservations SET disk_mib=disk_mib+1 WHERE snapshot_id=$1", snap.ID); err != nil {
		t.Fatal(err)
	}
	observe(key, "new", false)
}
