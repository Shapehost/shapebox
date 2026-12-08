//go:build integration

package machines

import (
	"encoding/json"
	"testing"

	"github.com/shapehost/shapebox/internal/enrollment"
)

// REL-05 A2/A3, CP side: the node's optional security_epoch report is stored by the
// heartbeat (never refused, whatever its form), and the snapshot counts nodes
// against the CP floor, treating a missing or unreadable report as unknown.
func TestSecurityEpochReportAndCounts(t *testing.T) {
	s, db, ctx, cert, _, _ := execStoreFixture(t)
	heartbeat := func(report string) {
		t.Helper()
		var seq int64
		var generation string
		if e := db.QueryRowContext(ctx, `SELECT last_sequence,reported_generation FROM nodes WHERE id='node-a'`).Scan(&seq, &generation); e != nil {
			t.Fatal(e)
		}
		caps := map[string]json.RawMessage{"host_generation_sha256": json.RawMessage(`"` + generation + `"`)}
		if report != "" {
			caps["security_epoch"] = json.RawMessage(report)
		}
		raw, _ := json.Marshal(caps)
		if _, e := enrollment.NewStore(db, nil).Heartbeat(ctx, cert, seq+1, raw); e != nil {
			t.Fatal("heartbeat refused for report", report, e)
		}
	}
	counts := func() (map[string]int64, ObservabilityCounts) {
		t.Helper()
		got, e := s.ObservabilitySnapshot(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if len(got.NodesSecurityEpoch) != len(SecurityEpochStates) {
			t.Fatal("family incomplete", got.NodesSecurityEpoch)
		}
		return stateCounts(got.NodesSecurityEpoch), got
	}
	// A node without the capability (REV_S3-era agent) is unknown, and not below
	// floor 0.
	heartbeat("")
	if c, got := counts(); c["unknown"] != 1 || got.ReleaseSecurityFloor != 0 || got.NodesBelowSecurityFloor() != 0 {
		t.Fatal("no report", c, got.ReleaseSecurityFloor)
	}
	heartbeat(`{"version":1,"epoch":2,"floor":2}`)
	var stored string
	if e := db.QueryRowContext(ctx, `SELECT capabilities->>'security_epoch' FROM nodes WHERE id='node-a'`).Scan(&stored); e != nil || stored == "" {
		t.Fatal("report not stored", e)
	}
	if c, _ := counts(); c["at_or_above_floor"] != 1 {
		t.Fatal("epoch 2 at floor 0", c)
	}
	// An epoch equal to the floor is not below it.
	if _, e := db.ExecContext(ctx, `UPDATE release_security_floor SET security_floor=2`); e != nil {
		t.Fatal(e)
	}
	if c, got := counts(); c["at_or_above_floor"] != 1 || got.NodesBelowSecurityFloor() != 0 {
		t.Fatal("epoch 2 at floor 2", c)
	}
	if _, e := db.ExecContext(ctx, `UPDATE release_security_floor SET security_floor=3`); e != nil {
		t.Fatal(e)
	}
	if c, got := counts(); c["below_floor"] != 1 || got.NodesBelowSecurityFloor() != 1 {
		t.Fatal("epoch 2 at floor 3", c)
	}
	// A future or malformed report is stored, never refused, and counted unknown,
	// which is below any floor of 1 or more.
	for _, report := range []string{`{"version":2,"epoch":9}`, `"bogus"`, `{"version":1,"epoch":-1,"floor":0}`} {
		heartbeat(report)
		if c, got := counts(); c["unknown"] != 1 || got.NodesBelowSecurityFloor() != 1 {
			t.Fatal("malformed report", report, c)
		}
	}
	// A revoked node is not counted.
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp() WHERE id='node-a'`); e != nil {
		t.Fatal(e)
	}
	if c, _ := counts(); c["unknown"]+c["below_floor"]+c["at_or_above_floor"] != 0 {
		t.Fatal("revoked node counted", c)
	}
}
