//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/qualificationtest"
)

func TestPublicationV2Readiness(t *testing.T) {
	s, db, ctx, _, snap, backend := publicationFixture(t)
	p := publicationV2SourcePins{NodeID: "node-a", Format: *compressedPublicationFormat()}
	p.PolicySHA256 = installResourceEvidence(t, db, ctx, p.NodeID)
	if err := db.QueryRowContext(ctx, `SELECT n.reported_generation,q.receipt->'host_generation'->>'helper_sha256'
 FROM nodes n JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1`, p.NodeID).Scan(&p.GenerationSHA256, &p.ExecutableSHA256); err != nil {
		t.Fatal(err)
	}
	refuse := func(name string, v publicationV2SourcePins) {
		t.Helper()
		if err := s.checkPublicationV2Source(ctx, v); !errors.Is(err, ErrNoCapacity) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	refuse("capacity lacks policy pin", p)
	c := Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096, ResourcePolicySHA256: &p.PolicySHA256}
	if err := s.ConfigureCapacity(ctx, "admin", p.NodeID, c); err != nil {
		t.Fatal(err)
	}
	type rowCounts struct{ operations, outbox, publicationRows int }
	counts := func() rowCounts {
		t.Helper()
		var n rowCounts
		if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM operations),(SELECT count(*) FROM outbox_events),
 (SELECT count(*) FROM snapshot_publications)+(SELECT count(*) FROM snapshot_publication_reservations)+
 (SELECT count(*) FROM snapshot_transfer_references)+(SELECT count(*) FROM snapshot_publication_dispatch)`).Scan(&n.operations, &n.outbox, &n.publicationRows); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := counts()
	if before.publicationRows != 0 {
		t.Fatal("unexpected initial publication rows", before)
	}
	if err := s.checkPublicationV2Source(ctx, p); err != nil {
		t.Fatal("current source", err)
	}
	if _, replay, err := s.CreatePublicationWithFormat(ctx, "operator", "project", snap.ID, "compressed", backend, &p.Format); !errors.Is(err, ErrNoCapacity) || replay {
		t.Fatal("compressed admission", replay, err)
	}
	wrong := strings.Repeat("f", 64)
	for name, change := range map[string]func(*publicationV2SourcePins){
		"node":       func(v *publicationV2SourcePins) { v.NodeID = "absent" },
		"profile":    func(v *publicationV2SourcePins) { v.Format.EncoderProfile += "x" },
		"generation": func(v *publicationV2SourcePins) { v.GenerationSHA256 = wrong },
		"executable": func(v *publicationV2SourcePins) { v.ExecutableSHA256 = wrong },
		"policy":     func(v *publicationV2SourcePins) { v.PolicySHA256 = wrong },
	} {
		v := p
		change(&v)
		refuse(name, v)
	}
	update := func(query string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	update(`UPDATE node_capacities SET memory_mib=4097 WHERE node_id='node-a'`)
	refuse("above envelope", p)
	update(`UPDATE node_capacities SET memory_mib=4096,maintenance=true WHERE node_id='node-a'`)
	refuse("maintenance", p)
	// Drain-only maintenance permits checking a source for export, but
	// cannot turn a readiness observation into compressed admission.
	update(`UPDATE node_capacities SET drain_only=true WHERE node_id='node-a'`)
	if err := s.checkPublicationV2Source(ctx, p); err != nil {
		t.Fatal("drain-only source", err)
	}
	if _, replay, err := s.CreatePublicationWithFormat(ctx, "operator", "project", snap.ID, "compressed-drain", backend, &p.Format); !errors.Is(err, ErrNoCapacity) || replay {
		t.Fatal("drain-only compressed admission", replay, err)
	}
	update(`UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '3 minutes' WHERE id='node-a'`)
	refuse("stale drain-only source", p)
	update(`UPDATE node_capacities SET maintenance=false,drain_only=false WHERE node_id='node-a'`)
	refuse("stale heartbeat", p)
	update(`UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id='node-a'`)
	if err := s.checkPublicationV2Source(ctx, p); err != nil {
		t.Fatal("recovered source", err)
	}
	requalify(t, ctx, db, p.NodeID, qualificationtest.Requalification{Receipt: `jsonb_set(q.receipt,'{host_generation,resource_envelope,node_executable_sha256}',to_jsonb(repeat('f',64)))`})
	refuse("worker drift", p)
	requalify(t, ctx, db, p.NodeID, qualificationtest.Requalification{Receipt: `q.receipt #- '{host_generation,resource_envelope}'`})
	refuse("missing envelope", p)
	if after := counts(); after != before {
		t.Fatal("operation, outbox or publication rows changed", before, after)
	}
}
