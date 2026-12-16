//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

func TestPublicationV2RestoreReadiness(t *testing.T) {
	s, db, ctx, cert, snap, legacy, backend := publicationRestoreFixture(t)
	remote := backend
	remote.Scope = "independent_unqualified"
	remote.ID = "remote-store"
	remote.ConfigSHA256 = strings.Repeat("b", 64)
	id := historicalV2Publication(t, s, db, ctx, cert, snap, remote)
	addRestoreTarget(t, s, db, ctx, snap, "node-b", "bb")
	p := publicationV2RestorePins{ProjectID: "project", PublicationID: id, ManifestSHA256: strings.Repeat("e", 64), Backend: remote, Target: publicationV2SourcePins{NodeID: "node-b", Format: *compressedPublicationFormat()}}
	p.Target.PolicySHA256 = installResourceEvidence(t, db, ctx, p.Target.NodeID)
	if err := db.QueryRowContext(ctx, `SELECT n.reported_generation,q.receipt->'host_generation'->>'helper_sha256'
 FROM nodes n JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1`, p.Target.NodeID).Scan(&p.Target.GenerationSHA256, &p.Target.ExecutableSHA256); err != nil {
		t.Fatal(err)
	}
	update := func(query string, args ...any) {
		t.Helper()
		res, err := db.ExecContext(ctx, query, args...)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			t.Fatal(n, err)
		}
	}
	update(`UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '1 hour' WHERE id='node-a'`)
	check := func(name string, v publicationV2RestorePins, want error) {
		t.Helper()
		if err := s.checkPublicationV2RestoreTarget(ctx, v); !errors.Is(err, want) {
			t.Fatalf("%s: got %v, want %v", name, err, want)
		}
	}
	check("missing capacity pin", p, ErrNoCapacity)
	cap := Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096, ResourcePolicySHA256: &p.Target.PolicySHA256}
	if err := s.ConfigureCapacity(ctx, "admin", p.Target.NodeID, cap); err != nil {
		t.Fatal(err)
	}
	counts := func() [7]int {
		t.Helper()
		var n [7]int
		if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM operations),(SELECT count(*) FROM outbox_events),
 (SELECT count(*) FROM publication_restore_references),(SELECT count(*) FROM machine_reservations),
 (SELECT count(*) FROM machine_incarnations),(SELECT count(*) FROM snapshot_publication_reservations),
 (SELECT count(*) FROM machines)`).Scan(&n[0], &n[1], &n[2], &n[3], &n[4], &n[5], &n[6]); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := counts()
	check("current target with stale source", p, nil)
	// The target can run the legacy shape, but an explicit template
	// binding cannot replace the omitted profile in the snapshot command.
	if snap.Command.RuntimeProfileSHA256 != "" {
		t.Fatal("expected an unbound legacy snapshot")
	}
	shape := runtimeprofile.Legacy()
	raw, err := json.Marshal(shape)
	if err != nil {
		t.Fatal(err)
	}
	update(`UPDATE nodes SET capabilities=capabilities || jsonb_build_object(
 'runtime_profiles_generation_sha256',reported_generation,'runtime_profiles',jsonb_build_array($1::text)) WHERE id='node-b'`, shape.SHA256())
	update(`UPDATE machine_templates SET runtime_profile=$1,runtime_profile_sha256=$2 WHERE id=$3`, string(raw), shape.SHA256(), snap.TemplateID)
	check("runtime profile binding changed", p, ErrNoCapacity)
	update(`UPDATE machine_templates SET runtime_profile=NULL,runtime_profile_sha256=NULL WHERE id=$1`, snap.TemplateID)
	check("original runtime profile restored", p, nil)
	if _, replay, err := s.RestorePublication(ctx, "operator", "project", id, "compressed-restore", remote); !errors.Is(err, ErrNoCapacity) || replay {
		t.Fatal("compressed admission", replay, err)
	}
	wrong := strings.Repeat("f", 64)
	for name, change := range map[string]func(*publicationV2RestorePins){
		"unknown publication":   func(v *publicationV2RestorePins) { v.PublicationID = strings.Repeat("0", len(id)) },
		"source node":           func(v *publicationV2RestorePins) { v.Target.NodeID = snap.Command.SourceNodeID },
		"backend":               func(v *publicationV2RestorePins) { v.Backend.ID = backend.ID },
		"backend configuration": func(v *publicationV2RestorePins) { v.Backend.ConfigSHA256 = backend.ConfigSHA256 },
		"project":               func(v *publicationV2RestorePins) { v.ProjectID = "other" },
		"legacy selector":       func(v *publicationV2RestorePins) { v.PublicationID = legacy.ID; v.Backend = backend },
		"scope":                 func(v *publicationV2RestorePins) { v.Backend.Scope = "local" },
		"disabled":              func(v *publicationV2RestorePins) { v.Backend.Enabled = false },
		"generation":            func(v *publicationV2RestorePins) { v.Target.GenerationSHA256 = wrong },
		"policy":                func(v *publicationV2RestorePins) { v.Target.PolicySHA256 = wrong },
		"binary":                func(v *publicationV2RestorePins) { v.Target.ExecutableSHA256 = wrong },
		"profile":               func(v *publicationV2RestorePins) { v.Target.Format.EncoderProfile += "x" },
	} {
		v := p
		change(&v)
		check(name, v, ErrNoCapacity)
	}
	other := p
	other.ManifestSHA256 = wrong
	check("manifest pin", other, ErrConflict)
	update(`UPDATE node_capacities SET maintenance=true,drain_only=true WHERE node_id='node-b'`)
	if err := s.checkPublicationV2Source(ctx, p.Target); err != nil {
		t.Fatal("drain-only source", err)
	}
	check("drain-only target", p, ErrNoCapacity)
	update(`UPDATE node_capacities SET maintenance=false,drain_only=false,disk_mib=$1,memory_mib=768 WHERE node_id='node-b'`, 768+PublicationStagingMiB)
	check("exact capacity including staging", p, nil)
	update(`UPDATE node_capacities SET disk_mib=disk_mib-1 WHERE node_id='node-b'`)
	check("short staging space", p, ErrNoCapacity)
	update(`UPDATE node_capacities SET disk_mib=4096,memory_mib=767 WHERE node_id='node-b'`)
	check("short memory", p, ErrNoCapacity)
	update(`UPDATE node_capacities SET memory_mib=4096 WHERE node_id='node-b'`)
	update(`UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '1 hour' WHERE id='node-b'`)
	check("stale target", p, ErrNoCapacity)
	update(`UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id='node-b'`)
	check("recovered target", p, nil)
	if after := counts(); after != before {
		t.Fatal("comparison or refusal changed rows", before, after)
	}
	otherMachine, reused, err := s.Create(ctx, "operator", "project", "consume-cpu", snap.TemplateID)
	if err != nil || reused || otherMachine.NodeID != p.Target.NodeID {
		t.Fatal("reserve one CPU", err, reused, otherMachine.NodeID)
	}
	update(`UPDATE node_capacities SET vcpus=1 WHERE node_id='node-b'`)
	check("all CPUs reserved", p, ErrNoCapacity)
	update(`UPDATE node_capacities SET vcpus=2 WHERE node_id='node-b'`)
	check("one CPU available", p, nil)
	update(`UPDATE node_capacities SET vcpus=4 WHERE node_id='node-b'`)
	// A real legacy placement acquires the only import slot. There is still
	// room for a second machine and its staging allocation.
	m, replay, err := s.RestorePublication(ctx, "operator", "project", legacy.ID, "compressed-restore", backend)
	if err != nil || replay || m.NodeID != p.Target.NodeID {
		t.Fatal("legacy restore", err, replay, m.NodeID)
	}
	before = counts()
	check("active import", p, ErrNoCapacity)
	if after := counts(); after != before {
		t.Fatal("busy comparison changed rows", before, after)
	}
	if _, _, err = s.TombstonePublication(ctx, "operator", "project", id, "remove-compressed", time.Hour); err != nil {
		t.Fatal(err)
	}
	check("tombstone", p, ErrConflict)
}
