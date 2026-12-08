//go:build integration

package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/qualificationtest"
	"strings"
	"sync"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func installResourceEvidence(t *testing.T, db *sql.DB, ctx context.Context, node string) string {
	t.Helper()
	r := resourceEnvelopeFixture()
	g := resourceGenerationFixture(r)
	var artifacts []byte
	if e := db.QueryRowContext(ctx, `SELECT q.receipt->'host_generation'->'artifacts' FROM nodes n JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1`, node).Scan(&artifacts); e != nil {
		t.Fatal(e)
	}
	if e := json.Unmarshal(artifacts, &g.Artifacts); e != nil {
		t.Fatal(e)
	}
	r.NodeExecutableSHA256 = g.Artifacts.Helper
	g.HelperSHA256 = g.Artifacts.Helper
	raw, hash := resourceGenerationBytes(g)
	requalify(t, ctx, db, node, qualificationtest.Requalification{Receipt: `jsonb_set(q.receipt,'{host_generation}',$2::jsonb)`, Generation: `$3`, Args: []any{string(raw), hash}})
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$2 WHERE id=$1`, node, hash); e != nil {
		t.Fatal(e)
	}
	return r.PolicySHA256()
}
func TestResourceCapacityPinPreservationAndCeilings(t *testing.T) {
	s, db, ctx, _ := admissionFixture(t)
	pin := installResourceEvidence(t, db, ctx, "node-a")
	c := Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096, ResourcePolicySHA256: &pin}
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", c); e != nil {
		t.Fatal(e)
	}
	for _, body := range []string{`{"vcpus":4,"memory_mib":4096,"disk_mib":4096}`, `{"vcpus":4,"memory_mib":4096,"disk_mib":4096,"resource_policy_sha256":null}`} {
		var old Capacity
		if e := json.Unmarshal([]byte(body), &old); e != nil {
			t.Fatal(e)
		}
		if e := s.ConfigureCapacity(ctx, "admin", "node-a", old); e != nil {
			t.Fatal(e)
		}
		var got string
		if e := db.QueryRowContext(ctx, `SELECT resource_policy_sha256 FROM node_capacities WHERE node_id='node-a'`).Scan(&got); e != nil || got != pin {
			t.Fatal("pin downgraded", e)
		}
	}
	for _, change := range []func(*Capacity){func(c *Capacity) { c.VCPUs++ }, func(c *Capacity) { c.MemoryMiB++ }, func(c *Capacity) { c.DiskMiB++ }} {
		over := c
		change(&over)
		if e := s.ConfigureCapacity(ctx, "admin", "node-a", over); !errors.Is(e, ErrNoCapacity) {
			t.Fatal("ceiling", e)
		}
	}
	empty := ""
	c.ResourcePolicySHA256 = &empty
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", c); !errors.Is(e, ErrInvalid) {
		t.Fatal("empty pin", e)
	}
	c.ResourcePolicySHA256 = nil
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Receipt: `q.receipt #- '{host_generation,resource_envelope}'`})
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", c); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("missing evidence pin downgrade", e)
	}
	c.Maintenance = true
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", c); e != nil {
		t.Fatal("drift must allow disabling", e)
	}
	for _, change := range []func(*Capacity){func(c *Capacity) { c.VCPUs++ }, func(c *Capacity) { c.MemoryMiB++ }, func(c *Capacity) { c.DiskMiB++ }, func(c *Capacity) { c.ResourcePolicySHA256 = &pin }, func(c *Capacity) { c.Maintenance = false }} {
		v := c
		change(&v)
		if e := s.ConfigureCapacity(ctx, "admin", "node-a", v); !errors.Is(e, ErrNoCapacity) {
			t.Fatal("maintenance exception expanded", e)
		}
	}

}
func TestResourceCapacityFreshAdmissionAndConcurrentAccounting(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	pin := installResourceEvidence(t, db, ctx, "node-a")
	c := Capacity{VCPUs: 4, MemoryMiB: 768, DiskMiB: 4096, ResourcePolicySHA256: &pin}
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", c); e != nil {
		t.Fatal(e)
	}
	template := admissionTemplate(t, s, ctx, policy)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, key := range []string{"one", "two"} {
		wg.Add(1)
		go func(key string) {
			defer wg.Done()
			_, _, e := s.Create(ctx, "operator", "project", key, template.ID)
			results <- e
		}(key)
	}
	wg.Wait()
	close(results)
	success := 0
	for e := range results {
		if e == nil {
			success++
		} else if !errors.Is(e, ErrNoCapacity) {
			t.Fatal(e)
		}
	}
	if success != 1 {
		t.Fatal("concurrent overcommit", success)
	}
	c.MemoryMiB = 1
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", c); !errors.Is(e, ErrConflict) {
		t.Fatal("usage floor", e)
	}
	// The node's newest qualification has expired.
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{AcceptedAt: `clock_timestamp()-interval '2 seconds'`, ValidUntil: `clock_timestamp()-interval '1 second'`})
	if _, _, e := s.Create(ctx, "operator", "project", "stale", template.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("stale qualification", e)
	}
}
func TestResourceCapacityUnpinnedEnvelopeCannotBeExceeded(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	installResourceEvidence(t, db, ctx, "node-a")
	if _, e := db.ExecContext(ctx, `UPDATE node_capacities SET disk_mib=4097`); e != nil {
		t.Fatal(e)
	}
	template := admissionTemplate(t, s, ctx, policy)
	if _, _, e := s.Create(ctx, "operator", "project", "over-unpinned", template.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("unpinned ceiling", e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE node_capacities SET disk_mib=4096; UPDATE nodes SET reported_generation=repeat('0',64)`); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.Create(ctx, "operator", "project", "wrong-generation", template.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("generation drift", e)
	}
}

func TestResourceCapacityFreshGrantDeniedHistoricalAckPreserved(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	pin := installResourceEvidence(t, db, ctx, "node-a")
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096, ResourcePolicySHA256: &pin}); e != nil {
		t.Fatal(e)
	}
	template := admissionTemplate(t, s, ctx, policy)
	cert := deliveryCert(t, db, ctx, "node-a")
	if _, _, e := s.Create(ctx, "operator", "project", "grant", template.ID); e != nil {
		t.Fatal(e)
	}
	c, e := s.NextCommand(ctx, cert)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s.signer, e = executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeStart(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_capacities SET resource_policy_sha256=repeat('0',64)`); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeStart(ctx, cert, c.OperationID, c.SHA256()); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("fresh grant ignored pin drift", e)
	}
	if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal("historical receipt denied", e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NULL AND compute_released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, c.MachineID).Scan(&held); e != nil || !held {
		t.Fatal("drift freed reservation", e)
	}
}
func TestResourceCapacityPublicationAdmissionAndCleanupAfterDrift(t *testing.T) {
	s, db, ctx, cert, snap, b := publicationFixture(t)
	p, _, e := s.CreatePublication(ctx, "operator", "project", snap.ID, "inflight", b)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextPublication(ctx, cert, b)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	pin := installResourceEvidence(t, db, ctx, "node-a")
	if e = s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096, ResourcePolicySHA256: &pin}); e != nil {
		t.Fatal(e)
	}
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Receipt: `q.receipt #- '{host_generation,resource_envelope}'`})

	if _, e = s.AuthorizePublication(ctx, cert, p.ID, c.SHA256(), executiongrant.SnapshotExportReadScope, b); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("fresh read ignored envelope loss", e)
	}
	result := PublicationResult{Command: *c, ManifestSHA256: strings.Repeat("e", 64)}
	v, _, e := s.CompletePublication(ctx, cert, result)
	if e != nil {
		t.Fatal("historical completion", e)
	}
	if _, e = s.AuthorizePublication(ctx, cert, p.ID, c.SHA256(), executiongrant.SnapshotExportReleaseScope, b); e != nil {
		t.Fatal("cleanup grant", e)
	}
	if _, _, e = s.CompletePublicationRelease(ctx, cert, hostruntime.ExportStatus{Version: 1, Command: *c, CommandSHA256: c.SHA256(), State: "released", Decision: &v.Decision}); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CreatePublication(ctx, "operator", "project", snap.ID, "new-staging", b); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("fresh staging admitted", e)
	}
	var n int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publication_reservations`).Scan(&n); e != nil || n != 1 {
		t.Fatal("new hold after drift", n, e)
	}
	var remote, staging bool
	if e = db.QueryRowContext(ctx, `SELECT remote_released_at IS NULL,staging_released_at IS NOT NULL FROM snapshot_publication_reservations WHERE publication_id=$1`, p.ID).Scan(&remote, &staging); e != nil || !remote || !staging {
		t.Fatal("cleanup accounting", e)
	}
}

func TestResourceCapacitySnapshotRestoreRestartAndDeletionBoundaries(t *testing.T) {
	s, db, ctx, cert, snap, p, backend := publicationRestoreFixture(t)
	var before int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_reservations`).Scan(&before); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE node_capacities SET resource_policy_sha256=repeat('0',64)`); e != nil {
		t.Fatal(e)
	}
	for name, run := range map[string]func() error{
		"snapshot": func() error {
			_, _, e := s.CreateSnapshot(ctx, "operator", "project", snap.SourceMachineID, "blocked-snapshot")
			return e
		},
		"restart": func() error {
			_, _, e := s.Start(ctx, "operator", "project", snap.SourceMachineID, "blocked-restart")
			return e
		},
		"local-restore": func() error {
			_, _, e := s.RestoreSnapshot(ctx, "operator", "project", snap.ID, "blocked-local-restore")
			return e
		},
		"publication-restore": func() error {
			_, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "blocked-publication-restore", backend)
			return e
		},
	} {
		t.Run(name, func(t *testing.T) {
			if e := run(); !errors.Is(e, ErrNoCapacity) {
				t.Fatal("missing required evidence", e)
			}
		})
	}
	var after int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_reservations`).Scan(&after); e != nil || before != after {
		t.Fatal("rejected work reserved resources", before, after, e)
	}
	deletion, _, e := s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "cleanup-after-drift")
	if e != nil {
		t.Fatal(e)
	}
	result := hostruntime.SnapshotResult{Version: 1, OperationID: deletion.OperationID, CommandSHA256: deletion.CommandSHA256, SnapshotID: snap.ID, State: "deleted", Manifest: snap.Manifest, ManifestSHA256: snap.ManifestSHA256}
	if _, _, e = s.CompleteSnapshot(ctx, cert, result); e != nil {
		t.Fatal("historical snapshot cleanup denied", e)
	}
}
