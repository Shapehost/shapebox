//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/qualificationtest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Evidence for M2-01/M2-03 scheduling: multi-node first-fit placement,
// eligibility filters, reservation accounting including checkpoint headroom,
// and concurrent admission against real PostgreSQL row locks.

type schedulingEnv struct {
	s        *Store
	db       *sql.DB
	ctx      context.Context
	policy   string
	manifest string
	template Template
}

// One slot of the default template: 1 vCPU, 256+512 MiB memory, 256+512 MiB disk.
const slotMiB = 768

func schedulingFixture(t *testing.T, projects ...string) schedulingEnv {
	t.Helper()
	s, db, ctx, policy := admissionFixture(t)
	var manifest string
	if e := db.QueryRowContext(ctx, `SELECT manifest::text FROM node_artifact_policies WHERE id=$1`, policy).Scan(&manifest); e != nil {
		t.Fatal(e)
	}
	for _, p := range projects {
		if _, e := db.ExecContext(ctx, `INSERT INTO projects(id,name) VALUES($1,$1)`, p); e != nil {
			t.Fatal(e)
		}
		if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'operator','operator')`, p); e != nil {
			t.Fatal(e)
		}
		if e := s.ConfigureQuota(ctx, "admin", p, Quota{Pool: "lab", Machines: 100, VCPUs: 1000, MemoryMiB: 1 << 20, DiskMiB: 1 << 20}); e != nil {
			t.Fatal(e)
		}
	}
	return schedulingEnv{s: s, db: db, ctx: ctx, policy: policy, manifest: manifest, template: admissionTemplate(t, s, ctx, policy)}
}

// fp is a two-hex-digit certificate fingerprint seed, unique per node.
func (f schedulingEnv) node(t *testing.T, id, fp string, slots int64) {
	t.Helper()
	addQualifiedNode(t, f.db, f.ctx, id, strings.Repeat(fp, 16), fp, f.manifest)
	f.capacity(t, id, slots)
}
func (f schedulingEnv) capacity(t *testing.T, id string, slots int64) {
	t.Helper()
	if e := f.s.ConfigureCapacity(f.ctx, "admin", id, Capacity{VCPUs: 64, MemoryMiB: slots * slotMiB, DiskMiB: slots * slotMiB}); e != nil {
		t.Fatal(id, e)
	}
}

// assertCapacityInvariant recomputes the admission accounting (machine,
// snapshot, publication, checkpoint and resume holds) from one snapshot and
// fails if any node or project is over its configured ceiling, or if any
// admission artefact is orphaned or duplicated.
func assertCapacityInvariant(t *testing.T, db *sql.DB, ctx context.Context) {
	t.Helper()
	tx, e := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	type ceiling struct {
		id                    string
		machines, cpu, mem, d int64
	}
	read := func(q string, withMachines bool) []ceiling {
		rows, e := tx.QueryContext(ctx, q)
		if e != nil {
			t.Fatal(e)
		}
		defer rows.Close()
		var out []ceiling
		for rows.Next() {
			var c ceiling
			dest := []any{&c.id, &c.cpu, &c.mem, &c.d}
			if withMachines {
				dest = append(dest, &c.machines)
			}
			if e := rows.Scan(dest...); e != nil {
				t.Fatal(e)
			}
			out = append(out, c)
		}
		if e := rows.Err(); e != nil {
			t.Fatal(e)
		}
		return out
	}
	for _, c := range read(`SELECT node_id,vcpus,memory_mib,disk_mib FROM node_capacities`, false) {
		u, e := usage(ctx, tx, "node_id", c.id)
		if e != nil {
			t.Fatal(e)
		}
		if u.VCPUs > c.cpu || u.MemoryMiB > c.mem || u.DiskMiB > c.d {
			t.Fatalf("node %s overcommitted: used=%+v capacity=%+v", c.id, u, c)
		}
	}
	for _, c := range read(`SELECT project_id,vcpus,memory_mib,disk_mib,machines FROM project_quotas`, true) {
		u, e := usage(ctx, tx, "project_id", c.id)
		if e != nil {
			t.Fatal(e)
		}
		if u.Machines > c.machines || u.VCPUs > c.cpu || u.MemoryMiB > c.mem || u.DiskMiB > c.d {
			t.Fatalf("project %s over quota: used=%+v quota=%+v", c.id, u, c)
		}
	}
	var orphaned int
	if e = tx.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM machines m WHERE NOT EXISTS(SELECT 1 FROM machine_reservations r WHERE r.machine_id=m.id AND r.node_id=m.node_id AND r.project_id=m.project_id))
		+(SELECT count(*) FROM operations o WHERE o.action='machine.create' AND NOT EXISTS(SELECT 1 FROM machines m WHERE m.operation_id=o.id))
		+(SELECT count(*) FROM operations o WHERE o.action='machine.create' AND (SELECT count(*) FROM outbox_events e WHERE e.operation_id=o.id AND e.event_type='operation.requested')<>1)
		+(SELECT count(*) FROM machine_incarnations i WHERE i.admission_result IS NULL AND NOT EXISTS(SELECT 1 FROM operations o WHERE o.id=i.operation_id AND o.action<>'machine.create'))`).Scan(&orphaned); e != nil {
		t.Fatal(e)
	}
	if orphaned != 0 {
		t.Fatal("admission rows orphaned or duplicated", orphaned)
	}
}

func placements(t *testing.T, db *sql.DB, ctx context.Context) map[string]int {
	t.Helper()
	rows, e := db.QueryContext(ctx, `SELECT node_id,count(*) FROM machine_reservations WHERE released_at IS NULL GROUP BY node_id`)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var n string
		var c int
		if e = rows.Scan(&n, &c); e != nil {
			t.Fatal(e)
		}
		out[n] = c
	}
	return out
}

// Placement is deterministic first-fit in node-id order among eligible nodes.
// It spills to the next node only when the earlier one cannot hold the
// complete reservation; there is no load spreading in this release.
func TestSchedulingFirstFitSpillsAcrossNodes(t *testing.T) {
	f := schedulingFixture(t)
	f.capacity(t, "node-a", 1)
	f.node(t, "node-b", "b1", 2)
	want := []string{"node-a", "node-b", "node-b"}
	for i, node := range want {
		m, _, e := f.s.Create(f.ctx, "operator", "project", fmt.Sprintf("spill-%d", i), f.template.ID)
		if e != nil || m.NodeID != node {
			t.Fatalf("create %d placed on %q want %q: %v", i, m.NodeID, node, e)
		}
	}
	if _, _, e := f.s.Create(f.ctx, "operator", "project", "spill-full", f.template.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("admitted beyond two-node capacity", e)
	}
	if got := placements(t, f.db, f.ctx); got["node-a"] != 1 || got["node-b"] != 2 {
		t.Fatal(got)
	}
	assertCapacityInvariant(t, f.db, f.ctx)
	assertAdmissionRows(t, f.db, f.ctx, 3)
}

// Ineligible nodes sort before the only eligible node and each has spare
// capacity; none may receive a reservation.
func TestSchedulingExcludesIneligibleNodes(t *testing.T) {
	f := schedulingFixture(t)
	if _, e := f.db.ExecContext(f.ctx, `INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES(repeat('9',32),'admin',repeat('9',32),'other',$1::jsonb,repeat('e',64))`, f.manifest); e != nil {
		t.Fatal(e)
	}
	breakers := map[string]string{
		"node-0-cordoned":         ``,
		"node-1-cert-expired":     `UPDATE nodes SET cert_not_after=clock_timestamp()-interval '1 second' WHERE id=$1`,
		"node-2-unqualified":      `UPDATE nodes SET qualification_valid_until=clock_timestamp()-interval '1 second' WHERE id=$1`,
		"node-3-revoked":          `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp() WHERE id=$1`,
		"node-4-stale-heartbeat":  `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '3 minutes' WHERE id=$1`,
		"node-5-other-pool":       `UPDATE nodes SET pool='other' WHERE id=$1`,
		"node-6-wrong-artifacts":  "requalify",
		"node-7-wrong-generation": `UPDATE nodes SET reported_generation=repeat('7',64) WHERE id=$1`,
		"node-8-future-heartbeat": `UPDATE nodes SET last_heartbeat_at=clock_timestamp()+interval '10 minutes' WHERE id=$1`,
	}
	i := 0
	for id, q := range breakers {
		f.node(t, id, fmt.Sprintf("c%d", i), 8)
		i++
		if q == "requalify" {
			requalify(t, f.ctx, f.db, id, qualificationtest.Requalification{Receipt: `jsonb_set(q.receipt,'{host_generation,artifacts,helper}',to_jsonb(repeat('0',64)))`})
		} else if q != "" {
			if _, e := f.db.ExecContext(f.ctx, q, id); e != nil {
				t.Fatal(id, e)
			}
		}

	}
	if e := f.s.ConfigureCapacity(f.ctx, "admin", "node-0-cordoned", Capacity{VCPUs: 64, MemoryMiB: 8 * slotMiB, DiskMiB: 8 * slotMiB, Maintenance: true}); e != nil {
		t.Fatal(e)
	}
	var otherReady string
	if e := f.db.QueryRowContext(f.ctx, `SELECT state FROM node_inventory WHERE id='node-5-other-pool'`).Scan(&otherReady); e != nil || otherReady != "Ready" {
		t.Fatal("other-pool node must be Ready in its own pool to prove the pool filter", otherReady, e)
	}
	f.capacity(t, "node-a", 2)
	for i := 0; i < 2; i++ {
		m, _, e := f.s.Create(f.ctx, "operator", "project", fmt.Sprintf("eligible-%d", i), f.template.ID)
		if e != nil || m.NodeID != "node-a" {
			t.Fatal(m.NodeID, e)
		}
	}
	if _, _, e := f.s.Create(f.ctx, "operator", "project", "eligible-full", f.template.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("ineligible spare capacity was used", e)
	}
	if got := placements(t, f.db, f.ctx); len(got) != 1 || got["node-a"] != 2 {
		t.Fatal(got)
	}
	assertCapacityInvariant(t, f.db, f.ctx)
}

// A pending checkpoint's disk hold is node and project disk usage. Creation
// must not consume the headroom reserved for checkpoint capture.
func TestSchedulingCountsCheckpointHeadroom(t *testing.T) {
	s, db, ctx, _, c, template := execStoreFixture(t)
	r, _, e := s.Suspend(ctx, "operator", execProject, c.MachineID, "headroom")
	if e != nil {
		t.Fatal(e)
	}
	var hold int64
	if e = db.QueryRowContext(ctx, `SELECT disk_mib FROM machine_checkpoint_reservations WHERE checkpoint_id=$1 AND released_at IS NULL`, r.ID).Scan(&hold); e != nil || hold != 3*(256+256+64) {
		t.Fatal("checkpoint hold", hold, e)
	}
	used := int64(slotMiB) + hold
	if e = s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: used + slotMiB - 1}); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Create(ctx, "operator", "project", "headroom-1", template.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("create consumed checkpoint headroom", e)
	}
	var manifest string
	if e = db.QueryRowContext(ctx, `SELECT manifest::text FROM node_artifact_policies WHERE id=$1`, template.Spec.ArtifactPolicyID).Scan(&manifest); e != nil {
		t.Fatal(e)
	}
	addQualifiedNode(t, db, ctx, "node-b", strings.Repeat("b", 32), "bb", manifest)
	if e = s.ConfigureCapacity(ctx, "admin", "node-b", Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: slotMiB}); e != nil {
		t.Fatal(e)
	}
	m, _, e := s.Create(ctx, "operator", "project", "headroom-1", template.ID)
	if e != nil || m.NodeID != "node-b" {
		t.Fatal("spill past checkpoint headroom", m.NodeID, e)
	}
	if e = s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: used + slotMiB}); e != nil {
		t.Fatal(e)
	}
	if m, _, e = s.Create(ctx, "operator", "project", "headroom-2", template.ID); e != nil || m.NodeID != "node-a" {
		t.Fatal("exact fit beside checkpoint hold", m.NodeID, e)
	}
	if e = s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: used + slotMiB - 1}); !errors.Is(e, ErrConflict) {
		t.Fatal("capacity lowered beneath checkpoint hold", e)
	}
	assertCapacityInvariant(t, db, ctx)
}

// The identity lock every node RPC takes (enrollment.lockIdentity:
// SELECT id FROM nodes WHERE id=$1 FOR UPDATE) is held for the whole RPC
// transaction. Admission previously used SKIP LOCKED on that row and reported
// no_capacity whenever a poll or heartbeat overlapped, even with free capacity.
func TestSchedulingNodeRPCLockDoesNotFakeNoCapacity(t *testing.T) {
	f := schedulingFixture(t)
	tx, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	var locked string
	if e = tx.QueryRowContext(f.ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, "node-a").Scan(&locked); e != nil {
		t.Fatal(e)
	}
	type outcome struct {
		m Machine
		e error
	}
	done := make(chan outcome, 1)
	go func() {
		m, _, e := f.s.Create(f.ctx, "operator", "project", "rpc-overlap", f.template.ID)
		done <- outcome{m, e}
	}()
	select {
	case got := <-done:
		t.Fatal("admission did not wait out an in-flight node RPC", got.m.NodeID, got.e)
	case <-time.After(150 * time.Millisecond):
	}
	if e = tx.Rollback(); e != nil {
		t.Fatal(e)
	}
	got := <-done
	if got.e != nil || got.m.NodeID != "node-a" {
		t.Fatal(got.m.NodeID, got.e)
	}
	assertAdmissionRows(t, f.db, f.ctx, 1)
}

// Contention is bounded: a node lock that is never released yields the
// caller's context error, or no_capacity once the retry budget is spent, and
// never a partial admission.
func TestSchedulingContendedPlacementIsBounded(t *testing.T) {
	f := schedulingFixture(t)
	tx, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	var locked string
	if e = tx.QueryRowContext(f.ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, "node-a").Scan(&locked); e != nil {
		t.Fatal(e)
	}
	short, cancel := context.WithTimeout(f.ctx, 300*time.Millisecond)
	defer cancel()
	started := time.Now()
	if _, _, e = f.s.Create(short, "operator", "project", "bounded", f.template.ID); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal("canceled contended admission", e)
	}
	if time.Since(started) > 2*time.Second {
		t.Fatal("cancellation not bounded", time.Since(started))
	}
	previous := createPlacementBudget
	createPlacementBudget = 250 * time.Millisecond
	defer func() { createPlacementBudget = previous }()
	if _, _, e = f.s.Create(f.ctx, "operator", "project", "bounded", f.template.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("exhausted contended admission", e)
	}
	assertAdmissionRows(t, f.db, f.ctx, 0)
}

// 64 creates across four projects race for six slots on two nodes while both
// node agents poll continuously (taking their identity locks). Exactly the
// available capacity is admitted, quotas hold, losers receive deterministic
// errors and no node is overcommitted.
func TestSchedulingParallelCreatesRaceForLastCapacity(t *testing.T) {
	const goroutines, rounds = 64, 3
	for round := 0; round < rounds; round++ {
		t.Run(fmt.Sprint(round), func(t *testing.T) {
			projects := []string{"race-0", "race-1", "race-2", "race-3"}
			f := schedulingFixture(t, projects...)
			// race-0 may own at most one machine; the remaining slots are contended.
			if e := f.s.ConfigureQuota(f.ctx, "admin", "race-0", Quota{Pool: "lab", Machines: 1, VCPUs: 1000, MemoryMiB: 1 << 20, DiskMiB: 1 << 20}); e != nil {
				t.Fatal(e)
			}
			f.capacity(t, "node-a", 3)
			f.node(t, "node-b", "b1", 3)
			f.node(t, "node-c-cordoned", "c1", 8)
			if e := f.s.ConfigureCapacity(f.ctx, "admin", "node-c-cordoned", Capacity{VCPUs: 64, MemoryMiB: 8 * slotMiB, DiskMiB: 8 * slotMiB, Maintenance: true}); e != nil {
				t.Fatal(e)
			}
			certs := []*x509.Certificate{deliveryCert(t, f.db, f.ctx, "node-a"), deliveryCert(t, f.db, f.ctx, "node-b")}
			stop := make(chan struct{})
			var agents sync.WaitGroup
			polls := make([]int, len(certs))
			for i, cert := range certs {
				agents.Add(1)
				go func(i int, cert *x509.Certificate) {
					defer agents.Done()
					for {
						select {
						case <-stop:
							return
						default:
						}
						if _, e := f.s.NextCommand(f.ctx, cert); e != nil {
							t.Error("agent poll", e)
							return
						}
						polls[i]++
					}
				}(i, cert)
			}
			type outcome struct {
				project string
				m       Machine
				e       error
			}
			results := make(chan outcome, goroutines)
			gate := make(chan struct{})
			var wg sync.WaitGroup
			for i := 0; i < goroutines; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-gate
					p := projects[i%len(projects)]
					m, _, e := f.s.Create(f.ctx, "operator", p, fmt.Sprintf("race-%02d", i), f.template.ID)
					results <- outcome{p, m, e}
				}(i)
			}
			started := time.Now()
			close(gate)
			wg.Wait()
			elapsed := time.Since(started)
			close(stop)
			agents.Wait()
			close(results)
			admitted := map[string]int{}
			losers := map[string]int{}
			for r := range results {
				switch {
				case r.e == nil:
					admitted[r.project]++
					if r.m.NodeID != "node-a" && r.m.NodeID != "node-b" {
						t.Fatal("placed on ineligible node", r.m.NodeID)
					}
				case errors.Is(r.e, ErrNoCapacity):
					losers["no_capacity"]++
				case errors.Is(r.e, ErrQuotaExceeded) && r.project == "race-0":
					losers["quota_exceeded"]++
				default:
					t.Fatal("non-deterministic loser error", r.project, r.e)
				}
			}
			total := 0
			for _, n := range admitted {
				total += n
			}
			if total != 6 || admitted["race-0"] > 1 {
				t.Fatalf("admitted=%v total=%d want exactly 6 with race-0<=1", admitted, total)
			}
			if got := placements(t, f.db, f.ctx); got["node-a"] != 3 || got["node-b"] != 3 || len(got) != 2 {
				t.Fatal("placement", got)
			}
			assertCapacityInvariant(t, f.db, f.ctx)
			assertAdmissionRows(t, f.db, f.ctx, 6)
			t.Logf("round %d: %d creates in %v, admitted=%v losers=%v agent polls=%v", round, goroutines, elapsed.Round(time.Millisecond), admitted, losers, polls)
		})
	}
}

// Exactly as many creates as slots, each from a distinct project so project
// quota locks do not serialize them, while both node agents poll. Every
// create must be admitted: a contended node is not an exhausted node.
func TestSchedulingParallelCreatesFillExactCapacity(t *testing.T) {
	const rounds, perNode = 4, 4
	for round := 0; round < rounds; round++ {
		t.Run(fmt.Sprint(round), func(t *testing.T) {
			var projects []string
			for i := 0; i < 2*perNode; i++ {
				projects = append(projects, fmt.Sprintf("exact-%d", i))
			}
			f := schedulingFixture(t, projects...)
			f.capacity(t, "node-a", perNode)
			f.node(t, "node-b", "b1", perNode)
			certs := []*x509.Certificate{deliveryCert(t, f.db, f.ctx, "node-a"), deliveryCert(t, f.db, f.ctx, "node-b")}
			stop := make(chan struct{})
			var agents sync.WaitGroup
			for _, cert := range certs {
				agents.Add(1)
				go func(cert *x509.Certificate) {
					defer agents.Done()
					for {
						select {
						case <-stop:
							return
						default:
						}
						if _, e := f.s.NextCommand(f.ctx, cert); e != nil {
							t.Error("agent poll", e)
							return
						}
					}
				}(cert)
			}
			errs := make(chan error, len(projects))
			gate := make(chan struct{})
			var wg sync.WaitGroup
			for _, p := range projects {
				wg.Add(1)
				go func(p string) {
					defer wg.Done()
					<-gate
					_, _, e := f.s.Create(f.ctx, "operator", p, "exact", f.template.ID)
					errs <- e
				}(p)
			}
			close(gate)
			wg.Wait()
			close(stop)
			agents.Wait()
			close(errs)
			rejected := 0
			for e := range errs {
				if e != nil {
					rejected++
					t.Log("rejected:", e)
				}
			}
			if rejected != 0 {
				t.Fatalf("%d of %d creates rejected with free capacity", rejected, len(projects))
			}
			if got := placements(t, f.db, f.ctx); got["node-a"] != perNode || got["node-b"] != perNode {
				t.Fatal(got)
			}
			if _, _, e := f.s.Create(f.ctx, "operator", projects[0], "exact-overflow", f.template.ID); !errors.Is(e, ErrNoCapacity) {
				t.Fatal("admitted past exact capacity", e)
			}
			assertCapacityInvariant(t, f.db, f.ctx)
			assertAdmissionRows(t, f.db, f.ctx, 2*perNode)
		})
	}
}

// Deletion releases a reservation only in the transaction that records the
// host's exact delete receipt. A create racing that completion either sees the
// hold (no_capacity, nothing persisted) or the release (admitted); a retry
// with the same key after a loss is a fresh, exact admission.
func TestSchedulingCreateRacesDeleteCompletion(t *testing.T) {
	for iteration := 0; iteration < 4; iteration++ {
		t.Run(fmt.Sprint(iteration), func(t *testing.T) {
			s, db, ctx, cert, c, prior := deletionFixture(t)
			if e := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: slotMiB}); e != nil {
				t.Fatal(e)
			}
			template, _, e := s.RegisterTemplate(ctx, "admin", strings.Repeat("1", 32), TemplateSpec{Name: "persistent", Pool: "lab", ArtifactPolicyID: c.Template.ArtifactPolicyID, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512})
			if e != nil {
				t.Fatal(e)
			}
			if _, _, e = s.Create(ctx, "operator", "project", "after-delete", template.ID); !errors.Is(e, ErrNoCapacity) {
				t.Fatal("stopped machine disk not held", e)
			}
			d, _, e := s.Delete(ctx, "operator", "project", c.MachineID, "delete")
			if e != nil {
				t.Fatal(e)
			}
			if _, _, e = s.Create(ctx, "operator", "project", "after-delete", template.ID); !errors.Is(e, ErrNoCapacity) {
				t.Fatal("delete request released capacity before receipt", e)
			}
			if _, e = s.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256()); e != nil {
				t.Fatal(e)
			}
			gate := make(chan struct{})
			var wg sync.WaitGroup
			var createErr, deleteErr error
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-gate
				// Stagger so both commit orders are exercised across iterations.
				time.Sleep([]time.Duration{0, 10, 25, 60}[iteration] * time.Millisecond)
				_, _, createErr = s.Create(ctx, "operator", "project", "after-delete", template.ID)
			}()
			go func() {
				defer wg.Done()
				<-gate
				_, _, deleteErr = s.CompleteDelete(ctx, cert, deleteReceipt(c, d, prior))
			}()
			close(gate)
			wg.Wait()
			if deleteErr != nil {
				t.Fatal(deleteErr)
			}
			if createErr != nil && !errors.Is(createErr, ErrNoCapacity) {
				t.Fatal(createErr)
			}
			assertCapacityInvariant(t, db, ctx)
			m, replayed, e := s.Create(ctx, "operator", "project", "after-delete", template.ID)
			if e != nil || replayed != (createErr == nil) || m.NodeID != "node-a" {
				t.Fatal("post-release admission", replayed, createErr, e)
			}
			var live int
			if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_reservations WHERE released_at IS NULL`).Scan(&live); e != nil || live != 1 {
				t.Fatal("live reservations", live, e)
			}
			t.Logf("iteration %d: racing create admitted=%v", iteration, createErr == nil)
		})
	}
}

// Checkpoint admission and machine admission serialize on node_capacities.
// The node has room for the checkpoint hold or one more machine, not both.
func TestSchedulingCreateRacesCheckpointReservation(t *testing.T) {
	wins := map[string]int{}
	for iteration := 0; iteration < 6; iteration++ {
		t.Run(fmt.Sprint(iteration), func(t *testing.T) {
			s, db, ctx, _, c, template := execStoreFixture(t)
			hold := 3 * (c.Template.MemoryMiB + c.Template.DiskMiB + 64)
			if e := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: slotMiB + hold}); e != nil {
				t.Fatal(e)
			}
			gate := make(chan struct{})
			var wg sync.WaitGroup
			var createErr, suspendErr error
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-gate
				_, _, createErr = s.Create(ctx, "operator", "project", "versus-checkpoint", template.ID)
			}()
			go func() {
				defer wg.Done()
				<-gate
				_, _, suspendErr = s.Suspend(ctx, "operator", execProject, c.MachineID, "versus-create")
			}()
			close(gate)
			wg.Wait()
			if (createErr == nil) == (suspendErr == nil) {
				t.Fatal("exactly one of create/checkpoint must win", createErr, suspendErr)
			}
			for _, e := range []error{createErr, suspendErr} {
				if e != nil && !errors.Is(e, ErrNoCapacity) {
					t.Fatal("loser error", e)
				}
			}
			if createErr == nil {
				wins["create"]++
			} else {
				wins["checkpoint"]++
			}
			assertCapacityInvariant(t, db, ctx)
		})
	}
	t.Logf("winners over iterations: %v", wins)
}
