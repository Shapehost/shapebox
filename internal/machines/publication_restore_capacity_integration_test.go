//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
)

// SNP-19 evidence: publication restore placement locks node rows with
// SKIP LOCKED. A node skipped only because another transaction holds its row
// lock (every node RPC, every concurrent admission) must not be reported as
// no_capacity; a node that is really full, already importing or ineligible
// must still be refused promptly.

type restoreOutcome struct {
	m Machine
	e error
}

// holdRow opens a transaction on its own connection that holds q's row lock
// until the returned transaction ends.
func holdRow(t *testing.T, db *sql.DB, ctx context.Context, q, id string) *sql.Tx {
	t.Helper()
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { tx.Rollback() })
	var locked string
	if e = tx.QueryRowContext(ctx, q, id).Scan(&locked); e != nil {
		t.Fatal(e)
	}
	return tx
}

// pollAgent repeatedly runs the node agent's command poll, which holds the
// node identity lock for its whole transaction.
func pollAgent(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, stop <-chan struct{}, wg *sync.WaitGroup, polls *int) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, e := s.NextCommand(ctx, cert); e != nil {
				t.Error("agent poll", e)
				return
			}
			*polls++
		}
	}()
}

func restoreRows(t *testing.T, db *sql.DB, ctx context.Context) (operations, references int) {
	t.Helper()
	if e := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM operations WHERE action='machine.restore.publication'),(SELECT count(*) FROM publication_restore_references WHERE released_at IS NULL)`).Scan(&operations, &references); e != nil {
		t.Fatal(e)
	}
	return
}

func nodeUsage(t *testing.T, db *sql.DB, ctx context.Context, node string) Quota {
	t.Helper()
	tx, e := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	u, e := usage(ctx, tx, "node_id", node)
	if e != nil {
		t.Fatal(e)
	}
	return u
}

func addRestoreTarget(t *testing.T, s *Store, db *sql.DB, ctx context.Context, snap Snapshot, node, fp string) *x509.Certificate {
	t.Helper()
	var artifacts []byte
	if e := db.QueryRowContext(ctx, `SELECT manifest FROM node_artifact_policies WHERE id=$1`, snap.Command.ArtifactPolicyID).Scan(&artifacts); e != nil {
		t.Fatal(e)
	}
	addQualifiedNode(t, db, ctx, node, strings.Repeat(fp, 16), fp, string(artifacts))
	if e := s.ConfigureCapacity(ctx, "admin", node, Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); e != nil {
		t.Fatal(e)
	}
	return deliveryCert(t, db, ctx, node)
}

// A lock on the target node row (the SKIP LOCKED row) used to refuse the
// restore at once. It now waits out the lock and admits on that node. A lock
// on the capacity row is waited for (FOR UPDATE, after the node row), so the
// lock order nodes -> node_capacities is unchanged.
func TestPublicationRestoreNodeLockDoesNotFakeNoCapacity(t *testing.T) {
	for _, kind := range []string{"identity", "capacity"} {
		t.Run(kind, func(t *testing.T) {
			s, db, ctx, _, _, p, backend := publicationRestoreFixture(t)
			q := `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`
			if kind == "capacity" {
				q = `SELECT node_id FROM node_capacities WHERE node_id=$1 FOR UPDATE`
			}
			tx := holdRow(t, db, ctx, q, "node-a")
			done := make(chan restoreOutcome, 1)
			go func() {
				m, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "rpc-overlap", backend)
				done <- restoreOutcome{m, e}
			}()
			select {
			case got := <-done:
				t.Fatal("restore did not wait out the held lock", got.m.NodeID, got.e)
			case <-time.After(200 * time.Millisecond):
			}
			if e := tx.Rollback(); e != nil {
				t.Fatal(e)
			}
			got := <-done
			if got.e != nil || got.m.NodeID != "node-a" {
				t.Fatal("restore after lock release", got.m.NodeID, got.e)
			}
			if ops, refs := restoreRows(t, db, ctx); ops != 1 || refs != 1 {
				t.Fatal("restore rows", ops, refs)
			}
			if again, replay, e := s.RestorePublication(ctx, "operator", "project", p.ID, "rpc-overlap", backend); e != nil || !replay || again.ID != got.m.ID {
				t.Fatal("replay after contended admission", again.ID, replay, e)
			}
		})
	}
}

// restoreNetworkFixture makes the publication's template network-qualified
// (restricted_ipv4_egress) and sets node-a's accepted network proof.
func restoreNetworkFixture(t *testing.T, db *sql.DB, ctx context.Context, snap Snapshot, proof *hostruntime.NetworkEvidence) {
	t.Helper()
	if _, e := db.ExecContext(ctx, `UPDATE machine_templates SET network_mode='restricted_ipv4_egress' WHERE id=$1`, snap.TemplateID); e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(proof)
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Receipt: `jsonb_set(q.receipt,'{evidence,network}',$2::jsonb)`, Args: []any{string(raw)}})
}

// A network-qualified restore on a node with a full network proof whose row
// is locked waits the lock out and is admitted: the unlocked hint applies the
// network rule no more strictly than the locked path (#662 review).
func TestPublicationRestoreNetworkQualifiedNodeLockIsWaitedOut(t *testing.T) {
	s, db, ctx, _, snap, p, backend := publicationRestoreFixture(t)
	restoreNetworkFixture(t, db, ctx, snap, fullNetworkProof())
	tx := holdRow(t, db, ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, "node-a")
	done := make(chan restoreOutcome, 1)
	go func() {
		m, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "network", backend)
		done <- restoreOutcome{m, e}
	}()
	select {
	case got := <-done:
		t.Fatal("network-qualified restore did not wait out the held lock", got.m.NodeID, got.e)
	case <-time.After(200 * time.Millisecond):
	}
	if e := tx.Rollback(); e != nil {
		t.Fatal(e)
	}
	got := <-done
	if got.e != nil || got.m.NodeID != "node-a" {
		t.Fatal("network-qualified restore after lock release", got.m.NodeID, got.e)
	}
	var mode string
	if e := db.QueryRowContext(ctx, `SELECT payload->'template'->>'network_mode' FROM outbox_events WHERE operation_id=$1`, got.m.OperationID).Scan(&mode); e != nil || mode != "restricted_ipv4_egress" {
		t.Fatal("restore command network mode", mode, e)
	}
}

// Every skipped node is re-checked, not only the first: node-a is locked and
// genuinely full, node-b is locked and free. The restore must wait for node-b
// instead of refusing on node-a's exhaustion (#662 review).
func TestPublicationRestoreRechecksEverySkippedNode(t *testing.T) {
	s, db, ctx, _, snap, p, backend := publicationRestoreFixture(t)
	addRestoreTarget(t, s, db, ctx, snap, "node-b", "b1")
	u := nodeUsage(t, db, ctx, "node-a")
	if _, e := db.ExecContext(ctx, `UPDATE node_capacities SET memory_mib=$1 WHERE node_id='node-a'`, u.MemoryMiB+767); e != nil {
		t.Fatal(e)
	}
	a := holdRow(t, db, ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, "node-a")
	b := holdRow(t, db, ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, "node-b")
	done := make(chan restoreOutcome, 1)
	go func() {
		m, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "second-node", backend)
		done <- restoreOutcome{m, e}
	}()
	select {
	case got := <-done:
		t.Fatal("restore refused although a later skipped node fits", got.m.NodeID, got.e)
	case <-time.After(200 * time.Millisecond):
	}
	if e := b.Rollback(); e != nil {
		t.Fatal(e)
	}
	got := <-done
	if got.e != nil || got.m.NodeID != "node-b" {
		t.Fatal("restore after node-b release", got.m.NodeID, got.e)
	}
	a.Rollback()
	assertCapacityInvariant(t, db, ctx)
}

// A node lock that is never released yields the caller's context error, or
// no_capacity once the retry budget is spent, and never a partial admission.
func TestPublicationRestoreContendedPlacementIsBounded(t *testing.T) {
	s, db, ctx, _, _, p, backend := publicationRestoreFixture(t)
	holdRow(t, db, ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, "node-a")
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	started := time.Now()
	if _, _, e := s.RestorePublication(short, "operator", "project", p.ID, "bounded", backend); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal("canceled contended restore", e)
	}
	if time.Since(started) > 2*time.Second {
		t.Fatal("cancellation not bounded", time.Since(started))
	}
	previous := restorePlacementBudget
	restorePlacementBudget = 250 * time.Millisecond
	defer func() { restorePlacementBudget = previous }()
	started = time.Now()
	if _, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "bounded", backend); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("exhausted contended restore", e)
	}
	if elapsed := time.Since(started); elapsed < 250*time.Millisecond || elapsed > 2*time.Second {
		t.Fatal("budget not honoured", elapsed)
	}
	if ops, refs := restoreRows(t, db, ctx); ops != 0 || refs != 0 {
		t.Fatal("partial restore", ops, refs)
	}
}

// A real no_capacity is refused promptly even while the node row is locked:
// the latest-committed hint must not retry for a node that is full, already
// importing, or ineligible. The budget is raised so a wrong retry is visible
// as a slow refusal.
func TestPublicationRestoreGenuineNoCapacityIsNotRetried(t *testing.T) {
	previous := restorePlacementBudget
	restorePlacementBudget = 30 * time.Second
	defer func() { restorePlacementBudget = previous }()
	for _, kind := range []string{"stage-disk", "memory", "import", "not-ready", "artifacts", "maintenance", "network", "resource-pin"} {
		for _, locked := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/locked=%v", kind, locked), func(t *testing.T) {
				s, db, ctx, _, snap, p, backend := publicationRestoreFixture(t)
				var q string
				switch kind {
				case "network":
					// A network-qualified template on a node whose network
					// proof is incomplete (#662 review: the hint must apply
					// the network rule, not only the locked path).
					proof := fullNetworkProof()
					proof.MetadataDenied = false
					restoreNetworkFixture(t, db, ctx, snap, proof)
				case "resource-pin":
					// A pinned resource policy without a qualified envelope
					// fails qualifiedRuntimeProfile.
					q = `UPDATE node_capacities SET resource_policy_sha256=repeat('c',64) WHERE node_id='node-a'`
				case "stage-disk":
					// The machine disk fits; the 40 MiB staging hold does not.
					u := nodeUsage(t, db, ctx, "node-a")
					q = fmt.Sprintf(`UPDATE node_capacities SET disk_mib=%d WHERE node_id='node-a'`, u.DiskMiB+768+PublicationStagingMiB-1)
				case "memory":
					u := nodeUsage(t, db, ctx, "node-a")
					q = fmt.Sprintf(`UPDATE node_capacities SET memory_mib=%d WHERE node_id='node-a'`, u.MemoryMiB+767)
				case "import":
					// One unreleased import per node: a committed restore fills it.
					if _, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "first", backend); e != nil {
						t.Fatal(e)
					}
				case "not-ready":
					q = `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '3 minutes' WHERE id='node-a'`
				case "artifacts":
					requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Receipt: `jsonb_set(q.receipt,'{host_generation,artifacts,initrd}',to_jsonb(repeat('8',64)))`})
				case "maintenance":
					q = `UPDATE node_capacities SET maintenance=true WHERE node_id='node-a'`
				}
				if q != "" {
					if _, e := db.ExecContext(ctx, q); e != nil {
						t.Fatal(e)
					}
				}
				opsBefore, refsBefore := restoreRows(t, db, ctx)
				if locked {
					holdRow(t, db, ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, "node-a")
				}
				started := time.Now()
				if _, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "refused", backend); !errors.Is(e, ErrNoCapacity) {
					t.Fatal("genuine no_capacity", e)
				}
				if elapsed := time.Since(started); elapsed > 2*time.Second {
					t.Fatal("genuine no_capacity was retried", elapsed)
				}
				if ops, refs := restoreRows(t, db, ctx); ops != opsBefore || refs != refsBefore {
					t.Fatal("refused restore left rows", ops, refs)
				}
			})
		}
	}
}

// Eight restores of one publication race for the single import slot of the
// only target node while its agent polls continuously. Exactly one wins; the
// losers get no_capacity (not a lock error, not a second import).
func TestPublicationRestoreRaceForLastImportSlot(t *testing.T) {
	const restores, rounds = 8, 3
	for round := 0; round < rounds; round++ {
		t.Run(fmt.Sprint(round), func(t *testing.T) {
			s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
			stop := make(chan struct{})
			var agents sync.WaitGroup
			var polls int
			pollAgent(t, s, ctx, cert, stop, &agents, &polls)
			results := make(chan restoreOutcome, restores)
			gate := make(chan struct{})
			var wg sync.WaitGroup
			for i := 0; i < restores; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-gate
					m, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, fmt.Sprintf("race-%d", i), backend)
					results <- restoreOutcome{m, e}
				}(i)
			}
			close(gate)
			wg.Wait()
			close(stop)
			agents.Wait()
			close(results)
			won, lost := 0, 0
			for r := range results {
				switch {
				case r.e == nil && r.m.NodeID == "node-a":
					won++
				case errors.Is(r.e, ErrNoCapacity):
					lost++
				default:
					t.Fatal("unexpected outcome", r.m.NodeID, r.e)
				}
			}
			if won != 1 || lost != restores-1 {
				t.Fatalf("won=%d lost=%d want exactly one winner", won, lost)
			}
			if ops, refs := restoreRows(t, db, ctx); ops != 1 || refs != 1 {
				t.Fatal("restore rows", ops, refs)
			}
			assertCapacityInvariant(t, db, ctx)
			t.Logf("round %d: agent polls=%d", round, polls)
		})
	}
}

// A restore and a create from another project race for the last memory slot
// of the only node while its agent polls (#323 already retries the create). Neither transaction serializes on
// the other's project quota, so the loser meets the winner's node lock:
// exactly one is admitted and the other gets no_capacity.
func TestPublicationRestoreRacesCreateForLastSlot(t *testing.T) {
	const rounds = 4
	for round := 0; round < rounds; round++ {
		t.Run(fmt.Sprint(round), func(t *testing.T) {
			s, db, ctx, cert, snap, p, backend := publicationRestoreFixture(t)
			if e := s.ConfigureQuota(ctx, "admin", "foreign-project", Quota{Pool: "lab", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); e != nil {
				t.Fatal(e)
			}
			u := nodeUsage(t, db, ctx, "node-a")
			if _, e := db.ExecContext(ctx, `UPDATE node_capacities SET memory_mib=$1,disk_mib=$2 WHERE node_id='node-a'`, u.MemoryMiB+768, u.DiskMiB+2*768+PublicationStagingMiB); e != nil {
				t.Fatal(e)
			}
			stop := make(chan struct{})
			var agents sync.WaitGroup
			var polls int
			pollAgent(t, s, ctx, cert, stop, &agents, &polls)
			gate := make(chan struct{})
			restored, created := make(chan restoreOutcome, 1), make(chan restoreOutcome, 1)
			go func() {
				<-gate
				m, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "last-slot", backend)
				restored <- restoreOutcome{m, e}
			}()
			go func() {
				<-gate
				if round%2 == 1 {
					// Odd rounds give the restore (the longer transaction) a
					// head start so both winner orders are exercised.
					time.Sleep(time.Duration(round) * 10 * time.Millisecond)
				}
				m, _, e := s.Create(ctx, "foreign", "foreign-project", "last-slot", snap.TemplateID)
				created <- restoreOutcome{m, e}
			}()
			close(gate)
			r, c := <-restored, <-created
			close(stop)
			agents.Wait()
			winners := 0
			for _, o := range []restoreOutcome{r, c} {
				switch {
				case o.e == nil && o.m.NodeID == "node-a":
					winners++
				case errors.Is(o.e, ErrNoCapacity):
				default:
					t.Fatal("unexpected outcome", o.m.NodeID, o.e)
				}
			}
			if winners != 1 {
				t.Fatalf("restore=%v create=%v want exactly one winner", r.e, c.e)
			}
			ops, refs := restoreRows(t, db, ctx)
			if (r.e == nil) != (ops == 1 && refs == 1) || ops > 1 || refs > 1 {
				t.Fatal("restore rows disagree with outcome", r.e, ops, refs)
			}
			assertCapacityInvariant(t, db, ctx)
			t.Logf("round %d: restore=%v create=%v agent polls=%d", round, r.e, c.e, polls)
		})
	}
}

// Two restores for two free import slots (one per node) while both agents
// poll: a contended node is not an exhausted node, so both are admitted.
func TestPublicationRestoreFillsEveryNodeUnderContention(t *testing.T) {
	const rounds = 4
	for round := 0; round < rounds; round++ {
		t.Run(fmt.Sprint(round), func(t *testing.T) {
			s, db, ctx, cert, snap, p, backend := publicationRestoreFixture(t)
			certB := addRestoreTarget(t, s, db, ctx, snap, "node-b", "b1")
			stop := make(chan struct{})
			var agents sync.WaitGroup
			var pollsA, pollsB int
			pollAgent(t, s, ctx, cert, stop, &agents, &pollsA)
			pollAgent(t, s, ctx, certB, stop, &agents, &pollsB)
			results := make(chan restoreOutcome, 2)
			gate := make(chan struct{})
			var wg sync.WaitGroup
			for i := 0; i < 2; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-gate
					m, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, fmt.Sprintf("fill-%d", i), backend)
					results <- restoreOutcome{m, e}
				}(i)
			}
			close(gate)
			wg.Wait()
			close(stop)
			agents.Wait()
			close(results)
			nodes := map[string]bool{}
			for r := range results {
				if r.e != nil {
					t.Fatal("free import slot refused", r.e)
				}
				nodes[r.m.NodeID] = true
			}
			if !nodes["node-a"] || !nodes["node-b"] {
				t.Fatal("placement", nodes)
			}
			if ops, refs := restoreRows(t, db, ctx); ops != 2 || refs != 2 {
				t.Fatal("restore rows", ops, refs)
			}
			assertCapacityInvariant(t, db, ctx)
			t.Logf("round %d: agent polls a=%d b=%d", round, pollsA, pollsB)
		})
	}
}
