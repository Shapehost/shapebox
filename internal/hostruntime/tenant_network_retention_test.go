package hostruntime

import (
	"fmt"
	"testing"
	"time"
)

func tenantCandidate(i int, owner string, created, stopped time.Time) tenantNetworkCandidate {
	return tenantNetworkCandidate{ID: fmt.Sprintf("%032d", i), Owner: owner, CreatedAt: created, TerminalAt: stopped}
}

// The keep rules (design §4): the node's 16 newest and each owner's 2 newest
// released allocations stay, as does every allocation stopped within 24
// hours; midpoints are resumed first and ignore the keep rules; at most 64
// victims, oldest stop first.
func TestTenantNetworkVictimsKeepRules(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	old := now.Add(-72 * time.Hour)
	var c []tenantNetworkCandidate
	// 20 allocations of owner A, oldest first, all stopped long ago.
	for i := 0; i < 20; i++ {
		c = append(c, tenantCandidate(i, "A", old.Add(time.Duration(i)*time.Minute), old.Add(time.Duration(i)*time.Minute+time.Hour)))
	}
	// Owner B: one old allocation, its only one (B's newest: kept).
	c = append(c, tenantCandidate(100, "B", old.Add(-time.Hour), old))
	// A recent stop among the old ones.
	c[1].TerminalAt = now.Add(-time.Hour)
	// A kept reason.
	c[2].Kept = tenantKeptNoTerminal
	// A midpoint that is the node's newest allocation.
	c = append(c, tenantNetworkCandidate{ID: fmt.Sprintf("%032d", 200), Owner: "A", CreatedAt: now, Midpoint: true})
	victims, kept := tenantNetworkVictims(c, now, tenantNetworkBatch)
	want := []string{fmt.Sprintf("%032d", 200), fmt.Sprintf("%032d", 0), fmt.Sprintf("%032d", 3)}
	if fmt.Sprint(victims) != fmt.Sprint(want) {
		t.Fatalf("victims %v, want %v", victims, want)
	}
	// 21 complete sets: 16 node-newest + B's own; 1 recent; 1 no_terminal.
	if kept[tenantKeptNewest] != 17 || kept[tenantKeptRecent] != 1 || kept[tenantKeptNoTerminal] != 1 || kept[tenantKeptBatch] != 0 {
		t.Fatalf("kept %v", kept)
	}
	// The batch bound: midpoints first, then the oldest stops.
	victims, kept = tenantNetworkVictims(c, now, 2)
	if fmt.Sprint(victims) != fmt.Sprint(want[:2]) || kept[tenantKeptBatch] != 1 {
		t.Fatalf("bounded victims %v kept %v", victims, kept)
	}
	// Ties order by ID; a zero stop time is never old enough.
	c = []tenantNetworkCandidate{}
	for i := 0; i < 20; i++ {
		c = append(c, tenantCandidate(i, fmt.Sprint(i%5), old, old))
	}
	c[0].TerminalAt = time.Time{}
	victims, _ = tenantNetworkVictims(c, now, tenantNetworkBatch)
	if len(victims) != 3 || victims[0] != fmt.Sprintf("%032d", 1) {
		t.Fatalf("tie victims %v", victims)
	}
	// The 24-hour floor at its boundary: a stop exactly 24 hours old is old
	// enough; one a nanosecond younger, or 13 hours old, is kept (recent).
	c = []tenantNetworkCandidate{}
	for i := 0; i < tenantNetworkRetainNode; i++ {
		c = append(c, tenantCandidate(300+i, "A", now.Add(-time.Duration(i)*time.Minute), old))
	}
	c = append(c,
		tenantCandidate(400, "A", old, now.Add(-tenantNetworkMinAge)),
		tenantCandidate(401, "A", old.Add(-time.Minute), now.Add(-tenantNetworkMinAge+time.Nanosecond)),
		tenantCandidate(402, "A", old.Add(-2*time.Minute), now.Add(-13*time.Hour)))
	victims, kept = tenantNetworkVictims(c, now, tenantNetworkBatch)
	if fmt.Sprint(victims) != fmt.Sprint([]string{fmt.Sprintf("%032d", 400)}) || kept[tenantKeptRecent] != 2 || kept[tenantKeptNewest] != tenantNetworkRetainNode {
		t.Fatalf("floor victims %v kept %v", victims, kept)
	}
}

// The design's long run (§7.5): 3,000 restricted launches across 10 owners
// alongside 1,250 renewals (14.5 minutes apart). With retention the pool
// peaks well under its 1,024 cap; the fleet route directory, which this
// change does not prune, passes its 2,048-entry cap first, and the run
// reports where.
func TestTenantNetworkRetentionLongRun(t *testing.T) {
	const (
		owners   = 10
		launches = 3000
		renewals = 1250
		step     = 14*time.Minute + 30*time.Second
	)
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	every := time.Duration(int64(renewals-2) * int64(step) / launches)
	type alloc struct {
		owner            string
		created, stopped time.Time
	}
	pool := map[string]alloc{}
	launched, peak, routes, routeCeilingAt := 0, 0, owners, -1
	qualification := 100 // #557's steady state
	for r := 0; r < renewals; r++ {
		now := start.Add(time.Duration(r) * step)
		for launched < launches && start.Add(time.Duration(launched)*every).Before(now) {
			at := start.Add(time.Duration(launched) * every)
			pool[fmt.Sprintf("%032d", launched)] = alloc{fmt.Sprint(launched % owners), at, at.Add(time.Hour)}
			launched++
			routes++
			if routes > 2048 && routeCeilingAt < 0 {
				routeCeilingAt = launched
			}
		}
		var c []tenantNetworkCandidate
		for id, a := range pool {
			cand := tenantNetworkCandidate{ID: id, Owner: a.owner, CreatedAt: a.created, TerminalAt: a.stopped}
			if a.stopped.After(now) {
				cand.Kept = tenantKeptNoTerminal // still running
			}
			c = append(c, cand)
		}
		victims, _ := tenantNetworkVictims(c, now, tenantNetworkBatch)
		for _, id := range victims {
			delete(pool, id)
		}
		if n := len(pool) + qualification; n > peak {
			peak = n
		}
	}
	if launched != launches {
		t.Fatalf("simulated %d launches", launched)
	}
	if peak >= persistentNetworkRecords*3/4 {
		t.Fatalf("pool peaked at %d of %d", peak, persistentNetworkRecords)
	}
	if routeCeilingAt < 0 {
		t.Fatal("fleet route ceiling not reached: the run no longer shows the next ceiling")
	}
	t.Logf("pool peak %d of %d (with %d qualification); fleet/ passes 2,048 entries at launch %d of %d (fleet route retention is the next design)", peak, persistentNetworkRecords, qualification, routeCeilingAt, launches)
}

// The pool occupancy is recorded on every observed prune and reported once
// the pool reaches three quarters of its cap; the event carries counts only.
func TestTenantNetworkPoolOccupancyReport(t *testing.T) {
	s := qualificationRetentionState{report: func(QualificationRetentionEvent) {}}
	if e := s.observePool(TenantNetworkPoolOccupancy{}); e != nil || s.pool.Observed {
		t.Fatal("unobserved pool recorded")
	}
	low := TenantNetworkPoolOccupancy{Observed: true, Allocations: tenantNetworkOccupancyReport - 1, Limit: persistentNetworkRecords, Kept: TenantNetworkKept{Newest: 16}}
	if e := s.observePool(low); e != nil || s.pool != low {
		t.Fatalf("low occupancy reported: %+v", e)
	}
	high := low
	high.Allocations = tenantNetworkOccupancyReport
	e := s.observePool(high)
	want := QualificationRetentionEvent{Version: 1, Event: "qualification_retention_pool_occupancy", Prune: "tenant_network", Outcome: "high_occupancy", Class: "pool_occupancy", Allocations: tenantNetworkOccupancyReport, Limit: persistentNetworkRecords}
	if e == nil || *e != want || s.pool != high {
		t.Fatalf("occupancy event %+v", e)
	}
	s.report = nil
	if e := s.observePool(high); e != nil {
		t.Fatal("event without a hook")
	}
	if outcome, class := classifyQualificationRetention(errTenantNetworkOwnerBusy, false); outcome != retentionBusy || class != "owner_busy" {
		t.Fatal(outcome, class)
	}
	if c := s.record(retentionTenantNetwork, errTenantNetworkOwnerBusy, false); c != nil || s.tenantNetwork.Busy != 1 || s.history.Busy != 0 {
		t.Fatalf("tenant counters %+v", s.tenantNetwork)
	}
}
