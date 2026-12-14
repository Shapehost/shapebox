//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestObservabilitySnapshotMatchesAdmissionAccounting(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	for i := 0; i < 2; i++ {
		if _, _, e := s.Create(ctx, "operator", "project", fmt.Sprintf("%032x", i+1), template.ID); e != nil {
			t.Fatal(e)
		}
	}
	const sentinel = "SENTINEL-TENANT-PAYLOAD-7f3a"
	if _, e := db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES
 ('not-opaque-`+sentinel+`','project','custom.`+sentinel+`','k1',decode(repeat('a',64),'hex'),jsonb_build_object('secret',$1::text),'failed'),
 ($2,'admin:admin','admin.`+sentinel+`','k2',decode(repeat('a',64),'hex'),jsonb_build_object('secret',$1::text),'succeeded')`, sentinel, strings.Repeat("e", 32)); e != nil {
		t.Fatal(e)
	}
	for _, commit := range []bool{false, true} {
		faulty := unconfirmedRelease(t, ctx, s, commit)
		counts, err := faulty.ObservabilitySnapshot(ctx)
		checkRecoveryError(t, "metrics", err, counts)
		ops, err := faulty.RecentOperations(ctx, 10)
		checkRecoveryError(t, "recent operations", err, ops)
	}
	got, e := s.ObservabilitySnapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	want, e := usage(ctx, tx, "node_id", "node-a")
	tx.Rollback()
	if e != nil {
		t.Fatal(e)
	}
	if got.Reserved != (Resources{VCPUs: want.VCPUs, MemoryMiB: want.MemoryMiB, DiskMiB: want.DiskMiB}) || got.ReservedMachines != 2 || want.Machines != 2 {
		t.Fatalf("reserved %+v machines %d, admission accounting %+v", got.Reserved, got.ReservedMachines, want)
	}
	if got.Allocatable != (Resources{VCPUs: 4, MemoryMiB: 1536, DiskMiB: 1536}) || got.MaintenanceNodes != 0 {
		t.Fatalf("allocatable %+v maintenance %d", got.Allocatable, got.MaintenanceNodes)
	}
	nodes := map[string]int64{}
	for _, n := range got.Nodes {
		nodes[n.State] = n.Count
	}
	if nodes["Ready"] != 1 || nodes["Validating"] != 0 || nodes["Revoked"] != 0 || len(got.Nodes) != 3 {
		t.Fatalf("nodes %+v", got.Nodes)
	}
	ops := map[string]int64{}
	for _, o := range got.Operations {
		ops[o.Type+"/"+o.Status] = o.Count
	}
	if ops["machine.create/pending"] != 2 || ops["other/failed"] != 1 || ops["admin/succeeded"] != 1 {
		t.Fatalf("operations %+v", got.Operations)
	}
	if got.OutboxPending != 2 || got.OutboxOldestPendingSeconds < 0 {
		t.Fatalf("outbox %d %f", got.OutboxPending, got.OutboxOldestPendingSeconds)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), sentinel) || strings.Contains(string(raw), "node-a") || strings.Contains(string(raw), "project") {
		t.Fatalf("snapshot leaked identifiers or payload: %s", raw)
	}

	// Maintenance nodes leave allocatable capacity but stay counted.
	if _, e = db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true WHERE node_id='node-a'`); e != nil {
		t.Fatal(e)
	}
	if got, e = s.ObservabilitySnapshot(ctx); e != nil || got.MaintenanceNodes != 1 || got.Allocatable != (Resources{}) {
		t.Fatalf("maintenance snapshot %+v %v", got, e)
	}

	recent, e := s.RecentOperations(ctx, 10)
	if e != nil || len(recent) != 4 {
		t.Fatal(len(recent), e)
	}
	raw, _ = json.Marshal(recent)
	if strings.Contains(string(raw), sentinel) || strings.Contains(string(raw), `"project"`) || strings.Contains(string(raw), "admin:") {
		t.Fatalf("recent operations leaked tenant data: %s", raw)
	}
	withheld := false
	for _, o := range recent {
		if o.ID == "" {
			withheld = true
		} else if !opaqueOperationID.MatchString(o.ID) {
			t.Fatal("non-opaque identifier exported", o.ID)
		}
	}
	if !withheld {
		t.Fatal("non-opaque identifier not withheld")
	}
	if _, e = s.RecentOperations(ctx, 0); e == nil {
		t.Fatal("unbounded limit accepted")
	}
	if _, e = s.RecentOperations(ctx, 201); e == nil {
		t.Fatal("unbounded limit accepted")
	}
}

func TestObservabilitySnapshotConcurrentWithAdmission(t *testing.T) {
	s, _, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			s.Create(ctx, "operator", "project", fmt.Sprintf("%032x", i+100), template.ID)
		}(i)
		go func() {
			defer wg.Done()
			got, e := s.ObservabilitySnapshot(ctx)
			if e == nil && (got.Reserved.VCPUs > got.Allocatable.VCPUs || got.Reserved.VCPUs < 0) {
				e = fmt.Errorf("inconsistent snapshot %+v", got)
			}
			errs <- e
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
}

func TestObservabilityHoldsStatesAndSessions(t *testing.T) {
	s, _, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	for i := 0; i < 2; i++ {
		if _, _, e := s.Create(ctx, "operator", "project", fmt.Sprintf("%032x", i+1), template.ID); e != nil {
			t.Fatal(e)
		}
	}
	got, e := s.ObservabilitySnapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	holds := map[string]HoldCount{}
	for _, h := range got.Holds {
		holds[h.Kind] = h
	}
	if len(got.Holds) != len(HoldKinds) || holds["machine"].Count != got.ReservedMachines || holds["machine"].Count != 2 {
		t.Fatalf("holds %+v reserved machines %d", got.Holds, got.ReservedMachines)
	}
	var diskSum int64
	for _, h := range got.Holds {
		diskSum += h.DiskMiB
	}
	if diskSum != got.Reserved.DiskMiB {
		t.Fatalf("hold disk %d must equal admission disk accounting %d", diskSum, got.Reserved.DiskMiB)
	}
	states := map[string]int64{}
	for _, m := range got.Machines {
		states[m.State] = m.Count
	}
	if states["pending"] != 2 || len(got.Machines) != len(MachineStates) {
		t.Fatalf("machines %+v", got.Machines)
	}
	if len(got.Checkpoints) != len(CheckpointStates) || len(got.Snapshots) != len(SnapshotStates) || len(got.Sessions) != len(SessionKinds) {
		t.Fatalf("state families incomplete: %+v %+v %+v", got.Checkpoints, got.Snapshots, got.Sessions)
	}
	for _, sess := range got.Sessions {
		if sess.Count != 0 {
			t.Fatalf("unexpected sessions %+v", got.Sessions)
		}
	}
}

func TestOperationStepSamplesFromTransitions(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	m, _, e := s.Create(ctx, "operator", "project", fmt.Sprintf("%032x", 7), template.ID)
	if e != nil {
		t.Fatal(e)
	}
	// A zero cursor initialises to "now - settle" without replaying history.
	samples, cursor, e := s.OperationStepSamples(ctx, StepCursor{}, 100)
	if e != nil || len(samples) != 0 || cursor.At.IsZero() {
		t.Fatalf("init: %v %v %+v", e, samples, cursor)
	}
	if _, _, e = s.OperationStepSamples(ctx, cursor, 0); e == nil {
		t.Fatal("unbounded limit accepted")
	}
	// Backdate the operation and record pending→running→succeeded transitions
	// that are already past the settle window.
	op := m.OperationID
	if _, e = db.ExecContext(ctx, `UPDATE operations SET created_at=clock_timestamp()-interval '120 seconds' WHERE id=$1`, op); e != nil {
		t.Fatal(e)
	}
	var revision int64
	if e = db.QueryRowContext(ctx, `SELECT revision FROM operations WHERE id=$1`, op).Scan(&revision); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO operation_transitions(operation_id,transition_key,request_sha256,expected_revision,resulting_revision,target_status,created_at) VALUES
 ($1,'test:run',decode(repeat('b',64),'hex'),$2::bigint,$2::bigint+1,'running',clock_timestamp()-interval '100 seconds'),
 ($1,'test:done',decode(repeat('c',64),'hex'),$2::bigint+1,$2::bigint+2,'succeeded',clock_timestamp()-interval '60 seconds')`, op, revision); e != nil {
		t.Fatal(e)
	}
	// A transition newer than the settle window is not observed yet.
	other, _, e := s.Create(ctx, "operator", "project", fmt.Sprintf("%032x", 8), template.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO operation_transitions(operation_id,transition_key,request_sha256,expected_revision,resulting_revision,target_status) SELECT id,'test:fresh',decode(repeat('d',64),'hex'),revision,revision+1,'failed' FROM operations WHERE id=$1`, other.OperationID); e != nil {
		t.Fatal(e)
	}
	start := StepCursor{At: cursor.At.Add(-time.Hour)}
	// A failed refresh must neither publish samples nor consume its cursor.
	for _, commit := range []bool{false, true} {
		faulty := unconfirmedRelease(t, ctx, s, commit)
		for _, before := range []StepCursor{{}, start} {
			pending, after, err := faulty.OperationStepSamples(ctx, before, 100)
			checkRecoveryError(t, "step samples", err, pending)
			if after != before {
				t.Error("failed refresh moved the cursor")
			}
		}
	}
	samples, next, e := s.OperationStepSamples(ctx, start, 100)
	if e != nil {
		t.Fatal(e)
	}
	got := map[string]float64{}
	for _, x := range samples {
		if x.Class != "create" {
			t.Fatalf("class %+v", x)
		}
		got[x.Step+"/"+x.Outcome] = x.Seconds
	}
	near := func(k string, want float64) {
		if v, ok := got[k]; !ok || v < want-2 || v > want+2 {
			t.Fatalf("%s = %v (want ≈%v) in %+v", k, v, want, samples)
		}
	}
	if len(samples) != 3 {
		t.Fatalf("samples %+v", samples)
	}
	near("queue/running", 20)
	near("execute/succeeded", 40)
	near("total/succeeded", 60)
	// The cursor advances past observed rows: a repeat read returns nothing.
	again, _, e := s.OperationStepSamples(ctx, next, 100)
	if e != nil || len(again) != 0 {
		t.Fatalf("replayed %+v %v", again, e)
	}
	// Batches are bounded and resumable.
	first, mid, e := s.OperationStepSamples(ctx, start, 1)
	if e != nil || len(first) != 1 {
		t.Fatalf("bounded batch %+v %v", first, e)
	}
	rest, _, e := s.OperationStepSamples(ctx, mid, 100)
	if e != nil || len(rest) != 2 {
		t.Fatalf("resumed batch %+v %v", rest, e)
	}
}

func TestObservabilitySnapshotDiscardsPartialCounts(t *testing.T) {
	s, db, ctx, _ := admissionFixture(t)
	// Hide the fixture's snapshot state column on this connection only.
	// Capacity and node counts have already been read when this query fails.
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, `CREATE TEMP TABLE disk_snapshots (id text)`); err != nil {
		t.Fatal(err)
	}
	counts, err := s.ObservabilitySnapshot(ctx)
	var sqlErr interface{ SQLState() string }
	if !errors.As(err, &sqlErr) || sqlErr.SQLState() != "42703" || !reflect.ValueOf(counts).IsZero() {
		t.Fatal("snapshot must discard partial counts on missing column", err)
	}
	if _, err := db.ExecContext(ctx, `DROP TABLE pg_temp.disk_snapshots`); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ObservabilitySnapshot(ctx); err != nil || got.Allocatable.VCPUs != 4 {
		t.Fatal("snapshot retry", err)
	}
}
