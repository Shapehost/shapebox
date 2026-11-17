//go:build integration

package machines

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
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
