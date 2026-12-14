//go:build integration

package main

import (
	"net"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/metrics"
	"github.com/shapehost/shapebox/internal/soak"
)

// A reservation must remain visible through the database snapshot, exporter,
// HTTP scrape and final soak comparison until its release is recorded.
func TestSoakAccountingFromPostgreSQL(t *testing.T) {
	db, ctx := metricsDatabase(t)
	exec := func(q string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO auth_users(id,email,password_hash) VALUES('admin','admin@example.invalid','unused');
 INSERT INTO projects(id,name) VALUES('project','fixture');
 INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node','lab','1',decode(repeat('aa',32),'hex'),clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour');
 INSERT INTO node_capacities(node_id,vcpus,memory_mib,disk_mib) VALUES('node',4,8192,8192);
 INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES(repeat('a',32),'admin',repeat('b',32),'lab','{}',repeat('c',64));
 INSERT INTO machine_templates(id,issuer_user_id,request_key,request_sha256,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib) VALUES('template','admin','template',decode(repeat('aa',32),'hex'),'test','lab',repeat('a',32),1,256,64,1024,1024);
 INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES(repeat('1',32),'project','machine.create','k',decode(repeat('aa',32),'hex'),'{}','succeeded');
 INSERT INTO machines(id,project_id,template_id,operation_id,current_operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state) VALUES('instance','project','template',repeat('1',32),repeat('1',32),'assignment','node',repeat('d',64),1,1,'running','pending');
 INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES(repeat('1',32),'instance','node','assignment',1,1,repeat('d',64));`)
	m, err := newControlPlaneMetrics()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := metrics.NewServer(m.registry)
	go server.Serve(listener)
	defer server.Close()
	store := machines.NewStore(db)
	scraper := soak.NewScraper(nil)
	read := func(phase string) soak.Sample {
		t.Helper()
		m.refreshOnce(ctx, store)
		s := scraper.Scrape(ctx, soak.Target{Name: "cp", URL: "http://" + listener.Addr().String() + "/metrics"}, phase)
		if !s.OK {
			t.Fatal(s.Error)
		}
		return s
	}
	baseline := read(soak.PhaseBaseline)
	exec(`INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib) VALUES('instance','node','project',1,320,1024)`)
	steady := read(soak.PhaseSteady)
	check := func(countStatus, diskStatus string, disk float64) {
		t.Helper()
		final := read(soak.PhaseFinal)
		r := soak.Evaluate(soak.RunInfo{}, []soak.Sample{baseline, steady, final}, []soak.Event{{Phase: soak.PhaseSteady, Action: "create", Outcome: "success"}})
		checks := map[string]soak.Check{}
		for _, c := range r.Checks {
			if c.Target == "cp" {
				checks[c.Name] = c
			}
		}
		// With one reservation still present the final scrape wins a tie.
		if countStatus == "fail" && r.Capacity.PeakReserved["disk_mib"] != disk {
			t.Fatalf("wrong reservation at peak count: %+v", r.Capacity)
		}
		if checks["capacity_evidence"].Status != "pass" || checks["hold_evidence"].Status != "pass" || checks["holds_machine"].Status != countStatus || checks["holds_disk_mib_machine"].Status != diskStatus || checks["holds_disk_mib_machine"].Final != disk || r.Capacity.MaxReservedByResource["disk_mib"] != 1024 || r.Capacity.PeakReservedMachines != 1 {
			t.Fatalf("unexpected accounting: %+v %+v", checks, r.Capacity)
		}
	}
	check("fail", "fail", 1024)
	// Releasing compute alone cannot discharge the storage obligation.
	exec(`UPDATE machine_reservations SET compute_released_at=clock_timestamp() WHERE machine_id='instance'`)
	check("fail", "fail", 1024)
	exec(`UPDATE machine_reservations SET disk_released_at=clock_timestamp() WHERE machine_id='instance'`)
	check("fail", "pass", 0)
	exec(`UPDATE machine_reservations SET released_at=clock_timestamp() WHERE machine_id='instance'`)
	check("pass", "pass", 0)
}
