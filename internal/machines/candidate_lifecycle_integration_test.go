//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/runtimeprofile"
)

func TestCandidateDeliveryObservationStopRestartAndHistoricalCleanup(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	s = NewStoreWithSigner(db, signer)
	shape := runtimeprofile.Legacy()
	shape.MemoryMiB = 1024
	shape.DiskMiB = 3072
	shape.SnapshotMiB = 3072
	if e = s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 2, MemoryMiB: 4096, DiskMiB: 16384}); e != nil {
		t.Fatal(e)
	}
	if e = s.ConfigureQuota(ctx, "admin", "project", Quota{Pool: "lab", Machines: 2, VCPUs: 2, MemoryMiB: 4096, DiskMiB: 16384}); e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(shape)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_qualifications SET receipt=jsonb_set(receipt,'{host_generation}',(receipt->'host_generation') || jsonb_build_object('runtime_profile',$1::jsonb,'runtime_profile_sha256',$2::text)) WHERE id=(SELECT qualification_id FROM nodes WHERE id='node-a')`, string(raw), shape.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles',jsonb_build_array($1::text),'runtime_profiles_generation_sha256',reported_generation) WHERE id='node-a'`, shape.SHA256()); e != nil {
		t.Fatal(e)
	}
	spec := TemplateSpec{Name: "candidate-lifecycle", Pool: "lab", ArtifactPolicyID: policy, VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryMiB, OverheadMiB: shape.OverheadMiB, DiskMiB: shape.DiskMiB, SnapshotMiB: shape.SnapshotMiB, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	template, _, e := s.RegisterTemplate(ctx, "admin", "candidate-lifecycle", spec)
	if e != nil {
		t.Fatal(e)
	}
	m, _, e := s.Create(ctx, "operator", "project", "candidate-lifecycle", template.ID)
	if e != nil {
		t.Fatal(e)
	}
	cert := deliveryCert(t, db, ctx, "node-a")
	command, e := s.NextCommand(ctx, cert)
	if e != nil || command == nil || command.MachineID != m.ID {
		t.Fatal(command, e)
	}
	ack := func(c Command) {
		t.Helper()
		if _, e := s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
			t.Fatal(e)
		}
		if _, e := s.AuthorizeStart(ctx, cert, c.OperationID, c.SHA256()); e != nil {
			t.Fatal(e)
		}
	}
	report := func(c Command, id string) RuntimeObservation {
		r := runtimeReport(c, "running", true)
		r.ReportKey = id
		r.Status.RuntimeProfile = &shape
		r.Status.RuntimeProfileSHA256 = shape.SHA256()
		r.Status.Evidence.CgroupLimits = map[string]string{"memory.max": strconv.FormatInt(shape.MemoryBudgetMiB()<<20, 10), "cpu.max": strconv.FormatInt(shape.VCPUs*100000, 10) + " 100000", "pids.max": strconv.FormatInt(shape.PidsMax, 10)}
		return r
	}
	ack(*command)
	running := report(*command, strings.Repeat("1", 32))
	bad := running
	bad.Status.RuntimeProfile = nil
	bad.Status.RuntimeProfileSHA256 = ""
	if _, _, e = s.ObserveRuntime(ctx, cert, bad); e == nil {
		t.Fatal("candidate report accepted legacy identity")
	}
	observed, _, e := s.ObserveRuntime(ctx, cert, running)
	if e != nil || !observed.Applied || observed.ObservedState != "running" {
		t.Fatal(observed, e)
	}
	stopAndComplete := func(c Command, r RuntimeObservation, id string) {
		t.Helper()
		stop, _, e := s.Stop(ctx, "operator", "project", m.ID, id)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = s.AuthorizeStop(ctx, cert, c.OperationID, c.SHA256()); e != nil {
			t.Fatal(e)
		}
		r.ReportKey = id
		r.Status.State = "stopped"
		end := time.Now().UTC()
		r.Status.StoppedAt = &end
		r.Status.Evidence.CleanupVerified = true
		r.ObservedAt = end
		observed, _, e := s.ObserveRuntime(ctx, cert, r)
		if e != nil || observed.ObservedState != "stopped" {
			t.Fatal(observed, e)
		}
		done, _, e := s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: r.Status})
		if e != nil || !done.ComputeReleased || !done.ReservationsHeld {
			t.Fatal(done, e)
		}
	}
	stopAndComplete(*command, running, strings.Repeat("2", 32))
	nextMachine, _, e := s.Start(ctx, "operator", "project", m.ID, "candidate-restart")
	if e != nil || nextMachine.Generation != 2 {
		t.Fatal(nextMachine, e)
	}
	next, e := s.NextCommand(ctx, cert)
	if e != nil || next == nil || next.OperationID != nextMachine.CurrentOperationID || !next.Template.Equal(spec) {
		t.Fatal(next, e)
	}
	ack(*next)
	second := report(*next, strings.Repeat("3", 32))
	observed, _, e = s.ObserveRuntime(ctx, cert, second)
	if e != nil || observed.ObservedState != "running" {
		t.Fatal(observed, e)
	}
	// Withdraw current admission authority; historical stop and cleanup reports
	// still have to settle this exact candidate incarnation and reservation.
	if _, e = db.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp() WHERE id=$1`, policy); e != nil {
		t.Fatal(e)
	}
	stopAndComplete(*next, second, strings.Repeat("4", 32))
	if _, _, e = s.Start(ctx, "operator", "project", m.ID, "revoked-candidate-restart"); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("revoked candidate restarted", e)
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	used, e := usage(ctx, tx, "project_id", "project")
	if e != nil || used.VCPUs != 0 || used.MemoryMiB != 0 || used.DiskMiB != shape.DiskBudgetMiB() || used.Machines != 1 {
		t.Fatal("candidate reservation accounting", used, e)
	}
}
