//go:build integration

package machines

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/nodepki"
)

func planMachine(t *testing.T, p NodeMaintenancePlan, id string) NodeMaintenanceMachine {
	t.Helper()
	for _, m := range p.Machines {
		if m.MachineID == id {
			return m
		}
	}
	t.Fatal("machine missing from plan", id)
	return NodeMaintenanceMachine{}
}

// M7-02 drain and upgrade drills, CP half: the maintenance plan never offers
// to move a RAM checkpoint, blocks any host upgrade while one depends on the
// node, and reports checkpoints a completed stack change has stranded.
func TestNodeMaintenancePlanDrainUpgradeAndStranding(t *testing.T) {
	s, db, ctx, cert, suspendedMachine, template := execStoreFixture(t)
	running := execStoreMachine(t, s, ctx, cert, template, "running")
	collectionResumeAttempt(t, s, ctx, cert, suspendedMachine, "drain-suspend", nil, true)

	for actor, want := range map[string]error{"operator": ErrUnauthorized, "viewer": ErrUnauthorized, "missing": ErrUnauthorized} {
		if _, e := s.NodeMaintenancePlan(ctx, actor, "node-a"); !errors.Is(e, want) {
			t.Fatal("non-admin plan", actor, e)
		}
	}
	if _, e := s.NodeMaintenancePlan(ctx, "admin", "node-missing"); !errors.Is(e, ErrInvalid) {
		t.Fatal("unknown node", e)
	}
	p, e := s.NodeMaintenancePlan(ctx, "admin", "node-a")
	if e != nil {
		t.Fatal(e)
	}
	if p.Cordoned || !p.HeartbeatCurrent || p.RuntimeDrained || p.Upgrade.Allowed || len(p.Machines) != 2 {
		t.Fatal("initial plan", p)
	}
	sm := planMachine(t, p, suspendedMachine.MachineID)
	if sm.Checkpoint == nil || sm.Checkpoint.State != "suspended" || sm.Checkpoint.Stranded || sm.Checkpoint.Compatibility == nil || sm.Checkpoint.Compatibility.HostBootID == "" || sm.Checkpoint.SourceNodeGenerationSHA256 != p.ReportedGenerationSHA256 {
		t.Fatal("suspended checkpoint provenance", sm.Checkpoint)
	}
	if !slices.Contains(sm.Refusals, RefuseRAMCheckpointRelocation) || !slices.Equal(sm.Choices, []string{ChoiceResumeSameHostThenStop, ChoiceWait}) || !sm.BlocksUpgrade {
		t.Fatal("suspended machine assessment", sm)
	}
	rm := planMachine(t, p, running.MachineID)
	if !rm.RuntimeCurrent || !slices.Equal(rm.Choices, []string{ChoiceStop, ChoiceSuspendSameHost, ChoiceWait}) || !rm.BlocksRuntimeDrain {
		t.Fatal("running machine assessment", rm)
	}
	for _, reason := range []string{"node_not_cordoned", "runtime_not_drained", RefuseRAMCheckpointRelocation} {
		if !slices.Contains(p.Upgrade.Reasons, reason) {
			t.Fatal("upgrade reason missing", reason, p.Upgrade)
		}
	}

	// Cordon is the existing maintenance-only capacity change. It refuses
	// new placement and also same-host resume, which the plan must expose.
	if e = s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000, Maintenance: true}); e != nil {
		t.Fatal("cordon", e)
	}
	if _, _, e = s.Create(ctx, "operator", execProject, "after-cordon", template.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("placement on cordoned node", e)
	}
	if _, _, e = s.Resume(ctx, "operator", execProject, suspendedMachine.MachineID, "resume-cordoned"); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("resume on cordoned node", e)
	}
	if p, e = s.NodeMaintenancePlan(ctx, "admin", "node-a"); e != nil || !p.Cordoned || p.Upgrade.Allowed || slices.Contains(p.Upgrade.Reasons, "node_not_cordoned") {
		t.Fatal("cordoned plan", p.Upgrade, e)
	}
	if !slices.Contains(planMachine(t, p, suspendedMachine.MachineID).Refusals, RefuseResumeWhileCordoned) {
		t.Fatal("cordon/resume interaction hidden")
	}

	// An upgrade performed anyway: the node reports a new generation on its
	// next heartbeat. The checkpoint is now stranded and resume is refused;
	// recovery is explicit, never a silent cold boot or relocation.
	if _, e = enrollment.NewStore(db, nil).Heartbeat(ctx, cert, 2, []byte(`{"host_generation_sha256":"`+strings.Repeat("9", 64)+`"}`)); e != nil {
		t.Fatal("heartbeat with upgraded generation", e)
	}
	if p, e = s.NodeMaintenancePlan(ctx, "admin", "node-a"); e != nil {
		t.Fatal(e)
	}
	sm = planMachine(t, p, suspendedMachine.MachineID)
	if !sm.Checkpoint.Stranded || !slices.Contains(sm.Refusals, RefuseCheckpointIncompatible) || !slices.Equal(sm.Choices, []string{ChoiceExplicitRecovery, ChoiceDelete}) {
		t.Fatal("stranded checkpoint not reported", sm)
	}
	// Even an operator uncordon cannot route work to the drifted node: the
	// generation change invalidated its qualification.
	if e = s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}); e != nil {
		t.Fatal("uncordon", e)
	}
	if _, _, e = s.Create(ctx, "operator", execProject, "after-drift", template.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("placement on unqualified drifted node", e)
	}
	if _, _, e = s.Resume(ctx, "operator", execProject, suspendedMachine.MachineID, "resume-stranded"); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("stranded checkpoint resumed", e)
	}
	var state string
	if e = db.QueryRowContext(ctx, `SELECT state FROM machine_checkpoints WHERE machine_id=$1 AND state NOT IN ('retired','aborted')`, suspendedMachine.MachineID).Scan(&state); e != nil || state != "suspended" {
		t.Fatal("stranded checkpoint state changed", state, e)
	}
}

// M7-02 partition drill, CP half: once a node stops heartbeating, the CP
// keeps its machines bound to it, keeps every reservation, never places
// replacement runtimes elsewhere and reports the runtime as ambiguous until
// fresh node evidence or verified fencing exists.
func TestPartitionedNodeRuntimeStaysAmbiguousAndBound(t *testing.T) {
	s, db, ctx, _, c, template := execStoreFixture(t)
	addQualifiedNode(t, db, ctx, "node-b", strings.Repeat("b", 32), "bb", `{"architecture":"amd64","helper":"`+strings.Repeat("1", 64)+`","firecracker":"`+strings.Repeat("2", 64)+`","jailer":"`+strings.Repeat("3", 64)+`","kernel":"`+strings.Repeat("4", 64)+`","rootfs":"`+strings.Repeat("5", 64)+`","data_disk":"`+strings.Repeat("6", 64)+`"}`)
	if e := s.ConfigureCapacity(ctx, "admin", "node-b", Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}); e != nil {
		t.Fatal(e)
	}
	// Model the partition at the only place the CP learns about it: heartbeat
	// and observation freshness. No runtime facts are rewritten.
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '10 minutes' WHERE id='node-a'`); e != nil {
		t.Fatal(e)
	}
	p, e := s.NodeMaintenancePlan(ctx, "admin", "node-a")
	if e != nil {
		t.Fatal(e)
	}
	m := planMachine(t, p, c.MachineID)
	if p.HeartbeatCurrent || m.RuntimeCurrent || !slices.Contains(m.Refusals, RefuseAmbiguousRuntime) || !slices.Equal(m.Choices, []string{ChoiceWait, ChoiceVerifiedFencing}) || p.Upgrade.Allowed || !slices.Contains(p.Upgrade.Reasons, "node_heartbeat_not_current") {
		t.Fatal("partitioned plan", p)
	}
	// New work lands on the healthy node, never as a second copy of c.
	other, _, e := s.Create(ctx, "operator", execProject, "during-partition", template.ID)
	if e != nil {
		t.Fatal("placement during partition", e)
	}
	var node string
	if e = db.QueryRowContext(ctx, `SELECT node_id FROM machines WHERE id=$1`, other.ID).Scan(&node); e != nil || node != "node-b" {
		t.Fatal("placement on partitioned node", node, e)
	}
	if _, _, e = s.Suspend(ctx, "operator", execProject, c.MachineID, "suspend-partitioned"); e == nil {
		t.Fatal("suspend admitted for an unobserved runtime")
	}
	if _, _, e = s.AdmitExec(ctx, "operator", execProject, c.MachineID, "exec-partitioned", execInput()); e == nil {
		t.Fatal("exec admitted for an unobserved runtime")
	}
	var bound, observed string
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT m.node_id,m.observed_state,r.released_at IS NULL AND r.compute_released_at IS NULL FROM machines m JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1`, c.MachineID).Scan(&bound, &observed, &held); e != nil {
		t.Fatal(e)
	}
	if bound != "node-a" || observed != "running" || !held {
		t.Fatal("partition changed assignment, observation or holds", bound, observed, held)
	}
	var copies int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_incarnations WHERE machine_id=$1`, c.MachineID).Scan(&copies); e != nil || copies != 1 {
		t.Fatal("partition created another incarnation", copies, e)
	}
	// A node that has never heartbeated is assessed, not an error.
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=NULL WHERE id='node-b'`); e != nil {
		t.Fatal(e)
	}
	if p, e = s.NodeMaintenancePlan(ctx, "admin", "node-b"); e != nil || p.HeartbeatCurrent || p.LastHeartbeat != nil || p.Upgrade.Allowed {
		t.Fatal("never-heartbeated node", p.HeartbeatCurrent, e)
	}
	// The dispatched-but-unacknowledged placement may already be starting.
	if m = planMachine(t, p, other.ID); m.ObservedState != "pending" || !slices.Equal(m.Refusals, []string{RefuseAmbiguousRuntime}) {
		t.Fatal("unobserved placement on silent node", m)
	}
}

// M7-02 certificate-rotation drill, CP half: rotating the node's mTLS
// identity while a checkpoint is suspended preserves the node, generation,
// checkpoint and holds; resume is authorized for the new identity only once
// the old one is retired.
func TestSuspendedCheckpointResumesAfterNodeCertificateRotation(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	collectionResumeAttempt(t, s, ctx, cert, c, "rotation-suspend", nil, true)
	caPEM, caKey, e := nodepki.GenerateCA()
	if e != nil {
		t.Fatal(e)
	}
	issuer, e := nodepki.LoadIssuer(caPEM, caKey)
	if e != nil {
		t.Fatal(e)
	}
	nodes := enrollment.NewStore(db, issuer)
	_, csrPEM, e := nodepki.GenerateKeyCSR()
	if e != nil {
		t.Fatal(e)
	}
	identity, e := nodes.Rotate(ctx, cert, "rotate-with-checkpoint", csrPEM)
	if e != nil || identity.NodeID != "node-a" {
		t.Fatal("rotation", identity.NodeID, e)
	}
	block, _ := pem.Decode(identity.CertificatePEM)
	fresh, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	if e = nodes.AcknowledgeRotation(ctx, fresh, "rotate-with-checkpoint"); e != nil {
		t.Fatal("rotation ack", e)
	}
	p, e := s.NodeMaintenancePlan(ctx, "admin", "node-a")
	if e != nil {
		t.Fatal(e)
	}
	if cp := planMachine(t, p, c.MachineID).Checkpoint; cp == nil || cp.State != "suspended" || cp.Stranded {
		t.Fatal("rotation stranded the checkpoint", cp)
	}
	r, _, e := s.Resume(ctx, "operator", execProject, c.MachineID, "resume-after-rotation")
	if e != nil || r.ResumeCommand == nil {
		t.Fatal("resume admission after rotation", e)
	}
	if _, e = s.AuthorizeResume(ctx, cert, r.ID, r.ResumeCommand.SHA256()); e == nil {
		t.Fatal("retired certificate authorized resume")
	}
	if _, e = s.AuthorizeResume(ctx, fresh, r.ID, r.ResumeCommand.SHA256()); e != nil {
		t.Fatal("rotated identity refused resume", e)
	}
}

// M7-02 drain drill, drain-only cordon: draining refuses every new placement
// but lets machines already bound to the node resume, stop and be deleted
// there, so suspended checkpoints settle without an unsupervised uncordon.
func TestNodeDrainModePermitsBoundResumeAndRefusesPlacement(t *testing.T) {
	s, db, ctx, cert, suspendedMachine, template := execStoreFixture(t)
	running := execStoreMachine(t, s, ctx, cert, template, "drain-running")
	collectionResumeAttempt(t, s, ctx, cert, suspendedMachine, "drain-mode-suspend", nil, true)
	toDraining := NodeMaintenanceTransition{From: NodeModeActive, To: NodeModeDraining}

	for _, actor := range []string{"operator", "viewer", "missing"} {
		if _, e := s.SetNodeMaintenanceMode(ctx, actor, "node-a", toDraining); !errors.Is(e, ErrUnauthorized) {
			t.Fatal("non-admin maintenance transition", actor, e)
		}
	}
	for _, bad := range []NodeMaintenanceTransition{{NodeModeDraining, NodeModeActive}, {NodeModeActive, NodeModeActive}, {"", NodeModeDraining}} {
		if _, e := s.SetNodeMaintenanceMode(ctx, "admin", "node-a", bad); !errors.Is(e, ErrInvalid) {
			t.Fatal("untyped transition", bad, e)
		}
	}
	if _, e := s.SetNodeMaintenanceMode(ctx, "admin", "node-missing", toDraining); !errors.Is(e, ErrInvalid) {
		t.Fatal("unknown node", e)
	}
	if _, e := s.SetNodeMaintenanceMode(ctx, "admin", "node-a", NodeMaintenanceTransition{NodeModeCordoned, NodeModeDraining}); !errors.Is(e, ErrConflict) {
		t.Fatal("stale origin accepted", e)
	}
	// R8 drill 2 (D6): an enrolled node without a capacity row is refused
	// with the typed reason, still in the conflict class, and stays
	// unconfigured: no row, no transition, no audit event.
	if _, e := db.ExecContext(ctx, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('node-unset','lab','serial-unset',decode(repeat('ce',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`); e != nil {
		t.Fatal(e)
	}
	for _, from := range []string{NodeModeActive, NodeModeDraining, NodeModeCordoned} {
		to := NodeModeCordoned
		if from == NodeModeCordoned {
			to = NodeModeDraining
		}
		var refusal *NodeMaintenanceRefusal
		if _, e := s.SetNodeMaintenanceMode(ctx, "admin", "node-unset", NodeMaintenanceTransition{from, to}); !errors.Is(e, ErrConflict) || !errors.As(e, &refusal) || refusal.Reason != NodeCapacityUnset {
			t.Fatal("unconfigured node transition", from, to, e)
		}
	}
	var unsetRows int
	if e := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM node_capacities WHERE node_id='node-unset')+(SELECT count(*) FROM node_maintenance_transitions WHERE node_id='node-unset')+(SELECT count(*) FROM audit_events WHERE target_id='node-unset')`).Scan(&unsetRows); e != nil || unsetRows != 0 {
		t.Fatal("refused transition left state", unsetRows, e)
	}
	applied, e := s.SetNodeMaintenanceMode(ctx, "admin", "node-a", toDraining)
	if e != nil || applied.Mode != NodeModeDraining || applied.Replayed || applied.Sequence < 1 || applied.ChangedAt.IsZero() {
		t.Fatal("drain transition", applied, e)
	}
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		result, err := fault.SetNodeMaintenanceMode(ctx, "admin", "node-a", toDraining)
		checkRecoveryError(t, "mode replay", err, result)
	}
	if again, e := s.SetNodeMaintenanceMode(ctx, "admin", "node-a", toDraining); e != nil || !again.Replayed || again.Sequence != applied.Sequence {
		t.Fatal("exact retry", again, e)
	}
	if _, e = s.SetNodeMaintenanceMode(ctx, "admin", "node-a", NodeMaintenanceTransition{NodeModeActive, NodeModeCordoned}); !errors.Is(e, ErrConflict) {
		t.Fatal("transition from a superseded mode", e)
	}

	p, e := s.NodeMaintenancePlan(ctx, "admin", "node-a")
	if e != nil {
		t.Fatal(e)
	}
	last := p.LastMaintenanceTransition
	if !p.Cordoned || p.MaintenanceMode != NodeModeDraining || last == nil || last.To != NodeModeDraining || last.From != NodeModeActive || last.ActorID != "admin" || last.Source != "maintenance_mode" || last.Sequence != applied.Sequence {
		t.Fatal("draining plan", p.MaintenanceMode, last)
	}
	sm := planMachine(t, p, suspendedMachine.MachineID)
	if slices.Contains(sm.Refusals, RefuseResumeWhileCordoned) || !slices.Equal(sm.Choices, []string{ChoiceResumeSameHostThenStop, ChoiceWait}) {
		t.Fatal("draining hides same-host resume", sm)
	}
	if p.Upgrade.Allowed || !slices.Contains(p.Upgrade.Reasons, UpgradeNodeDraining) || slices.Contains(p.Upgrade.Reasons, UpgradeNodeNotCordoned) {
		t.Fatal("draining upgrade preflight", p.Upgrade)
	}

	// New placement and new checkpoints stay refused.
	if _, _, e = s.Create(ctx, "operator", execProject, "after-drain", template.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("placement on draining node", e)
	}
	if _, _, e = s.Suspend(ctx, "operator", execProject, running.MachineID, "suspend-draining"); e == nil {
		t.Fatal("suspend admitted on draining node")
	}
	// Snapshot capture passes the maintenance gate while draining (it then
	// refuses the still-running machine on lifecycle grounds).
	if _, _, e = s.CreateSnapshot(ctx, "operator", execProject, running.MachineID, "snapshot-draining"); !errors.Is(e, ErrConflict) {
		t.Fatal("snapshot gate while draining", e)
	}

	// A capacity edit while draining keeps the drain and records nothing.
	if e = s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000, Maintenance: true}); e != nil {
		t.Fatal("capacity edit while draining", e)
	}
	if p, e = s.NodeMaintenancePlan(ctx, "admin", "node-a"); e != nil || p.MaintenanceMode != NodeModeDraining || p.LastMaintenanceTransition.Sequence != applied.Sequence {
		t.Fatal("capacity edit changed drain", p.MaintenanceMode, e)
	}

	// The bound checkpoint resumes on the same host; the running machine stops.
	r, _, e := s.Resume(ctx, "operator", execProject, suspendedMachine.MachineID, "resume-draining")
	if e != nil || r.ResumeCommand == nil {
		t.Fatal("same-host resume refused while draining", e)
	}
	if _, _, e = s.Stop(ctx, "operator", execProject, running.MachineID, "stop-draining"); e != nil {
		t.Fatal("stop refused while draining", e)
	}

	// Full cordon withholds delivery of the admitted resume; returning to
	// draining releases it. Neither changes the machine's binding.
	if _, e = s.SetNodeMaintenanceMode(ctx, "admin", "node-a", NodeMaintenanceTransition{NodeModeDraining, NodeModeCordoned}); e != nil {
		t.Fatal("cordon", e)
	}
	if _, e = s.AuthorizeResume(ctx, cert, r.ID, r.ResumeCommand.SHA256()); e == nil {
		t.Fatal("resume delivered on cordoned node")
	}
	if _, _, e = s.CreateSnapshot(ctx, "operator", execProject, running.MachineID, "snapshot-cordoned"); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("snapshot gate while cordoned", e)
	}
	if _, e = s.SetNodeMaintenanceMode(ctx, "admin", "node-a", NodeMaintenanceTransition{NodeModeCordoned, NodeModeDraining}); e != nil {
		t.Fatal("cordoned to draining", e)
	}
	if _, e = s.AuthorizeResume(ctx, cert, r.ID, r.ResumeCommand.SHA256()); e != nil {
		t.Fatal("resume delivery refused while draining", e)
	}

	// Leaving maintenance is a capacity change with current evidence; it ends
	// the drain and is recorded with its source.
	if e = s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}); e != nil {
		t.Fatal("uncordon", e)
	}
	if p, e = s.NodeMaintenancePlan(ctx, "admin", "node-a"); e != nil || p.MaintenanceMode != NodeModeActive || p.Cordoned || p.LastMaintenanceTransition.Source != "capacity" || p.LastMaintenanceTransition.From != NodeModeDraining {
		t.Fatal("uncordon record", p.MaintenanceMode, p.LastMaintenanceTransition, e)
	}
	var history []string
	rows, e := db.QueryContext(ctx, `SELECT from_mode||'>'||to_mode||':'||source FROM node_maintenance_transitions WHERE node_id='node-a' ORDER BY sequence`)
	if e != nil {
		t.Fatal(e)
	}
	for rows.Next() {
		var h string
		if e = rows.Scan(&h); e != nil {
			t.Fatal(e)
		}
		history = append(history, h)
	}
	rows.Close()
	want := []string{"unconfigured>active:capacity", "active>draining:maintenance_mode", "draining>cordoned:maintenance_mode", "cordoned>draining:maintenance_mode", "draining>active:capacity"}
	if !slices.Equal(history, want) {
		t.Fatal("maintenance history", history)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_capacities SET drain_only=true WHERE node_id='node-a'`); e == nil {
		t.Fatal("drain without maintenance stored")
	}
}

func TestNodeMaintenancePlanCallerTransaction(t *testing.T) {
	s, db, ctx, _, machine, _ := execStoreFixture(t)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := admin(ctx, tx, "admin"); err != nil {
		t.Fatal(err)
	}
	// The mutation is deliberately uncommitted. A separate read would
	// still see active capacity and a current heartbeat.
	if _, err := tx.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '10 minutes' WHERE id=$1`, machine.NodeID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true,drain_only=false WHERE node_id=$1`, machine.NodeID); err != nil {
		t.Fatal(err)
	}
	p, err := readNodeMaintenancePlan(ctx, tx, machine.NodeID)
	if err != nil || !p.Cordoned || p.MaintenanceMode != NodeModeCordoned || p.HeartbeatCurrent || p.Upgrade.Allowed || slices.Contains(p.Upgrade.Reasons, "node_not_cordoned") || !planMachine(t, p, machine.MachineID).BlocksUpgrade {
		t.Fatal("transaction assessment", p, err)
	}
	// A clock rollback must leave the running machine ambiguous even
	// when its own observation is recent and the node is cordoned.
	if _, err := tx.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()+interval '10 minutes' WHERE id=$1`, machine.NodeID); err != nil {
		t.Fatal(err)
	}
	p, err = readNodeMaintenancePlan(ctx, tx, machine.NodeID)
	if err != nil || p.LastHeartbeat == nil || !p.LastHeartbeat.After(p.GeneratedAt) || p.HeartbeatCurrent ||
		p.Upgrade.Allowed || !slices.Contains(p.Upgrade.Reasons, UpgradeHeartbeatNotCurrent) {
		t.Fatal("future heartbeat admitted", p, err)
	}
	m := planMachine(t, p, machine.MachineID)
	if m.RuntimeCurrent || !slices.Contains(m.Refusals, RefuseAmbiguousRuntime) || !slices.Equal(m.Choices, []string{ChoiceWait, ChoiceVerifiedFencing}) {
		t.Fatal("future heartbeat confirmed a running machine", m)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	p, err = s.NodeMaintenancePlan(ctx, "admin", machine.NodeID)
	if err != nil || p.Cordoned || !p.HeartbeatCurrent || !slices.Contains(p.Upgrade.Reasons, "node_not_cordoned") {
		t.Fatal("rollback", p, err)
	}
}
