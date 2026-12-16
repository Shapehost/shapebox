//go:build integration

package httpapi

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTransitionLaunchHTTPAndOrdinaryLifecycle(t *testing.T) {
	f, cert, machine, policy, evidence, artifact := transitionHTTPFixtureWithDisk(t, 8192)
	principal, e := f.service.Authenticate(f.ctx, f.token)
	if e != nil {
		t.Fatal(e)
	}
	actor := principal.User.ID
	s := f.handler.machines
	// The target generation differs. The ordinary maintenance API must
	// block an upgrade while the retryable checkpoint still owns the disks.
	planRequest := httptest.NewRequest("GET", f.server.URL+"/v1/nodes/"+evidence.NodeID+"/maintenance-plan", nil)
	planRequest.AddCookie(&http.Cookie{Name: f.handler.cookie, Value: f.token})
	planResponse := httptest.NewRecorder()
	f.handler.ServeHTTP(planResponse, planRequest)
	var plan machines.NodeMaintenancePlan
	if planResponse.Code != 200 || json.Unmarshal(planResponse.Body.Bytes(), &plan) != nil || plan.Upgrade.Allowed ||
		!slices.Contains(plan.Upgrade.Blockers, machine) || !slices.Contains(plan.Upgrade.Reasons, machines.RefuseCheckpointIncompatible) {
		t.Fatal("missing incompatible upgrade refusal", planResponse.Code, plan.Upgrade)
	}
	if e = s.ApproveCheckpointTransitionPolicy(f.ctx, actor, "lab", "policy", policy); e != nil {
		t.Fatal(e)
	}
	prep, _, e := s.PrepareCheckpointTransition(f.ctx, actor, f.project, machine, "prepare", policy.PolicyID, artifact, evidence)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AcceptCheckpointTransitionPreparation(f.ctx, cert, prep.ID, evidence.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, e = f.db.ExecContext(f.ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles_generation_sha256',$1::text,'runtime_profiles',jsonb_build_array($2::text)) WHERE id=$3`, evidence.TargetNodeGenerationSHA256, evidence.Target.Qualification.EffectiveRuntimeProfile().SHA256(), evidence.NodeID); e != nil {
		t.Fatal(e)
	}
	f.handler.secure = true
	f.handler.enrollment = enrollment.NewStore(f.db, nil)
	var body []byte
	request := func(path string, input any, want int, out any) {
		t.Helper()
		raw, _ := json.Marshal(input)
		r := httptest.NewRequest("POST", f.server.URL+path, strings.NewReader(string(raw)))
		r.Header.Set("Content-Type", "application/json")
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
		w := httptest.NewRecorder()
		if strings.HasPrefix(path, "/v1/projects/") {
			r.AddCookie(&http.Cookie{Name: f.handler.cookie, Value: f.token})
			r.Header.Set("Origin", f.server.URL)
			r.Header.Set("X-CSRF-Token", auth.CSRF(f.token))
			f.handler.ServeHTTP(w, r)
		} else {
			f.handler.ServeHTTP(w, r)
		}
		if w.Code != want {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		body = w.Body.Bytes()
		if out != nil && json.Unmarshal(w.Body.Bytes(), out) != nil {
			t.Fatal("response decode")
		}
	}
	var admitted struct {
		Checkpoint machines.TransitionOperation `json:"checkpoint"`
		Replayed   bool                         `json:"replayed"`
	}
	admissionPath := "/v1/projects/" + f.project + "/machines/" + machine + "/checkpoint-transition-resume"
	input := map[string]string{"key": "launch", "preparation_id": prep.ID}
	for _, field := range []string{"vcpus", "memory_mib", "disk_mib", "runtime_profile"} {
		for _, action := range []string{"resume", "checkpoint-cold-recover", "checkpoint-transition-resume"} {
			attempt := map[string]any{"key": "launch", field: 2}
			if action == "checkpoint-cold-recover" {
				attempt["acknowledge_process_loss"] = true
			}
			if action == "checkpoint-transition-resume" {
				attempt["preparation_id"] = prep.ID
			}
			request("/v1/projects/"+f.project+"/machines/"+machine+"/"+action, attempt, 400, nil)
		}
	}
	// Even an otherwise valid approved preparation cannot reactivate
	// compute with a different reservation from the saved command.
	changeMemory := func(delta int) {
		t.Helper()
		result, err := f.db.ExecContext(f.ctx, `UPDATE machine_reservations SET memory_mib=memory_mib+$2 WHERE machine_id=$1 AND compute_released_at IS NOT NULL AND released_at IS NULL`, machine, delta)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			t.Fatal("suspended reservation missing", n, err)
		}
	}
	changeMemory(-1)
	request(admissionPath, input, 409, nil)
	changeMemory(1)
	request(admissionPath, input, 202, &admitted)
	request(admissionPath, input, 202, &admitted)
	if !admitted.Replayed {
		t.Fatal("admission replay absent")
	}
	c := admitted.Checkpoint.Command
	q := *c.CheckpointTransition
	// The operator selects the launch from the saved admission bytes alone
	// (`shapebox checkpoint command-hash`); the node's selection must accept it.
	printed, e := userclient.CheckpointCommandHash("transition-resume", body)
	if e != nil || printed.CheckpointID != admitted.Checkpoint.CheckpointID || printed.OperationID != c.OperationID || printed.NodeID != evidence.NodeID || printed.NodeCommand != "checkpoint-transition-resume" {
		t.Fatal("printed transition selection", printed, e)
	}
	selection := map[string]string{"checkpoint_id": printed.CheckpointID, "command_sha256": printed.CommandSHA256}
	if _, e = s.AuthorizeStart(f.ctx, cert, c.OperationID, c.SHA256()); e == nil {
		t.Fatal("generic start exposed")
	}
	var selected struct {
		Checkpoint machines.TransitionOperation `json:"checkpoint"`
	}
	request("/v1/nodes/checkpoints/transition-resume-select", selection, 200, &selected)
	if selected.Checkpoint.Command.SHA256() != c.SHA256() {
		t.Fatal("selection changed")
	}
	var prepared struct {
		Request hostruntime.TransitionResumePreparationRequest `json:"request"`
		Grant   executiongrant.Grant                           `json:"grant"`
	}
	request("/v1/nodes/checkpoints/transition-resume-prepare-authorize", selection, 200, &prepared)
	p := hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: prepared.Request.SHA256(), SessionID: strings.Repeat("2", 32), SourceProvenanceSHA256: evidence.Source.ProvenanceSHA256, TargetProvenanceSHA256: evidence.Target.ProvenanceSHA256, CurrentRootSHA256: transitionTestHash(evidence.Target.Root), CurrentLaneSHA256: evidence.TargetNodeGenerationSHA256, PayloadInventorySHA256: strings.Repeat("3", 64), PreparedAt: prepared.Request.IssuedAt, ExpiresAt: prepared.Request.ExpiresAt}
	execution := hostruntime.TransitionResumeExecution{Version: 1, Request: prepared.Request, Preparation: p}
	var authorized struct {
		Grant executiongrant.Grant `json:"grant"`
	}
	request("/v1/nodes/checkpoints/transition-resume-authorize", execution, 200, &authorized)
	var historical struct {
		Grant executiongrant.Grant `json:"grant"`
		Found bool                 `json:"found"`
	}
	if _, e = f.db.ExecContext(f.ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp() WHERE id=$1`, q.TargetArtifactPolicyID); e != nil {
		t.Fatal(e)
	}
	request("/v1/nodes/checkpoints/transition-resume-authorization-lookup", execution, 200, &historical)
	if !historical.Found || transitionTestHash(historical.Grant) != transitionTestHash(authorized.Grant) {
		t.Fatal("historical issuance was changed")
	}
	changed := execution
	changed.Preparation.SessionID = strings.Repeat("4", 32)
	request("/v1/nodes/checkpoints/transition-resume-authorization-lookup", changed, 200, &historical)
	if historical.Found {
		t.Fatal("foreign execution acquired issuance")
	}
	if _, e = f.db.ExecContext(f.ctx, `UPDATE node_artifact_policies SET revoked_at=NULL WHERE id=$1`, q.TargetArtifactPolicyID); e != nil {
		t.Fatal(e)
	}
	receipt, e := s.AckCommand(f.ctx, cert, c.OperationID, c.SHA256())
	if e != nil || receipt.CommandSHA256 != c.SHA256() {
		t.Fatal("dedicated receipt missing", e)
	}
	status := terminalRuntimeReport(c, "running", true).Status
	status.ProfileSHA256 = q.ProfileSHA256
	shape := q.Manifest.Resources
	status.RuntimeProfile = &shape
	status.RuntimeProfileSHA256 = shape.SHA256()
	status.StartedAt = authorized.Grant.Payload.IssuedAt
	status.GuestBootID = q.Manifest.Source.GuestBootID
	status.Evidence.GuestBootID = status.GuestBootID
	launched := hostruntime.TransitionResumeResult{Version: 1, ExecutionSHA256: execution.SHA256(), Command: q, Status: status, Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: q.CurrentCompatibility.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 2}, CompletedAt: time.Now().UTC()}
	if !launched.ValidForExecution(execution) {
		t.Fatal("invalid launch fixture")
	}
	request("/v1/nodes/checkpoints/transition-resume-complete", launched, 200, &admitted)
	request("/v1/nodes/checkpoints/transition-resume-complete", launched, 200, &admitted)
	if !admitted.Replayed {
		t.Fatal("completion replay missing")
	}
	observed := machines.RuntimeObservation{ReportKey: strings.Repeat("9", 32), OperationID: c.OperationID, CommandSHA256: c.SHA256(), ObservedAt: time.Now().UTC(), Status: status}
	if _, _, e = s.ObserveRuntime(f.ctx, cert, observed); e != nil {
		t.Fatal("ordinary v7 observation", e)
	}
	successor, _, e := s.Suspend(f.ctx, actor, f.project, machine, "successor")
	if e != nil {
		t.Fatal("successor suspend", e)
	}
	discovery := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: successor.Discovery, RequestSHA256: successor.Discovery.SHA256(), Compatibility: q.CurrentCompatibility, ProfileSHA256: status.ProfileSHA256, GuestBootID: status.GuestBootID, ObservedAt: successor.Discovery.IssuedAt}
	successor, _, e = s.CompleteCheckpointDiscovery(f.ctx, cert, discovery)
	if e != nil {
		t.Fatal(e)
	}
	sc := *successor.SuspendCommand
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: successor.ID, Source: sc.ManifestSource(), Compatibility: q.CurrentCompatibility, Resources: sc.Resources, CreatedAt: sc.IssuedAt, Artifacts: q.Manifest.Artifacts}
	if _, e = s.AuthorizeSuspend(f.ctx, cert, successor.ID, sc.SHA256()); e != nil {
		t.Fatal(e)
	}
	sr := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: launched.Runtime, ReceiptSHA256: strings.Repeat("f", 64), ExitedAt: time.Now().UTC()}, CompletedAt: time.Now().UTC()}
	if _, _, e = s.CompleteSuspend(f.ctx, cert, sr); e != nil {
		t.Fatal("successor completion", e)
	}
	// M5 G15: the machine's one compute hold (the transition's) is released by
	// the successor suspend, and the ordinary successor resume fits a node with
	// exactly one machine of compute, as the M5 install tool's fleet is sized.
	// The helper mirrors this (TestTransitionSuccessorOrdinaryResumeOnG3SizedFleet).
	var vcpus, memory int64
	var released bool
	if e = f.db.QueryRowContext(f.ctx, `SELECT vcpus,memory_mib,compute_released_at IS NOT NULL FROM machine_reservations WHERE machine_id=$1 AND released_at IS NULL`, machine).Scan(&vcpus, &memory, &released); e != nil || !released {
		t.Fatal("successor suspend kept the transition's compute", released, e)
	}
	if _, e = f.db.ExecContext(f.ctx, `UPDATE node_capacities SET vcpus=$1,memory_mib=$2 WHERE node_id=$3`, vcpus, memory, evidence.NodeID); e != nil {
		t.Fatal("one-machine node capacity", e)
	}
	ordinary, _, e := s.Resume(f.ctx, actor, f.project, machine, "ordinary-successor")
	if e != nil {
		t.Fatal(e)
	}
	if ordinary.ResumeCommand.Version != 5 || ordinary.ResumeCommand.CheckpointTransition != nil || ordinary.ResumeCommand.Template.ArtifactPolicyID != q.TargetArtifactPolicyID {
		t.Fatal("ordinary successor lineage lost")
	}
	if _, e = s.AuthorizeResume(f.ctx, cert, ordinary.ID, ordinary.ResumeCommand.SHA256()); e != nil {
		t.Fatal("ordinary resume authority", e)
	}
	current := *ordinary.ResumeCommand
	rc := *current.CheckpointResume
	resumedStatus := status
	resumedStatus.OperationID = current.OperationID
	resumedStatus.CommandSHA256 = current.SHA256()
	resumedStatus.ProfileSHA256 = rc.ProfileSHA256
	resumedStatus.StartedAt = rc.IssuedAt
	resumed := hostruntime.ResumeResult{Version: 1, Command: rc, Status: resumedStatus, Runtime: checkpoint.RuntimeIdentity{OperationID: current.OperationID, CommandSHA256: current.SHA256(), HostBootID: rc.CurrentCompatibility.HostBootID, PID: 200, StartTicks: 2, CgroupDevice: 1, CgroupInode: 4}, CompletedAt: time.Now().UTC()}
	// SEC-07: the ordinary successor receipt belongs to the new operation
	// and to the exact certificate used on this route. Replaying it must
	// leave the same single node event alongside the admission.
	fingerprint := sha256.Sum256(cert.Raw)
	raw, e := json.Marshal(resumed)
	if e != nil {
		t.Fatal(e)
	}
	digest := sha256.Sum256(raw)
	var firstSeq int64
	for _, replay := range []bool{false, true} {
		var reply struct {
			Checkpoint machines.CheckpointOperation `json:"checkpoint"`
			Replayed   *bool                        `json:"replayed"`
		}
		request("/v1/nodes/checkpoints/resume-complete", resumed, 200, &reply)
		if reply.Replayed == nil || *reply.Replayed != replay || reply.Checkpoint.ID != ordinary.ID || reply.Checkpoint.State != "running" {
			t.Fatalf("ordinary resume completion: want checkpoint %s running, replayed=%t", ordinary.ID, replay)
		}
		var total, admissions int
		var seq int64
		e = f.db.QueryRowContext(f.ctx, `SELECT count(*),
 count(*) FILTER (WHERE actor_kind='user' AND actor_id=$7 AND outcome='accepted' AND action='machine.resume'),
 coalesce(max(seq) FILTER (WHERE
 actor_kind='node' AND actor_id=$2 AND authn_method='node_mtls' AND node_cert_fingerprint=$3
 AND action='machine.resume' AND project_id=$4 AND target_kind='machine' AND target_id=$5
 AND outcome='succeeded' AND details->>'receipt_sha256'=encode($6,'hex')),0)
 FROM audit_events WHERE operation_id=$1`, current.OperationID, evidence.NodeID, fingerprint[:], f.project, machine, digest[:], actor).Scan(&total, &admissions, &seq)
		if e != nil || total != 2 || admissions != 1 || seq == 0 || (replay && seq != firstSeq) {
			t.Fatalf("ordinary resume audit: replay=%t events=%d admissions=%d completion=%d first=%d err=%v", replay, total, admissions, seq, firstSeq, e)
		}
		firstSeq = seq
	}
	var holds int
	if e = f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM machine_reservations WHERE node_id=$1 AND released_at IS NULL AND compute_released_at IS NULL`, evidence.NodeID).Scan(&holds); e != nil || holds != 1 {
		t.Fatal("ordinary successor compute holds", holds, e)
	}
	stop, _, e := s.Stop(f.ctx, actor, f.project, machine, "stop-successor")
	if e != nil {
		t.Fatal("ordinary successor stop", e)
	}
	if _, e = s.AuthorizeStop(f.ctx, cert, current.OperationID, current.SHA256()); e != nil {
		t.Fatal("ordinary successor stop authority", e)
	}
	stopped := resumed.Status
	stopped.State = "stopped"
	stoppedAt := time.Now().UTC()
	stopped.StoppedAt = &stoppedAt
	stopped.Evidence.CleanupVerified = true
	stopObservation := machines.RuntimeObservation{ReportKey: strings.Repeat("8", 32), OperationID: current.OperationID, CommandSHA256: current.SHA256(), ObservedAt: stoppedAt, Status: stopped}
	if _, _, e = s.ObserveRuntime(f.ctx, cert, stopObservation); e != nil {
		t.Fatal("ordinary successor stop observation", e)
	}
	if _, _, e = s.CompleteStop(f.ctx, cert, machines.StopResult{StopOperationID: stop.OperationID, CommandSHA256: current.SHA256(), Status: stopped}); e != nil {
		t.Fatal("ordinary successor stop completion", e)
	}
	var count int
	if e = f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM checkpoint_transition_execution_grants WHERE operation_id=$1`, c.OperationID).Scan(&count); e != nil || count != 1 {
		t.Fatal("issuance changed during replay", count, e)
	}
}
