//go:build integration

package httpapi

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/transitiontest"
	"github.com/ccycv/agents-cloud/internal/transitiontest/admissiontest"
)

// authzNodeReceiptBuilders build the receipts of authzNodeReceipts. Each is
// valid for the command it embeds (internal/transitiontest), so the store's
// self-consistency check passes and the request reaches the lookup of the
// record that command names (SEC-63).
var authzNodeReceiptBuilders = map[string]func(x *authzNodeMatrix) any{
	"transition-resume-execution":   func(*authzNodeMatrix) any { return transitiontest.ResumeExecution() },
	"transition-resume-result":      func(*authzNodeMatrix) any { return transitiontest.ResumeResult() },
	"transition-terminal-execution": func(*authzNodeMatrix) any { return transitiontest.TerminalExecution() },
	"transition-terminal-result":    func(*authzNodeMatrix) any { return transitiontest.TerminalResult() },
	"transition-disposal-execution": func(*authzNodeMatrix) any { return transitiontest.DisposalExecution() },
	"transition-disposal-result":    func(*authzNodeMatrix) any { return transitiontest.DisposalResult() },
	"transition-ambiguous-execution": func(*authzNodeMatrix) any {
		e, _, _ := transitiontest.Ambiguous()
		return e
	},
	"transition-ambiguous-result": func(*authzNodeMatrix) any {
		_, r, _ := transitiontest.Ambiguous()
		return r
	},
	"transition-ambiguous-disposal-execution":   func(*authzNodeMatrix) any { return transitiontest.AmbiguousDisposalExecution() },
	"transition-ambiguous-disposal-result":      func(*authzNodeMatrix) any { return transitiontest.AmbiguousDisposalResult() },
	"transition-predecessor-disposal-execution": func(*authzNodeMatrix) any { return transitiontest.PredecessorDisposalExecution() },
	"transition-predecessor-disposal-result":    func(*authzNodeMatrix) any { return transitiontest.PredecessorDisposalResult() },
	"transition-cleanup-result": func(*authzNodeMatrix) any {
		_, r := transitiontest.TransitionCleanup()
		return r
	},
	"transition-collect-result": func(*authzNodeMatrix) any {
		_, r := transitiontest.Collect()
		return r
	},
	"transition-observation-result": func(x *authzNodeMatrix) any {
		return transitiontest.ObservationResult(x.observation, x.f.signer, x.observation.IssuedAt.Add(time.Second))
	},
}

func (x *authzNodeMatrix) receipt(t *testing.T, name string) string {
	t.Helper()
	build, ok := authzNodeReceiptBuilders[name]
	if !ok {
		t.Fatal("no builder for receipt", name)
	}
	raw, e := json.Marshal(build(x))
	if e != nil {
		t.Fatal(e)
	}
	return string(raw)
}

// seedTransitions gives the victim an installed transition shaped like the
// internal/transitiontest fixtures (SEC-63): a second checkpoint under the
// fixtures' checkpoint identifier, resumed by the fixtures' resume attempt,
// the transition's evidence preparation and policy, its terminal, ambiguous,
// disposal, predecessor-disposal, collection and cleanup lifecycle records
// and a pending ownership observation. Every stored command is the fixture's
// own, so each store reader accepts it and the victim's request reaches the
// checkpoint's node binding. The records claim no host evidence; the
// checkpoint is retired, so no victim request can advance them.
func (x *authzNodeMatrix) seedTransitions(t *testing.T) {
	t.Helper()
	f := x.f
	ctx, db := f.ctx, f.db
	exec := func(q string, args ...any) {
		t.Helper()
		if _, e := db.ExecContext(ctx, q, args...); e != nil {
			t.Fatal("seed transition: ", q, e)
		}
	}
	marshal := func(v any) string {
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return string(raw)
	}
	op := func(id, action string) {
		t.Helper()
		exec(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,$3,$1,decode(repeat('a',64),'hex'),'{}')`, id, f.projectA, action)
	}
	// A transition is requested by a platform administrator who operates the
	// project; its delivery re-checks both, so the issuer must hold both.
	issuer := authzHex(t)
	exec(`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES($1,'matrix-transition-issuer@example.test','!',true)`, issuer)
	exec(`INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,'operator')`, f.projectA, issuer)
	resume, _ := transitiontest.Resume()
	checkpoint, resumeOp := resume.Manifest.CheckpointID, resume.Identity.OperationID
	suspend := authzHex(t)
	op(suspend, "machine.suspend")
	op(resumeOp, "machine.checkpoint-transition")
	command := marshal(admissiontest.TransitionCommand())
	exec(`INSERT INTO machine_checkpoints(id,project_id,machine_id,node_id,issuer_id,source_operation_id,suspend_operation_id,state,discovery,discovery_expires_at,discovery_result,suspend_command,suspend_receipt,resume_issuer_id,resume_operation_id,resume_command) SELECT $2,project_id,machine_id,node_id,issuer_id,source_operation_id,$3,'retired',discovery,discovery_expires_at,'{}','{}','{}',$6,$4,$5 FROM machine_checkpoints WHERE id=$1 AND node_id='node-a'`, f.resources["checkpoint"], checkpoint, suspend, resumeOp, command, issuer)
	exec(`INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command) SELECT $1,id,project_id,machine_id,node_id,$4,$2 FROM machine_checkpoints WHERE id=$3`, resumeOp, command, checkpoint, issuer)
	policy := resume.Policy
	exec(`INSERT INTO checkpoint_transition_policies(id,issuer_id,request_key,pool,policy,policy_sha256) VALUES($1,$2,$1,'lab',$3,$4)`, policy.PolicyID, issuer, marshal(policy), policy.SHA256())
	evidence := resume.Evidence
	evidence.NodeID = "node-a"
	exec(`INSERT INTO checkpoint_transition_preparations(id,issuer_id,request_key,project_id,machine_id,checkpoint_id,node_id,policy_id,artifact_policy_id,evidence,evidence_sha256,expires_at) SELECT $1,$2,$1,project_id,machine_id,id,node_id,$3,$4,$5,$6,clock_timestamp()+interval '9 minutes' FROM machine_checkpoints WHERE id=$7`, resume.PreparationID, issuer, policy.PolicyID, f.policy, marshal(evidence), evidence.SHA256(), checkpoint)
	exec(`INSERT INTO checkpoint_transition_attempts(operation_id,preparation_id,policy_id,transition_id) VALUES($1,$2,$3,$4)`, resumeOp, resume.PreparationID, policy.PolicyID, authzHex(t))
	lifecycle := func(id, kind string, command any) {
		t.Helper()
		op(id, "checkpoint.transition-"+kind)
		var retired any
		if kind == "predecessor_disposal" {
			retired = resumeOp
		}
		exec(`INSERT INTO checkpoint_transition_lifecycle(operation_id,resume_operation_id,kind,retired_resume_operation_id,issuer_id,command) VALUES($1,$2,$3,$4,$5,$6)`, id, resumeOp, kind, retired, issuer, marshal(command))
	}
	terminal, disposal, predecessor := transitiontest.Terminal(), transitiontest.Disposal(), transitiontest.PredecessorDisposal()
	ambiguous, _, ambiguousDisposal := transitiontest.Ambiguous()
	collect, _ := transitiontest.Collect()
	cleanup, _ := transitiontest.TransitionCleanup()
	lifecycle(terminal.OperationID, terminal.Kind, terminal)
	lifecycle(disposal.OperationID, "disposal", disposal)
	lifecycle(ambiguous.Command.OperationID, "ambiguous", ambiguous.Command)
	lifecycle(ambiguousDisposal.OperationID, "ambiguous_disposal", ambiguousDisposal)
	lifecycle(predecessor.OperationID, "predecessor_disposal", predecessor)
	lifecycle(collect.OperationID, "collection", collect)
	lifecycle(cleanup.OperationID, "cleanup", cleanup)
	exec(`INSERT INTO checkpoint_transition_owner_observations(challenge_id,resume_operation_id,issuer_id,preparation_request) VALUES($1,$2,$3,$4)`, x.observation.ChallengeID, resumeOp, issuer, marshal(x.observation))

	hash := func() string { return authzHex(t) + authzHex(t) }
	for name, id := range map[string]string{
		"transition-resume":               resumeOp,
		"transition-preparation":          resume.PreparationID,
		"transition-terminal":             terminal.OperationID,
		"transition-disposal":             disposal.OperationID,
		"transition-ambiguous":            ambiguous.Command.OperationID,
		"transition-ambiguous-disposal":   ambiguousDisposal.OperationID,
		"transition-predecessor-disposal": predecessor.OperationID,
		"transition-cleanup":              cleanup.OperationID,
		"transition-collect":              collect.OperationID,
		"transition-observation":          x.observation.ChallengeID,
	} {
		x.victim[name] = authzNodeValues{id, hash()}
	}
	x.markers = append(x.markers, checkpoint, resumeOp, resume.PreparationID)
}
