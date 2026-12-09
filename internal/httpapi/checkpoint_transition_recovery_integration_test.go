//go:build integration

package httpapi

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/transitiontest"
	"github.com/shapehost/shapebox/internal/userclient"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTransitionRecoveryHTTPAuthorityAndReplay(t *testing.T) {
	f, cert, machine, policy, evidence, artifact := transitionHTTPFixture(t)
	principal, e := f.service.Authenticate(f.ctx, f.token)
	if e != nil {
		t.Fatal(e)
	}
	actor := principal.User.ID
	s := f.handler.machines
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
	admitted, _, e := s.AdmitCheckpointTransition(f.ctx, actor, f.project, machine, "admit", prep.ID)
	if e != nil {
		t.Fatal(e)
	}
	c := *admitted.Command.CheckpointTransition
	owner := checkpoint.TransitionOwnership{Version: 3, CheckpointID: c.Manifest.CheckpointID, ManifestSHA256: c.ManifestSHA256, Revision: c.PriorOwnership.Revision + 1, Phase: "transition_claimed", PriorOwnership: c.PriorOwnership, Transition: c.Proof, Resume: c.ResumeIdentity()}
	request := func(path string, body any, want int, leaf *x509.Certificate, actorID string) []byte {
		t.Helper()
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", f.server.URL+path, strings.NewReader(string(raw)))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		if strings.HasPrefix(path, "/v1/nodes/") {
			r.TLS = &tls.ConnectionState{}
			if leaf != nil {
				r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
			}
			f.handler.ServeHTTP(w, r)
		} else {
			if !f.handler.checkpointTransitionRecoveryRequest(w, r, actorID) {
				t.Fatal("recovery route not recognized")
			}
		}
		if w.Code != want {
			t.Fatalf("%s: status %d want %d %s", path, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	path := "/v1/projects/" + f.project + "/machines/" + machine + "/checkpoint-transition-terminal"
	input := map[string]any{"key": "terminal", "kind": "never_launched", "expected_ownership": owner}
	request(path, input, 403, nil, "foreign")
	request(path+"?force=1", input, 400, nil, actor)
	request(path, map[string]any{"key": "terminal", "force": true}, 400, nil, actor)
	var admittedTerminal struct {
		Checkpoint machines.TransitionTerminalOperation `json:"checkpoint"`
		Replayed   bool                                 `json:"replayed"`
	}
	admissionBody := request(path, input, 202, nil, actor)
	if e = json.Unmarshal(admissionBody, &admittedTerminal); e != nil {
		t.Fatal(e)
	}
	var replay struct {
		Replayed bool `json:"replayed"`
	}
	json.Unmarshal(request(path, input, 202, nil, actor), &replay)
	if !replay.Replayed {
		t.Fatal("missing admission replay")
	}
	q := admittedTerminal.Checkpoint.Command
	f.handler.secure = true
	f.handler.enrollment = enrollment.NewStore(f.db, nil)

	// Each newly exposed recovery endpoint must use the authenticated machine
	// boundary rather than falling through to browser routes or generic dispatch.
	for _, suffix := range []string{"resume-select", "resume-prepare-authorize", "resume-authorize", "resume-authorization-lookup", "resume-complete", "ambiguous-prepare-authorize", "ambiguous-authorize", "ambiguous-complete", "cleanup-authorize", "cleanup-complete", "collect-authorize", "collect-complete", "ownership-observation-authorize", "ownership-observation-complete"} {
		route := "/v1/nodes/checkpoints/transition-" + suffix
		request(route, struct{}{}, 401, nil, "")
		request(route, struct{}{}, 400, cert, "")
	}
	authorizePath := "/v1/nodes/checkpoints/transition-terminal-prepare-authorize"
	// The operator's delivery selection comes from the saved admission bytes
	// alone (`shapebox checkpoint command-hash`); the node's authorize must accept it.
	printed, e := userclient.CheckpointCommandHash("transition-terminal", admissionBody)
	if e != nil || printed.OperationID != q.OperationID || printed.CheckpointID != admittedTerminal.Checkpoint.CheckpointID || printed.Phase != "transition-terminal" {
		t.Fatal("printed terminal selection", printed, e)
	}
	selected := map[string]string{"operation_id": printed.OperationID, "command_sha256": printed.CommandSHA256}
	request(authorizePath, selected, 401, nil, "")
	request(authorizePath+"?force=1", selected, 400, cert, "")
	request(authorizePath, map[string]string{"operation_id": q.OperationID, "command_sha256": strings.Repeat("f", 64)}, 409, cert, "")
	var preparation struct {
		Request hostruntime.TransitionTerminalPreparationRequest `json:"request"`
		Grant   executiongrant.Grant                             `json:"grant"`
	}
	json.Unmarshal(request(authorizePath, selected, 200, cert, ""), &preparation)
	if preparation.Grant.Payload.Scope != executiongrant.CheckpointTransitionTerminalPrepareScope || preparation.Request.Command.SHA256() != q.SHA256() {
		t.Fatal("wrong preparation authority")
	}
	inventory := hostruntime.TransitionTerminalPreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: preparation.Request.SHA256(), SessionID: strings.Repeat("7", 32), InventorySHA256: strings.Repeat("8", 64), PreparedAt: time.Now().UTC(), ExpiresAt: preparation.Request.ExpiresAt}
	execution := hostruntime.TransitionTerminalExecution{Command: q, Preparation: inventory}
	var grant struct {
		Grant executiongrant.Grant `json:"grant"`
	}
	json.Unmarshal(request("/v1/nodes/checkpoints/transition-terminal-authorize", execution, 200, cert, ""), &grant)
	var again struct {
		Grant executiongrant.Grant `json:"grant"`
	}
	json.Unmarshal(request("/v1/nodes/checkpoints/transition-terminal-authorize", execution, 200, cert, ""), &again)
	if grant.Grant.Payload.Scope != executiongrant.CheckpointTransitionTerminalScope || grant.Grant.Signature != again.Grant.Signature {
		t.Fatal("execution authority not immutable")
	}
	receipt := hostruntime.TransitionTerminalResult{Version: 1, Command: q, Preparation: inventory, QuarantineSHA256: strings.Repeat("9", 64), CompletedAt: time.Now().UTC()}
	completePath := "/v1/nodes/checkpoints/transition-terminal-complete"
	request(completePath, receipt, 200, cert, "")
	json.Unmarshal(request(completePath, receipt, 200, cert, ""), &replay)
	if !replay.Replayed {
		t.Fatal("missing completion replay")
	}
	receipt.QuarantineSHA256 = strings.Repeat("a", 64)
	request(completePath, receipt, 409, cert, "")
	var held bool
	if e = f.db.QueryRowContext(f.ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_resume_attempts WHERE operation_id=$1 AND additional_disk_mib>0) AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$1)`, c.Identity.OperationID).Scan(&held); e != nil || !held {
		t.Fatal("terminal transport released debt", e)
	}
}

// A real completion route must decode the full receipt before consulting its
// durable authority ledger. This intentionally absent operation must reach the
// store's not-found boundary, rather than fail JSON decoding at 64 KiB. The
// boundary answers an unknown operation like another node's (SEC-61): 403,
// where a decoding failure would be 400.
func TestTransitionCollectLargeReceiptHTTPBoundary(t *testing.T) {
	f, cert, _, _, _, _ := transitionHTTPFixture(t)
	f.handler.secure = true
	f.handler.enrollment = enrollment.NewStore(f.db, nil)
	q := transitiontest.LargeCollect()
	result := transitiontest.CollectResult(q, q.IssuedAt.Add(time.Second))
	raw, _ := json.Marshal(result)
	if len(raw) <= hostruntime.CheckpointPrelaunchMaxBytes || !result.ValidFor(q) || result.SHA256() == "" {
		t.Fatal("invalid boundary fixture")
	}
	r := httptest.NewRequest("POST", f.server.URL+"/v1/nodes/checkpoints/transition-collect-complete", strings.NewReader(string(raw)))
	r.Header.Set("Content-Type", "application/json")
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	_, _, lookupErr := f.handler.machines.CompleteCheckpointTransitionCollect(f.ctx, cert, result)
	if !errors.Is(lookupErr, machines.ErrUnauthorized) {
		t.Fatalf("expected absent durable operation: %v", lookupErr)
	}
	if w.Code != 403 {
		t.Fatalf("large receipt did not reach durable lookup: %d %s", w.Code, w.Body.String())
	}
}
