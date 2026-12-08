//go:build integration

package httpapi

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTransitionPolicyHTTPAuthorityReplayAndNoAdmission(t *testing.T) {
	f := newEventFixture(t)
	f.handler.machines = machines.NewStore(f.db)
	principal, err := f.service.Authenticate(f.ctx, f.token)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p := hostruntime.CheckpointTransitionPolicy{Version: 1, PolicyID: strings.Repeat("a", 32), Contract: hostruntime.CheckpointTransitionContract, SourceHelperSHA256: strings.Repeat("b", 64), TargetHelperSHA256: strings.Repeat("c", 64), AuditEvidenceSHA256: strings.Repeat("d", 64), NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	raw, _ := json.Marshal(map[string]any{"key": "approve", "pool": "lab", "policy": p})
	snapshot := func() string {
		var s string
		if err := f.db.QueryRowContext(f.ctx, `SELECT jsonb_build_object('machines',(SELECT jsonb_agg(to_jsonb(m)) FROM machines m),'holds',(SELECT jsonb_agg(to_jsonb(r)) FROM machine_reservations r),'checkpoint_holds',(SELECT jsonb_agg(to_jsonb(r)) FROM machine_checkpoint_reservations r),'operations',(SELECT jsonb_agg(to_jsonb(o)) FROM operations o),'outbox',(SELECT jsonb_agg(to_jsonb(e)) FROM outbox_events e))::text`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := snapshot()
	post := func(path, origin, csrf, body string, cookie bool, want int) {
		t.Helper()
		r, _ := http.NewRequest("POST", f.server.URL+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", csrf)
		if cookie {
			r.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: f.token})
		}
		response, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("%s status %d want %d", path, response.StatusCode, want)
		}
	}
	path := "/v1/checkpoint-transition-policies"
	post(path, f.server.URL, auth.CSRF(f.token), string(raw), false, 401)
	post(path, "https://foreign.example", auth.CSRF(f.token), string(raw), true, 403)
	post(path, f.server.URL, "wrong", string(raw), true, 403)
	post(path+"?force=1", f.server.URL, auth.CSRF(f.token), string(raw), true, 400)
	post(path, f.server.URL, auth.CSRF(f.token), string(raw), true, 200)
	post(path, f.server.URL, auth.CSRF(f.token), string(raw), true, 200)
	p.AuditEvidenceSHA256 = strings.Repeat("e", 64)
	changed, _ := json.Marshal(map[string]any{"key": "approve", "pool": "lab", "policy": p})
	post(path, f.server.URL, auth.CSRF(f.token), string(changed), true, 409)
	if _, err = f.db.ExecContext(f.ctx, `UPDATE auth_users SET platform_admin=false WHERE id=$1`, principal.User.ID); err != nil {
		t.Fatal(err)
	}
	post(path, f.server.URL, auth.CSRF(f.token), string(raw), true, 403)
	post(path+"/"+p.PolicyID+"/revoke", f.server.URL, auth.CSRF(f.token), `{}`, true, 403)
	if _, err = f.db.ExecContext(f.ctx, `UPDATE auth_users SET platform_admin=true WHERE id=$1`, principal.User.ID); err != nil {
		t.Fatal(err)
	}
	post(path+"/"+p.PolicyID+"/revoke", f.server.URL, auth.CSRF(f.token), `{}`, true, 200)
	post(path+"/"+p.PolicyID+"/revoke", f.server.URL, auth.CSRF(f.token), `{}`, true, 200)
	var policies, revocations int
	if err = f.db.QueryRowContext(f.ctx, `SELECT (SELECT count(*) FROM checkpoint_transition_policies),(SELECT count(*) FROM checkpoint_transition_policy_revocations)`).Scan(&policies, &revocations); err != nil || policies != 1 || revocations != 1 {
		t.Fatal(policies, revocations, err)
	}
	if snapshot() != before {
		t.Fatal("policy endpoint changed lifecycle or accounting")
	}
	prep := "/v1/projects/" + f.project + "/machines/" + strings.Repeat("f", 32) + "/checkpoint-transition-prepare"
	post(prep, f.server.URL, auth.CSRF(f.token), `{"force":true}`, true, 400)
	post(prep, f.server.URL, auth.CSRF(f.token), `{}`, true, 400)
	if snapshot() != before {
		t.Fatal("refused preparation changed lifecycle or accounting")
	}
}

func TestTransitionPreparationHTTPAuthorityAndAcknowledgement(t *testing.T) {
	f, cert, machine, policy, evidence, artifact := transitionHTTPFixture(t)
	principal, err := f.service.Authenticate(f.ctx, f.token)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := func() string {
		var s string
		if err := f.db.QueryRowContext(f.ctx, `SELECT jsonb_build_object('machines',(SELECT jsonb_agg(to_jsonb(m)) FROM machines m),'holds',(SELECT jsonb_agg(to_jsonb(r)) FROM machine_reservations r),'checkpoint_holds',(SELECT jsonb_agg(to_jsonb(r)) FROM machine_checkpoint_reservations r),'attempts',(SELECT jsonb_agg(to_jsonb(a)) FROM checkpoint_resume_attempts a),'operations',(SELECT jsonb_agg(to_jsonb(o)) FROM operations o),'outbox',(SELECT jsonb_agg(to_jsonb(e)) FROM outbox_events e))::text`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := snapshot()
	post := func(path string, body any, want int) map[string]json.RawMessage {
		t.Helper()
		raw, _ := json.Marshal(body)
		r, _ := http.NewRequest("POST", f.server.URL+path, strings.NewReader(string(raw)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", f.server.URL)
		r.Header.Set("X-CSRF-Token", auth.CSRF(f.token))
		r.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: f.token})
		res, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		var out map[string]json.RawMessage
		json.NewDecoder(res.Body).Decode(&out)
		if res.StatusCode != want {
			t.Fatalf("%s status%d want%d body%s", path, res.StatusCode, want, out["error"])
		}
		return out
	}
	post("/v1/checkpoint-transition-policies", map[string]any{"key": "policy", "pool": "lab", "policy": policy}, 200)
	path := "/v1/projects/" + f.project + "/machines/" + machine + "/checkpoint-transition-prepare"
	input := map[string]any{"key": "prepare", "policy_id": policy.PolicyID, "artifact_policy_id": artifact, "evidence": evidence}
	if _, err = f.db.ExecContext(f.ctx, `UPDATE project_memberships SET role='viewer' WHERE project_id=$1 AND user_id=$2`, f.project, principal.User.ID); err != nil {
		t.Fatal(err)
	}
	post(path, input, 403)
	if _, err = f.db.ExecContext(f.ctx, `UPDATE project_memberships SET role='owner' WHERE project_id=$1 AND user_id=$2`, f.project, principal.User.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ExecContext(f.ctx, `UPDATE auth_users SET platform_admin=false WHERE id=$1`, principal.User.ID); err != nil {
		t.Fatal(err)
	}
	post(path, input, 403)
	if _, err = f.db.ExecContext(f.ctx, `UPDATE auth_users SET platform_admin=true WHERE id=$1`, principal.User.ID); err != nil {
		t.Fatal(err)
	}
	clientRoot := t.TempDir()
	os.Chmod(clientRoot, 0700)
	clientRoot, _ = filepath.EvalSymlinks(clientRoot)
	client, clientErr := userclient.Open(userclient.Config{Origin: f.server.URL, StateDirectory: filepath.Join(clientRoot, "client"), DevLoopback: true})
	if clientErr != nil {
		t.Fatal(clientErr)
	}
	defer client.Close()
	if clientErr = client.Login(f.ctx, "events-http@example.test", "long HTTP events password"); clientErr != nil {
		t.Fatal(clientErr)
	}
	clientSpec, _ := json.Marshal(userclient.TransitionPreparationInput{PolicyID: policy.PolicyID, ArtifactPolicyID: artifact, Evidence: evidence})
	for i := 0; i < 2; i++ {
		if _, clientErr = client.PrepareCheckpointTransition(f.ctx, "client-prepare", f.project, machine, clientSpec); clientErr != nil {
			t.Fatal(clientErr)
		}
	}
	out := post(path, input, 200)
	var prepared machines.TransitionPreparation
	if err = json.Unmarshal(out["preparation"], &prepared); err != nil || prepared.ID == "" || string(out["execution_authorized"]) != "false" {
		t.Fatal("invalid preparation response", err)
	}
	replay := post(path, input, 200)
	var again machines.TransitionPreparation
	json.Unmarshal(replay["preparation"], &again)
	if again.ID != prepared.ID || string(replay["replayed"]) != "true" {
		t.Fatal("changed preparation replay")
	}
	// Exercise the node adapter after the router's TLS trust boundary. The separate
	// HTTPS enrollment test verifies actual certificate negotiation and refusal.
	f.handler.secure = true
	f.handler.enrollment = enrollment.NewStore(f.db, nil)
	ack := func(leaf *x509.Certificate, hash string, want int) {
		t.Helper()
		raw, _ := json.Marshal(map[string]string{"preparation_id": prepared.ID, "evidence_sha256": hash})
		req := httptest.NewRequest("POST", f.server.URL+transitionAcceptPath, strings.NewReader(string(raw)))
		req.Header.Set("Content-Type", "application/json")
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("accept status%d want%d body%s", w.Code, want, w.Body.String())
		}
	}
	ack(cert, strings.Repeat("f", 64), 409)
	ack(cert, evidence.SHA256(), 200)
	ack(cert, evidence.SHA256(), 200)
	var accepted int
	if err = f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM checkpoint_transition_preparation_acceptances WHERE preparation_id=$1`, prepared.ID).Scan(&accepted); err != nil || accepted != 1 {
		t.Fatal(accepted, err)
	}
	// Revocation invalidates even acknowledgement replay, without erasing history.
	if err = f.handler.machines.RevokeCheckpointTransitionPolicy(f.ctx, principal.User.ID, policy.PolicyID); err != nil {
		t.Fatal(err)
	}
	ack(cert, evidence.SHA256(), 409)
	if snapshot() != before {
		t.Fatal("preparation or acknowledgement admitted execution or changed holds")
	}
}
