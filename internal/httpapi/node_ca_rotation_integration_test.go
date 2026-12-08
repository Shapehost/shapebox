//go:build integration

package httpapi

import (
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/auth"
	"github.com/ccycv/agents-cloud/internal/enrollment"
	"github.com/ccycv/agents-cloud/internal/nodepki"
)

// OPS-05 K2b and the K3 cut-over: the node CA rotation routes answer typed
// refusals as 409 with the refusal's reason, administrators only; cutover
// is refused until every non-revoked node reports the successor or is named
// as an exclusion.
func TestNodeCARotationRoutes(t *testing.T) {
	f := newAuthzFixture(t)
	identity := func() nodepki.CAIdentity {
		ca, _, err := nodepki.CreateCA(time.Now())
		if err != nil {
			t.Fatal(err)
		}
		cert, err := nodepki.ParseCA(ca)
		if err != nil {
			t.Fatal(err)
		}
		id, err := nodepki.IdentityOf(cert)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	verifyPEM, _, err := nodepki.CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verifyCert, _ := nodepki.ParseCA(verifyPEM)
	verify, _ := nodepki.IdentityOf(verifyCert)
	active := identity()
	f.h.enrollment.SetNodeCATrust(enrollment.NodeCATrust{Active: active, VerifyOnly: []nodepki.CAIdentity{verify}})
	call := func(method, path, body, session string) authzResult {
		q := authzRequest{method: method, path: path, body: body, session: session}
		if method != "GET" {
			q.origin, q.contentType, q.csrf = authzOrigin, "application/json", auth.CSRF(session)
		}
		return f.do(t, q)
	}
	admin, owner := f.admin.token, f.owner.token
	if got := call("GET", "/v1/node-ca-rotation", "", owner); got.status != 403 {
		t.Fatal("non-administrator status", got)
	}
	got := call("GET", "/v1/node-ca-rotation", "", admin)
	var st enrollment.NodeCARotationStatus
	if got.status != 200 || json.Unmarshal([]byte(got.body), &st) != nil || st.Phase != "steady" || st.Readiness != nil || len(st.VerifyOnly) != 1 {
		t.Fatal("status", got)
	}
	verifyHash := hex.EncodeToString(verify.CertSHA256[:])
	cutover := func(exclude []string) string {
		b, _ := json.Marshal(map[string]any{"from_ca_sha256": hex.EncodeToString(active.CertSHA256[:]), "to_ca_sha256": verifyHash, "exclude": exclude})
		return string(b)
	}
	for _, c := range []struct {
		method, path, body, session string
		status                      int
		want                        string
	}{
		{"POST", "/v1/node-ca-rotation/cutover", `{}`, admin, 400, `{"error":"invalid_request"}`},
		{"POST", "/v1/node-ca-rotation/cutover", cutover(nil), admin, 409, `{"error":"rotation_phase_conflict"}`},
		{"POST", "/v1/node-ca-rotation/cutover", `{}`, owner, 403, `{"error":"unauthorized"}`},
		{"POST", "/v1/node-ca-rotation/cutover", `{"from_ca":"x"}`, admin, 400, ""},
		{"POST", "/v1/node-ca-rotation/stage", `{"verify_ca_sha256":"` + hex.EncodeToString(make([]byte, 32)) + `"}`, admin, 409, `{"error":"verify_ca_not_loaded"}`},
		{"POST", "/v1/node-ca-rotation/stage", `{"verify_ca_sha256":"abc"}`, admin, 400, `{"error":"invalid_request"}`},
		{"POST", "/v1/node-ca-rotation/stage", `{"verify_ca_sha256":"` + verifyHash + `"}`, owner, 403, `{"error":"unauthorized"}`},
		{"POST", "/v1/node-ca-rotation/retire", `{"ca_pem":` + jsonString(verifyPEM) + `}`, admin, 409, `{"error":"ca_still_loaded"}`},
		{"POST", "/v1/node-ca-rotation/retire", `{"ca_pem":"x"}`, admin, 400, `{"error":"invalid_request"}`},
		{"DELETE", "/v1/node-ca-rotation/stage", `{}`, admin, 405, ""},
		{"POST", "/v1/node-ca-rotation", `{}`, admin, 405, ""},
	} {
		got := call(c.method, c.path, c.body, c.session)
		if got.status != c.status || c.want != "" && got.body != c.want {
			t.Errorf("%s %s %s: %v", c.method, c.path, c.body, got)
		}
	}
	// The fixture node's certificate row predates issuer_sha256 (it is
	// inserted directly), so stage refuses until it is re-issued.
	if got = call("POST", "/v1/node-ca-rotation/stage", `{"verify_ca_sha256":"`+verifyHash+`"}`, admin); got.status != 409 || got.body != `{"error":"unattributed_certificates"}` {
		t.Fatal("stage with an unattributed certificate", got)
	}
	if _, err = f.db.ExecContext(f.ctx, `UPDATE node_certificates SET status='retired',overlap_until=NULL WHERE issuer_sha256 IS NULL`); err != nil {
		t.Fatal(err)
	}
	got = call("POST", "/v1/node-ca-rotation/stage", `{"verify_ca_sha256":"`+verifyHash+`"}`, admin)
	if got.status != 200 || json.Unmarshal([]byte(got.body), &st) != nil || st.Phase != "staged" || st.Generation != 1 || st.To == nil || st.To.CertSHA256 != verifyHash {
		t.Fatal("stage", got)
	}
	if got = call("POST", "/v1/node-ca-rotation/stage", `{"verify_ca_sha256":"`+hex.EncodeToString(make([]byte, 32))+`"}`, admin); got.status != 409 || got.body != `{"error":"rotation_phase_conflict"}` {
		t.Fatal("second stage", got)
	}
	// The fixture's nodes send no node_ca_trust report: cut-over is refused
	// until each reports the successor as active.
	var nodes int64
	if err = f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM nodes WHERE revoked_at IS NULL`).Scan(&nodes); err != nil || nodes == 0 {
		t.Fatal("fixture nodes", nodes, err)
	}
	if got = call("GET", "/v1/node-ca-rotation", "", admin); got.status != 200 || json.Unmarshal([]byte(got.body), &st) != nil || st.Readiness == nil || st.Readiness.Nodes != nodes || st.Readiness.Ready != 0 {
		t.Fatal("staged readiness", got)
	}
	if got = call("POST", "/v1/node-ca-rotation/cutover", cutover(nil), admin); got.status != 409 || got.body != `{"error":"nodes_not_ready"}` {
		t.Fatal("cutover with laggards", got)
	}
	if got = call("POST", "/v1/node-ca-rotation/cutover", cutover([]string{"0123456789abcdef0123456789abcdef"}), admin); got.status != 409 || got.body != `{"error":"exclusion_unknown_node"}` {
		t.Fatal("cutover excluding an unknown node", got)
	}
	if got = call("POST", "/v1/node-ca-rotation/cutover", cutover([]string{"node-a"}), admin); got.status != 400 || got.body != `{"error":"invalid_request"}` {
		t.Fatal("cutover excluding a malformed node ID", got)
	}
	report, _ := json.Marshal(nodepki.NodeCATrustReport{Version: 1, SetSHA256: hex.EncodeToString(make([]byte, 32)), Members: []nodepki.NodeCATrustReportItem{{SPKISHA256: hex.EncodeToString(verify.SPKISHA256[:]), CertSHA256: verifyHash, Role: "active"}}})
	if _, err = f.db.ExecContext(f.ctx, `UPDATE nodes SET capabilities=coalesce(capabilities,'{}'::jsonb)||jsonb_build_object('node_ca_trust',$1::jsonb) WHERE revoked_at IS NULL`, string(report)); err != nil {
		t.Fatal(err)
	}
	got = call("POST", "/v1/node-ca-rotation/cutover", cutover(nil), admin)
	if got.status != 200 || json.Unmarshal([]byte(got.body), &st) != nil || st.Phase != "cut_over" || st.Generation != 2 || st.Excluded == nil || len(st.Excluded) != 0 || st.Readiness.Ready != nodes {
		t.Fatal("cutover", got)
	}
}

func jsonString(b []byte) string {
	out, _ := json.Marshal(string(b))
	return string(out)
}
