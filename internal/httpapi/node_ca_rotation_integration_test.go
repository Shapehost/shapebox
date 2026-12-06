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

// OPS-05 K2b: the node CA rotation routes answer typed refusals as 409 with
// the refusal's reason, administrators only, and cutover is refused.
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
	f.h.enrollment.SetNodeCATrust(enrollment.NodeCATrust{Active: identity(), VerifyOnly: []nodepki.CAIdentity{verify}})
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
	if got.status != 200 || json.Unmarshal([]byte(got.body), &st) != nil || st.Phase != "steady" || st.CutoverAvailable || len(st.VerifyOnly) != 1 {
		t.Fatal("status", got)
	}
	verifyHash := hex.EncodeToString(verify.CertSHA256[:])
	for _, c := range []struct {
		method, path, body, session string
		status                      int
		want                        string
	}{
		{"POST", "/v1/node-ca-rotation/cutover", `{}`, admin, 409, `{"error":"cutover_unavailable"}`},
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
}

func jsonString(b []byte) string {
	out, _ := json.Marshal(string(b))
	return string(out)
}
