//go:build integration

package httpapi

import (
	"strings"
	"testing"
)

// CKP-12 (#663 review): the resume-failure route refuses a body over 4 KiB
// before decoding it, while the same report within the bound reaches the
// node's own attempt lookup (409: the fixture checkpoint has no such
// attempt).
func TestCheckpointResumeFailureRouteBodyBound(t *testing.T) {
	f := newAuthzFixture(t)
	f.h.limits = nil
	body := `{"version":1,"checkpoint_id":"` + f.resources["checkpoint"] + `","operation_id":"` + authzHex(t) + `","command_sha256":"` + authzHex(t) + authzHex(t) + `","cause":{"version":1,"stage":"unknown","class":"unknown"}}`
	q := authzRequest{method: "POST", path: "/v1/nodes/checkpoints/resume-failure", body: body, contentType: "application/json", clientCert: f.nodeCert}
	if got := f.do(t, q); got.status != 409 {
		t.Fatal("bounded report does not reach the attempt lookup", got)
	}
	q.body = body[:len(body)-1] + strings.Repeat(" ", 4096) + "}"
	if got := f.do(t, q); got.status != 400 {
		t.Fatal("oversized report accepted", got)
	}
}
