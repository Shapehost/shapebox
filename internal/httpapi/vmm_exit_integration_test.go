//go:build integration

package httpapi

import (
	"strings"
	"testing"
)

// INS-40: the vmm-exit route refuses a body over 1 KiB or with unknown
// fields before the store, while the same report within the bound reaches
// the node-bound lookup (403: an unknown operation of this node).
func TestVMMExitRouteBodyBound(t *testing.T) {
	f := newAuthzFixture(t)
	f.h.limits = nil
	body := `{"version":1,"operation_id":"` + authzHex(t) + `","command_sha256":"` + authzHex(t) + authzHex(t) + `","class":"oom_killed_own_limit"}`
	q := authzRequest{method: "POST", path: "/v1/nodes/commands/vmm-exit", body: body, contentType: "application/json", clientCert: f.nodeCert}
	if got := f.do(t, q); got.status != 403 || got.body != `{"error":"unauthorized"}` {
		t.Fatal("bounded report does not reach the operation lookup", got)
	}
	q.body = body[:len(body)-1] + strings.Repeat(" ", 1024) + "}"
	if got := f.do(t, q); got.status != 400 {
		t.Fatal("oversized report accepted", got)
	}
	q.body = body[:len(body)-1] + `,"message":"guest text"}`
	if got := f.do(t, q); got.status != 400 {
		t.Fatal("report with an unknown field accepted", got)
	}
}
