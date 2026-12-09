//go:build integration

package httpapi

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

// SNP-06/SNP-13 S3 at the HTTP layer: under publication_collector_holders
// "enforce", a reassignment toward a node that is not an eligible collector
// holder answers 409 with the typed reason and records nothing; under "off"
// the same request is accepted, as before.
func TestPublicationCollectionReassignCollectorHolders(t *testing.T) {
	f := newAuthzFixture(t)
	publication := f.resources["publication"]
	if _, e := f.db.ExecContext(f.ctx, `UPDATE snapshot_publications SET state='released',dispatch_started_at=clock_timestamp() WHERE id=$1`, publication); e != nil {
		t.Fatal(e)
	}
	call := func(path, body, session string) authzResult {
		return f.do(t, authzRequest{method: "POST", path: path, body: body, session: session, origin: authzOrigin, contentType: "application/json", csrf: auth.CSRF(session)})
	}
	base := "/v1/projects/" + f.projectA + "/publications/" + publication
	if got := call(base+"/delete", `{"key":"holders-delete"}`, f.owner.token); got.status != 202 {
		t.Fatal("tombstone", got)
	}
	if _, e := f.svc.Provision(f.ctx, f.admin.token, authzHex(t), "member.set", auth.ProvisionSpec{ProjectID: f.projectA, UserID: f.admin.id, Role: "admin"}, ""); e != nil {
		t.Fatal(e)
	}
	var manifest string
	if e := f.db.QueryRowContext(f.ctx, `SELECT manifest::text FROM node_artifact_policies WHERE id=$1`, f.policy).Scan(&manifest); e != nil {
		t.Fatal(e)
	}
	qualifiedNodeAt(t, f.db, f.ctx, "node-b", strings.Repeat("b", 32), "bb", manifest, transitiontest.QualificationGeneration(), transitiontest.QualificationProvenance(strings.Repeat("b", 32)).ReceiptSHA256)
	terminalNodeCert(t, f.db, f.ctx, "node-b")
	f.h.publicationBackend = machines.PublicationBackend{ID: "matrix", ConfigSHA256: strings.Repeat("b", 64), Scope: "local", Enabled: true}
	if e := f.h.machines.SetPublicationCollectorHolders(machines.PublicationCollectorHoldersEnforce); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = f.h.machines.SetPublicationCollectorHolders("") })
	move := func(key string) authzResult {
		return call(base+"/collection-reassign", `{"key":"`+key+`","to_node_id":"node-b","disposition":"source_declared_lost"}`, f.admin.token)
	}
	assignments := func() int {
		t.Helper()
		var n int
		if e := f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM snapshot_publication_collection_assignments WHERE publication_id=$1`, publication).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	if got := move("holders-none"); got.status != 409 || strings.TrimSpace(got.body) != `{"error":"no_collector_holder"}` || assignments() != 0 {
		t.Fatal("no holder", got)
	}
	grant := func(node string) {
		t.Helper()
		got := call("/v1/publication-credential-holders", `{"node_id":"`+node+`","role":"collector"}`, f.admin.token)
		if got.status != 200 {
			t.Fatal("grant", node, got)
		}
	}
	grant("node-a")
	if got := move("holders-target"); got.status != 409 || strings.TrimSpace(got.body) != `{"error":"target_not_collector_holder"}` || assignments() != 0 {
		t.Fatal("non-holder target", got)
	}
	grant("node-b")
	if got := move("holders-report"); got.status != 409 || strings.TrimSpace(got.body) != `{"error":"target_role_mismatch"}` || assignments() != 0 {
		t.Fatal("holder target without a collector report", got)
	}
	// Off: the same move is accepted (no report or holder is required).
	if e := f.h.machines.SetPublicationCollectorHolders(machines.PublicationCollectorHoldersOff); e != nil {
		t.Fatal(e)
	}
	got := move("holders-off")
	var out struct {
		Assignment machines.PublicationCollectionAssignment `json:"assignment"`
	}
	if got.status != 202 || json.Unmarshal([]byte(got.body), &out) != nil || out.Assignment.ToNodeID != "node-b" || assignments() != 1 {
		t.Fatal("off", got)
	}
}
