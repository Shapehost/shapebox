//go:build integration

package machines

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	"github.com/shapehost/shapebox/internal/previeworigin"
)

// Even a ready route with a matching legacy request digest must never
// acquire shared authority if it belongs to a customer reservation.
func TestCustomerRouteExcludedFromSharedPreview(t *testing.T) {
	s, db, ctx, _, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	_, a, b, _, withdraw := verifiedStreamBinding(t, s, db, ctx)
	policy, err := previeworigin.New(a.Dashboard, a.Origin)
	if err != nil {
		t.Fatal(err)
	}
	const key = "bound"
	host, err := policy.RouteHost(execProject, start.MachineID, key)
	if err != nil {
		t.Fatal(err)
	}
	seed, _, err := s.CreatePreview(ctx, p, execProject, start.MachineID, "seed", 8080, "seed.preview.test")
	if err != nil {
		t.Fatal(err)
	}
	d := seed.Discovery
	d.RouteID, err = id()
	if err != nil {
		t.Fatal(err)
	}
	encode := func(v any) string {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	raw := encode(struct {
		Machine string
		Port    uint16
		Host    string
	}{start.MachineID, 8080, host})
	digest := sha256.Sum256([]byte(raw))
	_, err = db.ExecContext(ctx, `INSERT INTO preview_routes(id,project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,assignment_id,
 expected_host,discovery,discovery_result,phase,request_key,request_sha256,created_at,expires_at,discovery_expires_at,customer_binding_id)
 SELECT $1,project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,assignment_id,
 $2,$3,$4,'ready',$5,$6,created_at,expires_at,discovery_expires_at,$7 FROM preview_routes WHERE id=$8`,
		d.RouteID, host, encode(d), encode(previewResult(d)), key, digest[:], b.BindingID, seed.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.CreatePreview(ctx, p, execProject, start.MachineID, key, 8080, host); !errors.Is(err, ErrConflict) {
		t.Fatal("shared replay", err)
	}
	if _, err = s.GetPreview(ctx, p, execProject, start.MachineID, d.RouteID); !errors.Is(err, ErrConflict) {
		t.Fatal("shared read", err)
	}
	if _, err = s.IssuePreviewTicket(ctx, p, execProject, start.MachineID, d.RouteID); !errors.Is(err, ErrConflict) {
		t.Fatal("shared ticket", err)
	}
	withdraw()
	if revoked, err := s.RevokePreview(ctx, p, execProject, start.MachineID, d.RouteID); err != nil || revoked.RevokedAt == nil {
		t.Fatal("revocation after withdrawal", err)
	}
}
