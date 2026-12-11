package httpapi

import (
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
)

// TestNodeMaintenanceRefusalReasonInBody (R8 drill 2, D6): a maintenance
// transition refused on a node without a capacity row keeps the 409 conflict
// class clients match on and names the typed reason, also when wrapped. A
// plain conflict is unchanged.
func TestNodeMaintenanceRefusalReasonInBody(t *testing.T) {
	refusal := &machines.NodeMaintenanceRefusal{Reason: machines.NodeCapacityUnset}
	for _, c := range []struct {
		err  error
		body string
	}{
		{refusal, `{"error":"conflict","reason":"node_capacity_unset"}`},
		{fmt.Errorf("maintenance: %w", refusal), `{"error":"conflict","reason":"node_capacity_unset"}`},
		{machines.ErrConflict, `{"error":"conflict"}`},
	} {
		w := httptest.NewRecorder()
		machineError(w, c.err)
		if w.Code != 409 || w.Body.String() != c.body+"\n" {
			t.Fatalf("got %d %q, want 409 %s", w.Code, w.Body.String(), c.body)
		}
	}
}
