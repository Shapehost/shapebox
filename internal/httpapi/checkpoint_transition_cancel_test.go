package httpapi

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/machines"
)

// TestTransitionCancelRefusalReasonInBody (G18): a typed transition refusal
// keeps its class's status and error code and names the reason; the node
// launch endpoints use the same mapping for a canceled command.
func TestTransitionCancelRefusalReasonInBody(t *testing.T) {
	// The real store refuses a missing acknowledgement before any database access.
	_, _, ack := (&machines.Store{}).CancelCheckpointTransition(context.Background(), "admin", "project", strings.Repeat("a", 32), "key", machines.TransitionCancelRequest{CheckpointID: strings.Repeat("b", 32), CommandSHA256: strings.Repeat("c", 64)})
	for _, c := range []struct {
		name   string
		err    error
		status int
		body   string
	}{
		{"acknowledgement", ack, 400, `{"error":"invalid_request","reason":"transition_cancel_acknowledgement_required"}`},
		{"launch authorized", &machines.TransitionRefusal{Reason: machines.TransitionCancelLaunchAuthorized}, 409, `{"error":"conflict","reason":"transition_launch_authorized"}`},
		{"canceled command", &machines.TransitionRefusal{Reason: machines.TransitionCanceled}, 409, `{"error":"conflict","reason":"transition_canceled"}`},
		{"conflict unchanged", machines.ErrConflict, 409, `{"error":"conflict"}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			machineError(w, c.err)
			if w.Code != c.status || w.Body.String() != c.body+"\n" {
				t.Fatalf("got %d %q, want %d %s", w.Code, w.Body.String(), c.status, c.body)
			}
		})
	}
}
