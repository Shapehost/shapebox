package httpapi

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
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

// TestTransitionCancelHTTPRequiresAcknowledgement (G18, design Q11 (b)): the
// acknowledgement is enforced by the server, not only by the CLI. The real
// route passes the body's flag through unchanged, and the store refuses a
// missing or false flag before any database access.
func TestTransitionCancelHTTPRequiresAcknowledgement(t *testing.T) {
	h := &Handler{machines: &machines.Store{}}
	path := "/v1/projects/project/machines/" + strings.Repeat("a", 32) + "/checkpoint-transition-cancel"
	for _, body := range []string{
		`{"key":"cancel","checkpoint_id":"` + strings.Repeat("b", 32) + `","command_sha256":"` + strings.Repeat("c", 64) + `"}`,
		`{"key":"cancel","checkpoint_id":"` + strings.Repeat("b", 32) + `","command_sha256":"` + strings.Repeat("c", 64) + `","acknowledge_closed_unrun":false}`,
	} {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		if !h.checkpointTransitionRecoveryRequest(w, r, "admin") {
			t.Fatal("cancel route not recognized")
		}
		if w.Code != 400 || w.Body.String() != `{"error":"invalid_request","reason":"transition_cancel_acknowledgement_required"}`+"\n" {
			t.Fatalf("missing acknowledgement: %d %s", w.Code, w.Body.String())
		}
	}
	// A non-boolean flag is not an acknowledgement either.
	r := httptest.NewRequest("POST", path, strings.NewReader(`{"key":"cancel","checkpoint_id":"`+strings.Repeat("b", 32)+`","command_sha256":"`+strings.Repeat("c", 64)+`","acknowledge_closed_unrun":"true"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	if !h.checkpointTransitionRecoveryRequest(w, r, "admin") || w.Code != 400 {
		t.Fatalf("string acknowledgement: %d %s", w.Code, w.Body.String())
	}
}
