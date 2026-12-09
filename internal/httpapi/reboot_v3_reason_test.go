package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// TestRebootV3RefusalReasonInBody (#464 review): the control plane's typed
// version 3 refusal keeps its class's status and error code and names the
// reason in the JSON body. Every other machine error body is unchanged.
func TestRebootV3RefusalReasonInBody(t *testing.T) {
	raw, e := os.ReadFile("../hostruntime/testdata/reboot-v3-contract.json")
	if e != nil {
		t.Fatal(e)
	}
	var v3 machines.RebootRegistration
	if e = json.Unmarshal(raw, &v3); e != nil || v3.Registration.Version != hostruntime.RebootRegistrationVersion3 {
		t.Fatal("version 3 contract fixture", e)
	}
	// The real C1 gate refuses before any database access, so a zero store
	// yields the production error value of the input class.
	input := (&machines.Store{}).RegisterRebootRoot(context.Background(), "admin", v3)
	if !errors.Is(input, machines.ErrInvalid) {
		t.Fatal("C1 did not refuse with the input class", input)
	}
	// The stored-row class (C2) is pinned by TestRebootCPV3GateClasses; here
	// only its HTTP mapping is under test.
	stored := fmt.Errorf("%w: %w", machines.ErrConflict, &machines.RebootVersionRefusal{Reason: hostruntime.RebootRefusalV3Unsupported, Artifact: "registration"})
	for _, c := range []struct {
		name   string
		err    error
		status int
		body   string
	}{
		{"v3 input", input, 400, `{"error":"invalid_request","reason":"reboot_registration_v3_unsupported"}`},
		{"v3 stored", stored, 409, `{"error":"conflict","reason":"reboot_registration_v3_unsupported"}`},
		{"v1/v2 invalid unchanged", machines.ErrInvalid, 400, `{"error":"invalid_request"}`},
		{"v1/v2 conflict unchanged", machines.ErrConflict, 409, `{"error":"conflict"}`},
		{"unclassed refusal is not exposed", &machines.RebootVersionRefusal{Reason: "x"}, 503, `{"error":"temporarily_unavailable"}`},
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
