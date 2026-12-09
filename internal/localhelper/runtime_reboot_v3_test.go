package localhelper

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// TestRebootV3RefusedAtHelperBoundary: the helper IPC (server and client)
// refuses every version 3 retirement, preparation and collection with the
// typed reason, before any generation observation or helper request
// (docs/design/multi-generation-reboot-contract.md §7 step 2).
func TestRebootV3RefusedAtHelperBoundary(t *testing.T) {
	v3 := hostruntime.RebootRegistrationVersion3
	retirements := map[string]hostruntime.RebootRetirementExecution{
		"command":      {Command: hostruntime.RebootRetirementCommand{Version: v3}},
		"registration": {Command: hostruntime.RebootRetirementCommand{Version: 2, Registration: hostruntime.RecoveryRootRegistration{Version: v3}}},
		"graph":        {Command: hostruntime.RebootRetirementCommand{Version: 2}, Graph: hostruntime.RecoveryGraph{Version: v3}},
	}
	collections := map[string]hostruntime.RebootCollectionExecution{
		"command":      {Command: hostruntime.RebootCollectionCommand{Version: v3}},
		"registration": {Command: hostruntime.RebootCollectionCommand{Version: 1, Registration: hostruntime.RecoveryRootRegistration{Version: v3}}},
		"graph":        {Command: hostruntime.RebootCollectionCommand{Version: 1}, Graph: hostruntime.RecoveryGraph{Version: v3}},
	}
	observed := func(t *testing.T) func(context.Context) (hostruntime.GenerationObservation, error) {
		return func(context.Context) (hostruntime.GenerationObservation, error) {
			t.Fatal("generation observed for version 3 authority")
			return hostruntime.GenerationObservation{}, nil
		}
	}
	serve := func(t *testing.T, handler func(http.ResponseWriter, *http.Request), path string, body any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(raw)))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler(w, r)
		if w.Code != 400 || strings.TrimSpace(w.Body.String()) != hostruntime.RebootRefusalV3Unsupported {
			t.Fatalf("helper answered %d %q", w.Code, w.Body.String())
		}
	}
	typed := func(t *testing.T, e error) {
		t.Helper()
		var v *hostruntime.RebootVersionRefusal
		if !errors.As(e, &v) || v.Reason != hostruntime.RebootRefusalV3Unsupported || !errors.Is(e, hostruntime.ErrInvalid) {
			t.Fatal("client did not refuse version 3 typed", e)
		}
	}
	for name, in := range retirements {
		t.Run("retirement "+name, func(t *testing.T) {
			h := &runtimeHandler{rebootRecovery: &hostruntime.RebootRecoveryPolicy{}, generation: observed(t)}
			serve(t, h.serveRebootRetirement, rebootRetirementPath, in)
			_, e := RuntimeRebootRetirement(context.Background(), "/nonexistent.sock", in)
			typed(t, e)
		})
		t.Run("preparation "+name, func(t *testing.T) {
			// The manager is never reached: the gate refuses at decode.
			h := &runtimeHandler{rebootPreparations: &hostruntime.RebootPreparationManager{}}
			serve(t, h.serveRebootPrepared, rebootPreparePath, in)
			_, e := RuntimePrepareReboot(context.Background(), "/nonexistent.sock", in)
			typed(t, e)
		})
	}
	for name, in := range collections {
		t.Run("collection "+name, func(t *testing.T) {
			h := &runtimeHandler{rebootRecovery: &hostruntime.RebootRecoveryPolicy{}, generation: observed(t)}
			serve(t, h.serveRebootCollection, rebootCollectionPath, in)
			_, e := RuntimeRebootCollection(context.Background(), "/nonexistent.sock", in)
			typed(t, e)
		})
	}
}
