package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// TestRebootV3AuthorityRefusedBeforeHelper: version 3 retirement,
// preparation or collection authority from the control plane is refused with
// the typed reason before the helper is called and before completion
// (docs/design/multi-generation-reboot-contract.md §7 step 2).
func TestRebootV3AuthorityRefusedBeforeHelper(t *testing.T) {
	v3 := hostruntime.RebootRegistrationVersion3
	retirement := hostruntime.RebootRetirementExecution{Command: hostruntime.RebootRetirementCommand{Version: v3, OperationID: "op", Registration: hostruntime.RecoveryRootRegistration{Version: v3, NodeID: commandTestNode}}}
	collection := hostruntime.RebootCollectionExecution{Command: hostruntime.RebootCollectionCommand{Version: v3, OperationID: "op", Registration: hostruntime.RecoveryRootRegistration{Version: v3, NodeID: commandTestNode}}}
	var paths []string
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/nodes/recovery/authorize", "/v1/nodes/recovery/prepare-authorize":
			json.NewEncoder(w).Encode(retirement)
		case "/v1/nodes/recovery/collection/authorize":
			json.NewEncoder(w).Encode(collection)
		default:
			t.Errorf("unexpected route %s", r.URL.Path)
			http.Error(w, "unexpected", 400)
		}
	}))
	client := open()
	defer client.Close()
	client.cfg.HelperSocket = "/fixture/helper.sock"
	typed := func(t *testing.T, e error) {
		t.Helper()
		var v *hostruntime.RebootVersionRefusal
		if !errors.As(e, &v) || v.Reason != hostruntime.RebootRefusalV3Unsupported {
			t.Fatal("version 3 authority not refused typed", e)
		}
	}
	helper := func(t *testing.T) {
		t.Helper()
		t.Fatal("helper called with version 3 authority")
	}
	t.Run("retirement", func(t *testing.T) {
		_, e := client.ExecuteRebootRetirement(context.Background(), "op", func(context.Context, string, hostruntime.RebootRetirementExecution) (hostruntime.RebootRetirementResult, error) {
			helper(t)
			return hostruntime.RebootRetirementResult{}, nil
		})
		typed(t, e)
	})
	t.Run("preparation", func(t *testing.T) {
		_, e := client.ExecutePreparedRebootRetirement(context.Background(), "op", func(context.Context, string, hostruntime.RebootRetirementExecution) (hostruntime.RebootPreparation, error) {
			helper(t)
			return hostruntime.RebootPreparation{}, nil
		}, func(context.Context, string, hostruntime.RebootPreparedCommit) (hostruntime.RebootRetirementResult, error) {
			helper(t)
			return hostruntime.RebootRetirementResult{}, nil
		})
		typed(t, e)
	})
	t.Run("collection", func(t *testing.T) {
		raw, e := os.ReadFile("testdata/reboot-receipt.json")
		if e != nil {
			t.Fatal(e)
		}
		var receipt hostruntime.RebootRetirementReceipt
		if e = json.Unmarshal(raw, &receipt); e != nil {
			t.Fatal(e)
		}
		r := receipt.Command.Registration
		current := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: r.CurrentGeneration, SHA256: r.CurrentGenerationSHA256}
		if !current.Valid() {
			t.Fatal("observation fixture invalid")
		}
		observe := func(context.Context, string) (hostruntime.GenerationObservation, error) { return current, nil }
		_, e = client.ExecuteRebootCollection(context.Background(), "op", observe, func(context.Context, string, hostruntime.RebootCollectionExecution) (hostruntime.RebootCollectionResult, error) {
			helper(t)
			return hostruntime.RebootCollectionResult{}, nil
		})
		typed(t, e)
	})
	for _, p := range paths {
		if p == "/v1/nodes/recovery/complete" || p == "/v1/nodes/recovery/collection/complete" || p == "/v1/nodes/recovery/prepared-authorize" {
			t.Fatal("completion or further authority requested after a version 3 refusal", p)
		}
	}
}
