package localhelper

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/allowretryfixture"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// INS-16: a control plane can still have the prior generation on file.
// Change only local resource evidence after the last successful observation.
func TestResourceEnvelopeDriftAfterObservation(t *testing.T) {
	observation := func(change func(*hostruntime.ResourceEnvelope)) hostruntime.GenerationObservation {
		g := runtimeObservation()
		envelope := allowretryfixture.LargestReceipt().HostGeneration.ResourceEnvelope
		envelope.NodeExecutableSHA256 = g.Generation.HelperSHA256
		if change != nil {
			change(envelope)
		}
		g.Generation.ResourceEnvelope = envelope
		g.SHA256 = g.Generation.SHA256()
		return g
	}
	baseline := observation(nil)
	if !baseline.Valid() {
		t.Fatal("invalid baseline")
	}
	// The ancestor still covers all reserves. The policy pin alone cannot
	// distinguish this compatible change from the original generation.
	ancestor := observation(func(r *hostruntime.ResourceEnvelope) {
		for i, c := range r.Cgroups {
			if c.Path == "/system.slice" {
				r.Cgroups[i].MemoryMax = strconv.FormatUint(r.HostTotalBytes, 10)
			}
		}
	})
	if !ancestor.Valid() || ancestor.SHA256 == baseline.SHA256 || ancestor.Generation.ResourceEnvelope.PolicySHA256() != baseline.Generation.ResourceEnvelope.PolicySHA256() {
		t.Fatal("expected a different valid generation under the same policy")
	}
	// The installed rehearsal changed the node leaf by one page.
	leaf := observation(func(r *hostruntime.ResourceEnvelope) {
		for i, c := range r.Cgroups {
			if c.Path == "/system.slice/shapebox-node.service" {
				r.Cgroups[i].MemoryMax = strconv.FormatUint(r.Policy.Node.MemoryMaxBytes+4096, 10)
			}
		}
	})
	if leaf.Valid() {
		t.Fatal("accepted a node limit above policy")
	}

	signer := sec15Signer(t)
	for _, tc := range []struct {
		name     string
		observed hostruntime.GenerationObservation
		err      error
	}{
		{"compatible ancestor change", ancestor, nil},
		{"node limit changed", leaf, nil},
		{"envelope absent", runtimeObservation(), nil},
		{"observation failed", hostruntime.GenerationObservation{}, errors.New("resource observation unavailable")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			drift := false
			observe := fleetProfileGeneration(coalesceGeneration(func(context.Context) (hostruntime.GenerationObservation, error) {
				reads++
				if drift {
					return tc.observed, tc.err
				}
				return baseline, nil
			}))
			previous, err := observe(t.Context())
			if err != nil || !previous.Valid() {
				t.Fatal("initial observation failed", err)
			}
			c := runtimeCreateCommand(t, previous)
			grant, err := signer.Sign(c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			request := RuntimeStartRequest{Command: c, Grant: grant}
			manager := &profileRuntimeFake{runtimeFake: &runtimeFake{}}
			h := &runtimeHandler{manager: manager, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}, generation: observe}
			const start = "/v1/linux-runtime/start"
			drift = true
			w := sec15Post(h, start, request)
			if w.Code != http.StatusConflict || strings.TrimSpace(w.Body.String()) != "runtime generation changed" || manager.starts != 0 || reads != 2 {
				t.Fatalf("drift: status %d, starts %d, observations %d", w.Code, manager.starts, reads)
			}
			// An unrelated historical operation must still reach the cleanup path.
			old := strings.Repeat("9", 32)
			w = sec15Post(h, "/v1/linux-runtime/stop", map[string]string{"operation_id": old})
			if w.Code != http.StatusOK || manager.stopped != old || reads != 2 {
				t.Fatalf("historical stop: status %d, observations %d", w.Code, reads)
			}
			// The next check sees the restored baseline. The same still-valid
			// request now reaches the manager, ruling out an invalid test command.
			drift = false
			w = sec15Post(h, start, request)
			if w.Code != http.StatusOK || manager.starts != 1 || reads != 3 {
				t.Fatalf("restored: status %d, starts %d, observations %d", w.Code, manager.starts, reads)
			}
		})
	}
}
