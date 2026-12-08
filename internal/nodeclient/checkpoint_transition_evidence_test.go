package nodeclient

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestTransitionPreparationAcceptanceExactBinding(t *testing.T) {
	for _, kind := range []string{"valid", "wrong-id", "wrong-node", "wrong-hash", "missing-accepted", "authority", "missing-authority", "unconfigured-node"} {
		t.Run(kind, func(t *testing.T) {
			command, _ := transitionNodeCommand(t)
			e := command.CheckpointTransition.Evidence
			id := strings.Repeat("a", 32)
			now := time.Now().UTC()
			posts := 0
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				posts++
				if r.URL.Path != "/v1/nodes/checkpoints/transition-preparation-accept" || len(r.TLS.PeerCertificates) == 0 {
					t.Error("incorrect mTLS endpoint")
				}
				var in struct {
					PreparationID  string `json:"preparation_id"`
					EvidenceSHA256 string `json:"evidence_sha256"`
				}
				if json.NewDecoder(r.Body).Decode(&in) != nil || in.PreparationID != id || in.EvidenceSHA256 != e.SHA256() {
					t.Error("changed selection")
				}
				p := machines.TransitionPreparation{ID: id, Evidence: e, ExpiresAt: now.Add(time.Minute), AcceptedAt: &now}
				switch kind {
				case "wrong-id":
					p.ID = strings.Repeat("b", 32)
				case "wrong-node":
					p.Evidence.NodeID = "foreign"
				case "wrong-hash":
					p.Evidence.PolicySHA256 = strings.Repeat("f", 64)
				case "missing-accepted":
					p.AcceptedAt = nil
				}
				response := map[string]any{"preparation": p, "execution_authorized": kind == "authority"}
				if kind == "missing-authority" {
					delete(response, "execution_authorized")
				}
				json.NewEncoder(w).Encode(response)
			}))
			c := open()
			defer c.Close()
			c.cfg.ExpectedNodeID = command.NodeID
			if kind == "unconfigured-node" {
				c.cfg.ExpectedNodeID = ""
			}
			_, err := c.AcceptTransitionPreparation(context.Background(), id, e.SHA256())
			if kind == "valid" && err != nil {
				t.Fatal(err)
			}
			if kind != "valid" && err == nil {
				t.Fatal("unsafe acceptance")
			}
			if kind == "unconfigured-node" && posts != 0 {
				t.Fatal("posted without installed node")
			}
		})
	}
}
func TestTransitionEvidenceInstalledSelection(t *testing.T) {
	command, _ := transitionNodeCommand(t)
	r := command.CheckpointTransition
	q := hostruntime.TransitionEvidenceRequest{Version: 1, NodeID: command.NodeID, Manifest: r.Manifest, PriorOwnership: r.PriorOwnership, Policy: r.Policy, SourceChallengeID: strings.Repeat("a", 32), TargetChallengeID: strings.Repeat("b", 32)}
	open, _ := commandClientFixture(t, http.NotFoundHandler())
	c := open()
	defer c.Close()
	c.cfg.ExpectedNodeID = command.NodeID
	c.cfg.HelperSocket = "/run/owned.sock"
	calls := 0
	assemble := func(_ context.Context, socket string, in hostruntime.TransitionEvidenceRequest) (hostruntime.CheckpointTransitionEvidence, error) {
		calls++
		if socket != c.cfg.HelperSocket || in.Manifest.SHA256() != q.Manifest.SHA256() {
			t.Fatal("selector changed")
		}
		return r.Evidence, nil
	}
	if _, err := c.AssembleTransitionEvidence(context.Background(), q, assemble); err != nil {
		t.Fatal(err)
	}
	q.NodeID = "foreign"
	if _, err := c.AssembleTransitionEvidence(context.Background(), q, assemble); err == nil || calls != 1 {
		t.Fatal("foreign node reached helper")
	}
}
