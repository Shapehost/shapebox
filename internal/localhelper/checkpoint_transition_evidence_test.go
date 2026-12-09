package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
	"net/http/httptest"
	"strings"
	"testing"
)

type evidenceRuntimeFake struct {
	persistentRuntime
	calls int
	e     hostruntime.CheckpointTransitionEvidence
}

func (f *evidenceRuntimeFake) AssembleTransitionEvidence(context.Context, hostruntime.TransitionEvidenceRequest, string, hostruntime.PolicyObserver) (hostruntime.CheckpointTransitionEvidence, error) {
	f.calls++
	return f.e, nil
}
func TestTransitionEvidenceHelperExactBoundary(t *testing.T) {
	for _, kind := range []string{"valid", "foreign", "query", "rawpath", "historical", "unknown", "bad-response"} {
		t.Run(kind, func(t *testing.T) {
			collect, _ := transitiontest.Collect()
			c := collect.Resume.Command
			q := hostruntime.TransitionEvidenceRequest{Version: 1, NodeID: c.Evidence.NodeID, Manifest: c.Manifest, PriorOwnership: c.PriorOwnership, Policy: c.Policy, SourceChallengeID: strings.Repeat("a", 32), TargetChallengeID: strings.Repeat("b", 32)}
			manager := &evidenceRuntimeFake{e: c.Evidence}
			h := &runtimeHandler{manager: manager, trust: RuntimeTrust{NodeID: q.NodeID}, transitionPolicy: func(context.Context, string) (string, error) { return "", nil }}
			if kind == "foreign" {
				h.trust.NodeID = "foreign"
			}
			if kind == "historical" {
				h.historicalGeneration = "old"
			}
			if kind == "bad-response" {
				manager.e.PolicySHA256 = strings.Repeat("f", 64)
			}
			raw, _ := json.Marshal(q)
			if kind == "unknown" {
				raw = append(raw[:len(raw)-1], []byte(`,"source":{}}`)...)
			}
			request := httptest.NewRequest("POST", transitionEvidencePath, bytes.NewReader(raw))
			request.Header.Set("Content-Type", "application/json")
			if kind == "query" {
				request.URL.RawQuery = "x=1"
			}
			if kind == "rawpath" {
				request.URL.RawPath = transitionEvidencePath
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request)
			if kind == "valid" {
				if w.Code != 200 || manager.calls != 1 {
					t.Fatalf("valid %d %s", w.Code, w.Body.String())
				}
			} else if w.Code == 200 {
				t.Fatal("unsafe helper request accepted")
			}
			if kind != "valid" && kind != "bad-response" && manager.calls != 0 {
				t.Fatal("rejected request reached manager")
			}
		})
	}
}
