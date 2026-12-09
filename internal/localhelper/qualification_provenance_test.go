package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type provenanceRuntimeFake struct {
	persistentRuntime
	calls int
}

func (f *provenanceRuntimeFake) LookupQualificationProvenance(context.Context, string) (hostruntime.QualificationProvenance, error) {
	f.calls++
	return hostruntime.QualificationProvenance{}, hostruntime.ErrNotFound
}
func (f *provenanceRuntimeFake) AcceptQualificationProvenance(_ context.Context, c hostruntime.QualificationProvenanceAcceptance, g executiongrant.Grant, _ string) (hostruntime.AcceptedQualificationProvenance, error) {
	f.calls++
	return hostruntime.AcceptedQualificationProvenance{Version: 1, Acceptance: c, Grant: g}, nil
}
func TestQualificationProvenanceHelperScopeAndExactRequest(t *testing.T) {
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	for _, kind := range []string{"accept", "lookup-missing", "wrong-node", "wrong-scope", "expired", "mixed", "unknown-field", "query", "historical"} {
		t.Run(kind, func(t *testing.T) {
			now := time.Now().UTC()
			c := hostruntime.QualificationProvenanceAcceptance{Version: 1, NodeID: "node", ChallengeID: strings.Repeat("a", 32), Epoch: 1, GenerationSHA256: strings.Repeat("b", 64), ReceiptSHA256: strings.Repeat("c", 64), ProvenanceSHA256: strings.Repeat("d", 64), AcceptedAt: now.Add(-time.Minute), ValidUntil: now.Add(14 * time.Minute)}
			scope := executiongrant.QualificationProvenanceAcceptScope
			issued := now
			until := now.Add(30 * time.Second)
			if kind == "wrong-node" {
				c.NodeID = "other"
			}
			if kind == "wrong-scope" {
				scope = executiongrant.CheckpointResumeScope
			}
			if kind == "expired" {
				issued = now.Add(-31 * time.Second)
				until = now.Add(-time.Second)
			}
			g, e := signer.SignCheckpoint(scope, c.SHA256(), c.NodeID, c.GenerationSHA256, c.ChallengeID, issued, until)
			if e != nil {
				t.Fatal(e)
			}
			input := QualificationProvenanceRequest{Operation: "accept", Acceptance: &c, Grant: &g}
			if kind == "lookup-missing" {
				input = QualificationProvenanceRequest{Operation: "lookup", ChallengeID: c.ChallengeID}
			}
			if kind == "mixed" {
				input.ChallengeID = c.ChallengeID
			}
			raw, _ := json.Marshal(input)
			if kind == "unknown-field" {
				raw = append(raw[:len(raw)-1], []byte(`,"extra":true}`)...)
			}
			path := qualificationProvenancePath
			if kind == "query" {
				path += "?extra=1"
			}
			request := httptest.NewRequest("POST", path, bytes.NewReader(raw))
			request.Header.Set("Content-Type", "application/json")
			fake := &provenanceRuntimeFake{}
			handler := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: "node", PublicKey: signer.PublicKey()}}
			if kind == "historical" {
				handler.historicalGeneration = c.GenerationSHA256
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			positive := kind == "accept" || kind == "lookup-missing"
			if positive && (response.Code != 200 || fake.calls != 1) {
				t.Fatal("accepted route", response.Code, fake.calls)
			}
			if !positive && (response.Code < 400 || fake.calls != 0) {
				t.Fatal("untrusted request reached executor", response.Code, fake.calls)
			}
		})
	}
}
