package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type transitionObservationHelperFake struct {
	runtimeFake
	calls  int
	signer *executiongrant.Signer
	bad    bool
}

func (f *transitionObservationHelperFake) ObserveTransitionOwnership(_ context.Context, q hostruntime.TransitionOwnershipObservationRequest, _ string) (hostruntime.TransitionOwnershipObservationResult, error) {
	f.calls++
	r := transitiontest.ObservationResult(q, f.signer, time.Now().UTC())
	if f.bad {
		r.ExitProofSHA256 = strings.Repeat("f", 64)
	}
	return r, nil
}
func TestTransitionObservationHelperExactFreshAuthority(t *testing.T) {
	for _, mode := range []string{"valid", "wrong_scope", "wrong_hash", "wrong_node", "wrong_generation", "expired", "wrong_historical_issuer", "invalid_result"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now().UTC()
			if mode == "expired" {
				now = now.Add(-time.Minute)
			}
			q := transitiontest.Observation(now)
			c := q.Resume.Command
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			historical := signer
			if mode == "wrong_historical_issuer" {
				k, _ := executiongrant.GenerateKey()
				historical, _ = executiongrant.NewSigner(k)
			}
			fake := &transitionObservationHelperFake{signer: historical, bad: mode == "invalid_result"}
			h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, historicalGeneration: c.Identity.NodeGenerationSHA256}
			scope, hash, node, gen := executiongrant.CheckpointTransitionOwnershipObservationScope, q.SHA256(), c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256
			switch mode {
			case "wrong_scope":
				scope = executiongrant.CheckpointTransitionTerminalScope
			case "wrong_hash":
				hash = strings.Repeat("f", 64)
			case "wrong_node":
				node = "other"
			case "wrong_generation":
				gen = strings.Repeat("f", 64)
			}
			g, e := signer.SignCheckpoint(scope, hash, node, gen, c.Identity.OperationID, q.IssuedAt, q.ExpiresAt)
			if e != nil {
				t.Fatal(e)
			}
			raw, _ := json.Marshal(TransitionOwnershipObservationRequest{q, g})
			req := httptest.NewRequest("POST", checkpointPrefix+"transition-ownership-observation", bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if mode == "valid" {
				if w.Code != 200 || fake.calls != 1 {
					t.Fatal(w.Code, w.Body.String())
				}
			} else if w.Code == 200 || mode != "wrong_historical_issuer" && mode != "invalid_result" && fake.calls != 0 {
				t.Fatal("invalid observation reached helper", mode, w.Code, fake.calls)
			}
		})
	}
}
