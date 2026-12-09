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

type transitionCleanupHelperFake struct {
	runtimeFake
	calls  int
	bad    bool
	result *hostruntime.TransitionCleanupResult
}

func (f *transitionCleanupHelperFake) CleanupTransitionCheckpoint(_ context.Context, c hostruntime.TransitionCleanupCommand) (hostruntime.TransitionCleanupResult, error) {
	f.calls++
	r := transitiontest.CleanupResult(c, time.Now().UTC())
	if f.bad {
		r.ArtifactsRemoved = false
	}
	f.result = &r
	return r, nil
}
func (f *transitionCleanupHelperFake) LookupTransitionCheckpointCleanup(_ context.Context, c hostruntime.TransitionCleanupCommand) (hostruntime.TransitionCleanupResult, bool, error) {
	f.calls++
	if f.result != nil {
		return *f.result, true, nil
	}
	return hostruntime.TransitionCleanupResult{}, false, nil
}
func TestTransitionCleanupHelperAuthorityAndLookup(t *testing.T) {
	for _, mode := range []string{"large_graph", "valid", "wrong_scope", "wrong_hash", "wrong_node", "wrong_generation", "expired", "invalid_receipt"} {
		t.Run(mode, func(t *testing.T) {
			c := transitiontest.Cleanup()
			if mode == "large_graph" {
				c = transitiontest.LargeCleanup()
			}
			now := time.Now().UTC()
			issued, until := now, now.Add(20*time.Second)
			if mode == "expired" {
				issued, until = now.Add(-25*time.Second), now.Add(-time.Second)
			}
			x := hostruntime.TransitionCleanupExecution{Version: 1, Command: c, DeliveryID: strings.Repeat("a", 32), IssuedAt: issued, ExpiresAt: until}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			scope, hash, node, generation := executiongrant.CheckpointTransitionCleanupScope, x.SHA256(), c.NodeID, c.NodeGenerationSHA256
			switch mode {
			case "wrong_scope":
				scope = executiongrant.CheckpointTransitionTerminalScope
			case "wrong_hash":
				hash = strings.Repeat("f", 64)
			case "wrong_node":
				node = "other"
			case "wrong_generation":
				generation = strings.Repeat("f", 64)
			}
			g, e := signer.SignCheckpoint(scope, hash, node, generation, c.OperationID, issued, until)
			if e != nil {
				t.Fatal(e)
			}
			fake := &transitionCleanupHelperFake{bad: mode == "invalid_receipt"}
			h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}, historicalGeneration: c.NodeGenerationSHA256}
			raw, _ := json.Marshal(TransitionCleanupRequest{x, g})
			req := httptest.NewRequest("POST", checkpointPrefix+"transition-cleanup", bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if mode == "valid" || mode == "large_graph" {
				if w.Code != 200 || fake.calls != 1 {
					t.Fatal(w.Code, w.Body.String(), fake.calls)
				}
				raw, _ = json.Marshal(c)
				req = httptest.NewRequest("POST", checkpointPrefix+"transition-cleanup-lookup", bytes.NewReader(raw))
				req.Header.Set("Content-Type", "application/json")
				w = httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != 200 {
					t.Fatal("exact lookup", w.Code, w.Body.String())
				}
			} else {
				if w.Code == 200 || mode != "invalid_receipt" && fake.calls != 0 {
					t.Fatal("invalid authority reached runtime", mode, w.Code, fake.calls)
				}
			}
		})
	}
}
