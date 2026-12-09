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

type transitionCollectHelperFake struct {
	runtimeFake
	calls  int
	bad    bool
	result *hostruntime.TransitionCollectResult
}

func (f *transitionCollectHelperFake) CollectTransitionCheckpoint(_ context.Context, c hostruntime.TransitionCollectCommand) (hostruntime.TransitionCollectResult, error) {
	f.calls++
	r := transitiontest.CollectResult(c, time.Now().UTC())
	if f.bad {
		r.ArtifactsRemoved = false
	}
	f.result = &r
	return r, nil
}
func (f *transitionCollectHelperFake) LookupTransitionCheckpointCollect(_ context.Context, c hostruntime.TransitionCollectCommand) (hostruntime.TransitionCollectResult, bool, error) {
	f.calls++
	if f.result != nil {
		return *f.result, true, nil
	}
	return hostruntime.TransitionCollectResult{}, false, nil
}
func TestTransitionCollectHelperAuthorityAndLookup(t *testing.T) {
	for _, mode := range []string{"valid", "wrong_scope", "wrong_hash", "wrong_node", "wrong_generation", "expired", "invalid_receipt"} {
		t.Run(mode, func(t *testing.T) {
			c, _ := transitiontest.Collect()
			now := time.Now().UTC()
			issued, until := now, now.Add(20*time.Second)
			if mode == "expired" {
				issued, until = now.Add(-25*time.Second), now.Add(-time.Second)
			}
			x := hostruntime.TransitionCollectExecution{Version: 1, Command: c, DeliveryID: strings.Repeat("a", 32), IssuedAt: issued, ExpiresAt: until}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			scope, hash, node, generation := executiongrant.CheckpointTransitionCollectScope, x.SHA256(), c.Resume.Command.Manifest.Source.NodeID, c.Resume.Command.Identity.NodeGenerationSHA256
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
			fake := &transitionCollectHelperFake{bad: mode == "invalid_receipt"}
			h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Resume.Command.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, historicalGeneration: c.Resume.Command.Identity.NodeGenerationSHA256}
			raw, _ := json.Marshal(TransitionCollectRequest{x, g})
			req := httptest.NewRequest("POST", checkpointPrefix+"transition-collect", bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if mode == "valid" {
				if w.Code != 200 || fake.calls != 1 {
					t.Fatal(w.Code, w.Body.String(), fake.calls)
				}
				raw, _ = json.Marshal(c)
				req = httptest.NewRequest("POST", checkpointPrefix+"transition-collect-lookup", bytes.NewReader(raw))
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
