package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// ordinaryCleanupLateFake publishes its receipt at a chosen completion time and
// then holds the response until after the grant expired, reproducing the
// retained d03 cleanup (stamped 24.8 ms before expiry, published after it).
type ordinaryCleanupLateFake struct {
	ordinaryCleanupHelperFake
	stamp   func(hostruntime.OrdinaryResumeCleanupExecution) time.Time
	release time.Time
	err     error
	during  func()
}

func (f *ordinaryCleanupLateFake) ExecuteOrdinaryResumeCleanup(ctx context.Context, q hostruntime.OrdinaryResumeCleanupExecution) (hostruntime.OrdinaryResumeCleanupResult, error) {
	f.calls++
	r := hostruntime.OrdinaryResumeCleanupResult{Version: 1, Command: q.Command, Preparation: q.Preparation, ExecutionSHA256: q.SHA256(), PlanSHA256: q.Preparation.PlanSHA256, ChainSHA256: q.Command.ChainSHA256, CheckpointArtifactsRemoved: true, SourceCopiesRemoved: true, OriginalOwnerRemoved: true, Removed: q.Preparation.Amounts, CompletedAt: f.stamp(q)}
	f.committed = &r
	if f.during != nil {
		f.during()
	}
	time.Sleep(time.Until(f.release))
	if f.err != nil {
		return hostruntime.OrdinaryResumeCleanupResult{}, f.err
	}
	return r, nil
}

func TestOrdinaryCleanupHelperDecidesByReceiptNotResponseTime(t *testing.T) {
	for _, kind := range []string{"stamped_inside_grant", "stamped_at_grant_expiry", "stamped_before_grant", "executor_refused", "foreign_trust", "trust_rotated_during_execution", "stamped_after_preparation_expiry"} {
		t.Run(kind, func(t *testing.T) {
			c := ordinaryCleanupHelperCommand()
			now := time.Now().UTC()
			// The grant starts after preparation (within the 5 s issue skew), so
			// only the grant's own issue bound refuses a receipt stamped before it.
			issued := now.Add(100 * time.Millisecond)
			expires := issued.Add(300 * time.Millisecond)
			q := hostruntime.OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
			if kind == "stamped_after_preparation_expiry" {
				// The preparation ends before the grant, so the execution
				// window is the preparation's, not the grant's.
				q.ExpiresAt = expires.Add(-100 * time.Millisecond)
			}
			x := hostruntime.OrdinaryResumeCleanupExecution{Command: c, Preparation: ordinaryCleanupHelperPreparation(q)}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			grant, err := signer.SignCheckpoint(executiongrant.OrdinaryResumeCleanupScope, x.SHA256(), c.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID, c.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
			if err != nil {
				t.Fatal(err)
			}
			fake := &ordinaryCleanupLateFake{release: grant.Payload.ExpiresAt.Add(100 * time.Millisecond)}
			fake.stamp = func(hostruntime.OrdinaryResumeCleanupExecution) time.Time {
				switch kind {
				case "stamped_at_grant_expiry":
					return grant.Payload.ExpiresAt
				case "stamped_before_grant":
					return grant.Payload.IssuedAt.Add(-time.Nanosecond)
				case "stamped_after_preparation_expiry":
					return x.Preparation.ExpiresAt
				}
				return grant.Payload.ExpiresAt.Add(-time.Nanosecond)
			}
			if kind == "executor_refused" {
				fake.err = errors.New("lost before receipt")
				fake.committed = nil
			}
			trust := RuntimeTrust{NodeID: c.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}
			h := runtimeHandler{manager: fake, trust: trust}
			if kind == "foreign_trust" {
				// The receipt time binding never replaces the signature binding.
				other, _ := executiongrant.GenerateKey()
				otherSigner, _ := executiongrant.NewSigner(other)
				h.trust.PublicKey = otherSigner.PublicKey()
			}
			if kind == "trust_rotated_during_execution" {
				// Re-verification at the receipt's time still binds the
				// helper's current trust, not only the request-time trust.
				other, _ := executiongrant.GenerateKey()
				otherSigner, _ := executiongrant.NewSigner(other)
				fake.during = func() { h.trust.PublicKey = otherSigner.PublicKey() }
			}
			raw, _ := json.Marshal(ordinaryResumeCleanupExecuteRequest{x, grant})
			request := httptest.NewRequest("POST", checkpointPrefix+"ordinary-resume-cleanup", bytes.NewReader(raw))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			h.ServeHTTP(response, request)
			if !time.Now().After(grant.Payload.ExpiresAt) && kind != "foreign_trust" {
				t.Fatal("response was built before the grant expired; fixture does not exercise CKP-18")
			}
			if kind == "stamped_inside_grant" {
				var got hostruntime.OrdinaryResumeCleanupResult
				if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &got) != nil || fake.committed == nil || got.SHA256() != fake.committed.SHA256() {
					t.Fatalf("durable receipt completed inside its grant refused after expiry: %d %s", response.Code, response.Body.String())
				}
				return
			}
			if response.Code == 200 {
				t.Fatalf("%s accepted: %s", kind, response.Body.String())
			}
			if kind == "foreign_trust" && fake.calls != 0 {
				t.Fatal("foreign grant reached executor")
			}
		})
	}
}
