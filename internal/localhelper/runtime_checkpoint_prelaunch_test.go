package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func helperPrelaunchFixture() (hostruntime.CheckpointResumeRefusalProbe, hostruntime.CheckpointAbortCommand) {
	_, _, c := helperRecoveryCommands()
	c.MachineCommandSHA256 = strings.Repeat("7", 64)
	now := time.Now().UTC()
	q := hostruntime.CheckpointResumeRefusalProbe{Version: 1, ChallengeID: strings.Repeat("8", 32), Resume: c, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(20 * time.Second)}
	current := c.CurrentCompatibility
	current.MicrocodeFingerprintSHA256 = strings.Repeat("3", 64)
	source := c.Manifest.Source
	exit := checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: source.StartOperationID, CommandSHA256: source.StartCommandSHA256, HostBootID: c.CurrentCompatibility.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 2}, ReceiptSHA256: strings.Repeat("6", 64), ExitedAt: c.Manifest.CreatedAt.Add(time.Second)}
	refusal := hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), CurrentCompatibility: current, SourceExit: exit, OwnershipRevision: 1, ObservedAt: now, Classification: hostruntime.CheckpointResumeRefusalClassification}
	return q, hostruntime.CheckpointAbortCommand{Version: 1, OperationID: strings.Repeat("9", 32), Resume: c, Refusal: refusal, IssuedAt: now}
}

type prelaunchHelperFake struct {
	runtimeFake
	calls int
	bad   bool
}

func (f *prelaunchHelperFake) ProbeCheckpointResumeRefusal(_ context.Context, q hostruntime.CheckpointResumeRefusalProbe) (hostruntime.CheckpointResumeRefusalResult, error) {
	f.calls++
	_, c := helperPrelaunchFixture()
	r := c.Refusal
	r.Probe = q
	r.RequestSHA256 = q.SHA256()
	if f.bad {
		r.Classification = "stopped"
	}
	return r, nil
}

// AbortCheckpointReceipt serves the handler; this fake's receipts are always fresh.
func (f *prelaunchHelperFake) AbortCheckpointReceipt(ctx context.Context, c hostruntime.CheckpointAbortCommand) (hostruntime.ExecutedReceipt[hostruntime.CheckpointAbortResult], error) {
	r, e := f.AbortCheckpoint(ctx, c)
	return hostruntime.ExecutedReceipt[hostruntime.CheckpointAbortResult]{Result: r}, e
}
func (f *prelaunchHelperFake) AbortCheckpoint(_ context.Context, c hostruntime.CheckpointAbortCommand) (hostruntime.CheckpointAbortResult, error) {
	f.calls++
	r := hostruntime.CheckpointAbortResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), SourceExit: c.Refusal.SourceExit, OwnershipRevision: 1, CompletedAt: time.Now().UTC()}
	if f.bad {
		r.FenceSHA256 = strings.Repeat("0", 64)
	}
	return r, nil
}
func (f *prelaunchHelperFake) LookupCheckpointAbort(context.Context, hostruntime.CheckpointAbortCommand) (hostruntime.CheckpointAbortResult, bool, error) {
	return hostruntime.CheckpointAbortResult{}, false, nil
}
func TestCheckpointPrelaunchHelperScopeAndResponse(t *testing.T) {
	for _, action := range []string{"refusal-probe", "abort"} {
		for _, kind := range []string{"valid", "wrong_scope", "wrong_command", "invalid_result"} {
			t.Run(action+"/"+kind, func(t *testing.T) {
				q, c := helperPrelaunchFixture()
				if !q.Valid() || !c.Valid() {
					t.Fatal("fixture")
				}
				key, _ := executiongrant.GenerateKey()
				signer, _ := executiongrant.NewSigner(key)
				scope, hash, op := executiongrant.CheckpointResumeRefusalProbeScope, q.SHA256(), q.Resume.Identity.OperationID
				if action == "abort" {
					scope, hash, op = executiongrant.CheckpointAbortScope, c.SHA256(), c.OperationID
				}
				if kind == "wrong_scope" {
					scope = executiongrant.CheckpointResumeScope
				}
				grant, e := signer.SignCheckpoint(scope, hash, c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, op, time.Now().UTC(), q.ExpiresAt)
				if e != nil {
					t.Fatal(e)
				}
				if kind == "wrong_command" {
					q.ChallengeID = strings.Repeat("2", 32)
					c.OperationID = strings.Repeat("2", 32)
				}
				var payload any = checkpointRefusalRequest{q, grant}
				if action == "abort" {
					payload = checkpointAbortRequest{c, grant}
				}
				raw, _ := json.Marshal(payload)
				fake := &prelaunchHelperFake{bad: kind == "invalid_result"}
				h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
					t.Fatal("prelaunch diagnosis/abort required fresh qualification")
					return hostruntime.GenerationObservation{}, nil
				}}
				req := httptest.NewRequest("POST", checkpointPrefix+action, bytes.NewReader(raw))
				req.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if kind == "valid" {
					if rec.Code != 200 || fake.calls != 1 {
						t.Fatal(rec.Code, rec.Body.String())
					}
				} else {
					if rec.Code == 200 {
						t.Fatal("invalid accepted")
					}
					if kind != "invalid_result" && fake.calls != 0 {
						t.Fatal("invalid authority reached helper")
					}
				}
			})
		}
	}
}
