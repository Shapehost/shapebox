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

func ordinaryRepairHelperCommand() hostruntime.OrdinaryResumeRecoveryRepairCommand {
	b := ordinaryHelperCommand()
	b.Resume.IssuedAt = b.Resume.IssuedAt.Add(-time.Minute)
	b.Prepared.PreparedAtUTC = b.Prepared.PreparedAtUTC.Add(-time.Minute)
	b.Prepared.CommandSHA256 = b.Resume.SHA256()
	b.Launched.LaunchedAt = b.Launched.LaunchedAt.Add(-time.Minute)
	b.Launched.PreparedSHA256, _ = b.Prepared.SHA256()
	identity := b.Resume.ResumeIdentity()
	b.ExpectedOwnership.Resume = &identity
	b.IssuedAt = b.IssuedAt.Add(-time.Minute)
	b.NotBefore = b.NotBefore.Add(-time.Minute)
	return hostruntime.OrdinaryResumeRecoveryRepairCommand{Version: 1, Sequence: 1, RepairID: strings.Repeat("8", 32), Command: b, PriorExecutionSHA256: strings.Repeat("7", 64), IssuedAt: b.NotBefore, NotBefore: b.NotBefore.Add(hostruntime.OrdinaryResumeRecoveryGrantDrain)}
}
func ordinaryRepairHelperPreparation(q hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest) hostruntime.OrdinaryResumeRecoveryRepairPreparation {
	return hostruntime.OrdinaryResumeRecoveryRepairPreparation{Version: 1, RepairSHA256: q.Repair.SHA256(), RequestSHA256: q.SHA256(), Preparation: ordinaryHelperPreparation(q.Request)}
}

type ordinaryRepairHelperFake struct {
	runtimeFake
	committed *hostruntime.OrdinaryResumeRecoveryRepairResult
	calls     int
	bad       bool
}

func (f *ordinaryRepairHelperFake) PrepareOrdinaryResumeRecoveryRepair(_ context.Context, q hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest, _ string) (hostruntime.OrdinaryResumeRecoveryRepairPreparation, error) {
	f.calls++
	p := ordinaryRepairHelperPreparation(q)
	if f.bad {
		p.RequestSHA256 = strings.Repeat("b", 64)
	}
	return p, nil
}
func (f *ordinaryRepairHelperFake) ExecuteOrdinaryResumeRecoveryRepair(ctx context.Context, e hostruntime.OrdinaryResumeRecoveryRepairExecution) (hostruntime.OrdinaryResumeRecoveryRepairResult, error) {
	f.calls++
	base := ordinaryHelperFake{bad: f.bad}
	r, err := base.ExecuteOrdinaryResumeRecovery(ctx, e.OrdinaryExecution())
	out := hostruntime.OrdinaryResumeRecoveryRepairResult{Version: 1, Execution: e, Recovery: r}
	f.committed = &out
	return out, err
}
func (f *ordinaryRepairHelperFake) LookupOrdinaryResumeRecoveryRepair(context.Context, hostruntime.OrdinaryResumeRecoveryRepairCommand) (hostruntime.OrdinaryResumeRecoveryRepairResult, bool, error) {
	f.calls++
	if f.committed != nil {
		return *f.committed, true, nil
	}
	return hostruntime.OrdinaryResumeRecoveryRepairResult{}, false, nil
}
func TestOrdinaryRecoveryRepairHelperSeparatesInventoryAndMutationAuthority(t *testing.T) {
	for _, action := range []string{"ordinary-resume-recovery-repair-prepare", "ordinary-resume-recovery-repair"} {
		for _, kind := range []string{"valid", "wrong_scope", "wrong_hash", "expired", "wrong_node", "changed_inventory", "invalid_result", "historical_match", "historical_wrong"} {
			t.Run(action+"/"+kind, func(t *testing.T) {
				c := ordinaryRepairHelperCommand()
				now := time.Now().UTC()
				if !c.Valid() {
					t.Fatal("invalid command fixture")
				}
				q := hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest{Version: 1, Repair: c, Request: hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c.Command, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}}
				p := ordinaryRepairHelperPreparation(q)
				x := hostruntime.OrdinaryResumeRecoveryRepairExecution{Repair: c, Preparation: p}
				scope, hash := executiongrant.OrdinaryResumeRecoveryRepairPrepareScope, q.SHA256()
				if action == "ordinary-resume-recovery-repair" {
					scope, hash = executiongrant.OrdinaryResumeRecoveryRepairScope, x.SHA256()
				}
				if kind == "wrong_scope" {
					if action == "ordinary-resume-recovery-repair" {
						scope = executiongrant.OrdinaryResumeRecoveryRepairPrepareScope
					} else {
						scope = executiongrant.OrdinaryResumeRecoveryRepairScope
					}
				}
				if kind == "wrong_hash" {
					hash = strings.Repeat("f", 64)
				}
				key, _ := executiongrant.GenerateKey()
				signer, _ := executiongrant.NewSigner(key)
				issued, expires := now, now.Add(25*time.Second)
				if kind == "expired" {
					issued, expires = now.Add(-20*time.Second), now.Add(-time.Second)
				}
				node := c.Command.Resume.Manifest.Source.NodeID
				if kind == "wrong_node" {
					node = "foreign"
				}
				grant, err := signer.SignCheckpoint(scope, hash, node, c.Command.Resume.Identity.NodeGenerationSHA256, c.RepairID, issued, expires)
				if err != nil {
					t.Fatal(err)
				}
				if kind == "changed_inventory" {
					x.Preparation.Preparation.InventorySHA256 = strings.Repeat("b", 64)
					q.Request.ExpiresAt = q.Request.ExpiresAt.Add(-time.Second)
				}
				var in any = ordinaryResumeRecoveryRepairPrepareRequest{q, grant}
				if action == "ordinary-resume-recovery-repair" {
					in = ordinaryResumeRecoveryRepairExecuteRequest{x, grant}
				}
				raw, _ := json.Marshal(in)
				fake := &ordinaryRepairHelperFake{bad: kind == "invalid_result"}
				h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Command.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
				if kind == "historical_match" {
					h.historicalGeneration = c.Command.Resume.Identity.NodeGenerationSHA256
				}
				if kind == "historical_wrong" {
					h.historicalGeneration = strings.Repeat("f", 64)
				}
				request := httptest.NewRequest("POST", checkpointPrefix+action, bytes.NewReader(raw))
				request.Header.Set("Content-Type", "application/json")
				response := &ordinaryDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
				h.ServeHTTP(response, request)
				if action == "ordinary-resume-recovery-repair-prepare" && (kind == "valid" || kind == "historical_match" || kind == "invalid_result") {
					if !response.deadline.Equal(q.Request.ExpiresAt) {
						t.Fatal("preparation response deadline is not signed expiry")
					}
				} else if !response.deadline.IsZero() {
					t.Fatal("ordinary or unauthorized request extended deadline")
				}
				if kind == "valid" || kind == "historical_match" {
					if response.Code != 200 || fake.calls != 1 {
						t.Fatalf("%d %s calls=%d", response.Code, response.Body.String(), fake.calls)
					}
				} else {
					if response.Code == 200 {
						t.Fatal("invalid accepted")
					}
					if kind != "invalid_result" && fake.calls != 0 {
						t.Fatal("unauthorized manager invocation")
					}
				}
			})
		}
	}
}
