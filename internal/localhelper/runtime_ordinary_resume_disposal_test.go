package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type ordinaryDisposalDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *ordinaryDisposalDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func ordinaryDisposalHelperCommand() hostruntime.OrdinaryResumeDisposalCommand {
	c := ordinaryHelperCommand()
	now := time.Now().UTC()
	q := hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	p := ordinaryHelperPreparation(q)
	e := hostruntime.OrdinaryResumeRecoveryExecution{Command: c, Preparation: p}
	r := hostruntime.OrdinaryResumeRecoveryResult{Version: 1, Command: c, Preparation: p, ExecutionSHA256: e.SHA256(), FenceSHA256: c.FenceSHA256(), ProcessInventorySHA256: strings.Repeat("a", 64), ResourceInventorySHA256: strings.Repeat("b", 64), OriginalExecutorsAbsent: true, ResourcesDrained: true, PayloadPreserved: true, CompletedAt: time.Now().UTC()}
	return hostruntime.OrdinaryResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("6", 32), Recovery: r, HelperSHA256: c.RecoveryHelperSHA256, IssuedAt: time.Now().UTC()}
}
func ordinaryDisposalHelperPreparation(q hostruntime.OrdinaryResumeDisposalPreparationRequest) hostruntime.OrdinaryResumeDisposalPreparation {
	now := time.Now().UTC()
	p := q.Command.Recovery.Command.Prepared
	return hostruntime.OrdinaryResumeDisposalPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("a", 64), QuarantineSHA256: strings.Repeat("b", 64), Executor: hostruntime.OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: p.BootID, Process: hostruntime.ProcessIdentity{PID: 125, StartTicks: 46}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 10}, HelperSHA256: q.Command.HelperSHA256, ObservedAt: now}, RootBytes: p.RootSize, DataBytes: p.DataSize, PreparedAt: now, ExpiresAt: q.ExpiresAt, Repair: q.Repair}
}

type ordinaryDisposalHelperFake struct {
	committed *hostruntime.OrdinaryResumeDisposalResult
	runtimeFake
	calls int
	bad   bool
}

func (f *ordinaryDisposalHelperFake) PrepareOrdinaryResumeDisposal(_ context.Context, q hostruntime.OrdinaryResumeDisposalPreparationRequest) (hostruntime.OrdinaryResumeDisposalPreparation, error) {
	f.calls++
	p := ordinaryDisposalHelperPreparation(q)
	if f.bad {
		p.RequestSHA256 = strings.Repeat("b", 64)
	}
	return p, nil
}
func (f *ordinaryDisposalHelperFake) ExecuteOrdinaryResumeDisposal(_ context.Context, q hostruntime.OrdinaryResumeDisposalExecution) (hostruntime.OrdinaryResumeDisposalResult, error) {
	f.calls++
	r := hostruntime.OrdinaryResumeDisposalResult{Version: 1, Command: q.Command, Preparation: q.Preparation, ExecutionSHA256: q.SHA256(), TerminalFenceSHA256: q.Command.Recovery.FenceSHA256, QuarantineSHA256: q.Preparation.QuarantineSHA256, ObjectsRemoved: true, SourcePayloadPreserved: true, CheckpointPayloadPreserved: true, RemovedRootBytes: q.Preparation.RootBytes, RemovedDataBytes: q.Preparation.DataBytes, ReleasedCopyDiskMiB: q.Command.CopyBudgetMiB(), CompletedAt: time.Now().UTC()}
	if f.bad {
		r.Preparation.InventorySHA256 = strings.Repeat("c", 64)
	}
	f.committed = &r
	return r, nil
}
func (f *ordinaryDisposalHelperFake) LookupOrdinaryResumeDisposal(context.Context, hostruntime.OrdinaryResumeDisposalCommand) (hostruntime.OrdinaryResumeDisposalResult, bool, error) {
	f.calls++
	if f.committed != nil {
		return *f.committed, true, nil
	}
	return hostruntime.OrdinaryResumeDisposalResult{}, false, nil
}

func TestOrdinaryDisposalHelperSeparatesInventoryAndMutationAuthority(t *testing.T) {
	for _, action := range []string{"ordinary-resume-disposal-prepare", "ordinary-resume-disposal"} {
		for _, kind := range []string{"valid", "repair_valid", "repair_wrong_operation", "wrong_scope", "wrong_hash", "expired", "wrong_node", "changed_inventory", "invalid_result", "historical_match", "historical_wrong"} {
			t.Run(action+"/"+kind, func(t *testing.T) {
				c := ordinaryDisposalHelperCommand()
				now := time.Now().UTC()
				if !c.Valid() {
					t.Fatal("invalid command fixture")
				}
				q := hostruntime.OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
				if strings.HasPrefix(kind, "repair_") {
					q.Repair = hostruntime.OrdinaryResumeDisposalRepair{Generation: 1, OperationID: strings.Repeat("9", 32), PriorExecutionSHA256: strings.Repeat("8", 64)}
				}
				p := ordinaryDisposalHelperPreparation(q)
				x := hostruntime.OrdinaryResumeDisposalExecution{Command: c, Preparation: p}
				scope, hash := executiongrant.OrdinaryResumeDisposalPrepareScope, q.SHA256()
				if action == "ordinary-resume-disposal" {
					scope, hash = executiongrant.OrdinaryResumeDisposalScope, x.SHA256()
				}
				if kind == "wrong_scope" {
					if action == "ordinary-resume-disposal" {
						scope = executiongrant.OrdinaryResumeDisposalPrepareScope
					} else {
						scope = executiongrant.OrdinaryResumeDisposalScope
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
				node := c.Recovery.Command.Resume.Manifest.Source.NodeID
				if kind == "wrong_node" {
					node = "foreign"
				}
				operation := c.OperationID
				if kind == "repair_valid" {
					operation = q.Repair.OperationID
				}
				grant, err := signer.SignCheckpoint(scope, hash, node, c.Recovery.Command.Resume.Identity.NodeGenerationSHA256, operation, issued, expires)
				if err != nil {
					t.Fatal(err)
				}
				if kind == "changed_inventory" {
					x.Preparation.InventorySHA256 = strings.Repeat("b", 64)
					q.ExpiresAt = q.ExpiresAt.Add(-time.Second)
				}
				var in any = ordinaryResumeDisposalPrepareRequest{q, grant}
				if action == "ordinary-resume-disposal" {
					in = ordinaryResumeDisposalExecuteRequest{x, grant}
				}
				raw, _ := json.Marshal(in)
				fake := &ordinaryDisposalHelperFake{bad: kind == "invalid_result"}
				h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Recovery.Command.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
				if kind == "historical_match" {
					h.historicalGeneration = c.Recovery.Command.Resume.Identity.NodeGenerationSHA256
				}
				if kind == "historical_wrong" {
					h.historicalGeneration = strings.Repeat("f", 64)
				}
				request := httptest.NewRequest("POST", checkpointPrefix+action, bytes.NewReader(raw))
				request.Header.Set("Content-Type", "application/json")
				response := &ordinaryDisposalDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
				h.ServeHTTP(response, request)
				if action == "ordinary-resume-disposal-prepare" && (kind == "valid" || kind == "repair_valid" || kind == "historical_match" || kind == "invalid_result") {
					if !response.deadline.Equal(q.ExpiresAt) {
						t.Fatal("preparation response deadline is not signed expiry")
					}
				} else if !response.deadline.IsZero() {
					t.Fatal("ordinary or unauthorized request extended deadline")
				}
				if kind == "valid" || kind == "repair_valid" || kind == "historical_match" {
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

func (f *ordinaryDisposalHelperFake) InspectOrdinaryResumeDisposal(_ context.Context, c hostruntime.OrdinaryResumeDisposalCommand) (hostruntime.OrdinaryResumeDisposalProgress, error) {
	return hostruntime.OrdinaryResumeDisposalProgress{Version: 1, CommandSHA256: c.SHA256()}, nil
}
