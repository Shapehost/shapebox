package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type ordinaryCleanupDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *ordinaryCleanupDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func ordinaryCleanupHelperCommand() hostruntime.OrdinaryResumeCleanupCommand {
	c := ordinaryDisposalHelperCommand()
	now := time.Now().UTC()
	q := hostruntime.OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	p := ordinaryDisposalHelperPreparation(q)
	e := hostruntime.OrdinaryResumeDisposalExecution{Command: c, Preparation: p}
	r := hostruntime.OrdinaryResumeDisposalResult{Version: 1, Command: c, Preparation: p, ExecutionSHA256: e.SHA256(), TerminalFenceSHA256: c.Recovery.FenceSHA256, QuarantineSHA256: p.QuarantineSHA256, ObjectsRemoved: true, SourcePayloadPreserved: true, CheckpointPayloadPreserved: true, RemovedRootBytes: p.RootBytes, RemovedDataBytes: p.DataBytes, ReleasedCopyDiskMiB: c.CopyBudgetMiB(), CompletedAt: time.Now().UTC()}
	source := c.Recovery.Command.Resume.Manifest.Source
	return hostruntime.OrdinaryResumeCleanupCommand{Version: 1, OperationID: strings.Repeat("7", 32), Disposal: r, HelperSHA256: c.HelperSHA256, IssuedAt: time.Now().UTC(), StartOperationID: source.DiskOwnerOperationID, StartCommandSHA256: strings.Repeat("a", 64), DiskOwnerOperationID: source.DiskOwnerOperationID, ProfileSHA256: source.ProfileSHA256, Checkpoints: []hostruntime.CheckpointPin{{CheckpointID: c.Recovery.Command.Resume.Manifest.CheckpointID, ManifestSHA256: c.Recovery.Command.Resume.ManifestSHA256}}, ChainSHA256: strings.Repeat("b", 64)}
}
func ordinaryCleanupHelperPreparation(q hostruntime.OrdinaryResumeCleanupPreparationRequest) hostruntime.OrdinaryResumeCleanupPreparation {
	now := time.Now().UTC()
	p := q.Command.Disposal.Command.Recovery.Command.Prepared
	return hostruntime.OrdinaryResumeCleanupPreparation{Version: 1, Repair: q.Repair, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("d", 32), PlanSHA256: strings.Repeat("a", 64), RemainingInventorySHA256: strings.Repeat("b", 64), Executor: hostruntime.OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: p.BootID, Process: hostruntime.ProcessIdentity{PID: 126, StartTicks: 47}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 11}, HelperSHA256: q.Command.HelperSHA256, ObservedAt: now}, Amounts: hostruntime.OrdinaryResumeCleanupAmounts{CheckpointCount: len(q.Command.Checkpoints), SourceCopyCount: len(q.Command.Checkpoints) - 1, OriginalRootBytes: p.RootSize, OriginalDataBytes: p.DataSize}, PreparedAt: now, ExpiresAt: q.ExpiresAt}
}

type ordinaryCleanupHelperFake struct {
	committed *hostruntime.OrdinaryResumeCleanupResult
	runtimeFake
	calls int
	bad   bool
}

func (f *ordinaryCleanupHelperFake) PrepareOrdinaryResumeCleanup(_ context.Context, q hostruntime.OrdinaryResumeCleanupPreparationRequest) (hostruntime.OrdinaryResumeCleanupPreparation, error) {
	f.calls++
	p := ordinaryCleanupHelperPreparation(q)
	if f.bad {
		p.RequestSHA256 = strings.Repeat("b", 64)
	}
	return p, nil
}
func (f *ordinaryCleanupHelperFake) ExecuteOrdinaryResumeCleanup(_ context.Context, q hostruntime.OrdinaryResumeCleanupExecution) (hostruntime.OrdinaryResumeCleanupResult, error) {
	f.calls++
	r := hostruntime.OrdinaryResumeCleanupResult{Version: 1, Command: q.Command, Preparation: q.Preparation, ExecutionSHA256: q.SHA256(), PlanSHA256: q.Preparation.PlanSHA256, ChainSHA256: q.Command.ChainSHA256, CheckpointArtifactsRemoved: true, SourceCopiesRemoved: true, OriginalOwnerRemoved: true, Removed: q.Preparation.Amounts, CompletedAt: time.Now().UTC()}
	if f.bad {
		r.Preparation.RemainingInventorySHA256 = strings.Repeat("c", 64)
	}
	f.committed = &r
	return r, nil
}
func (f *ordinaryCleanupHelperFake) LookupOrdinaryResumeCleanup(context.Context, hostruntime.OrdinaryResumeCleanupCommand) (hostruntime.OrdinaryResumeCleanupResult, bool, error) {
	f.calls++
	if f.committed != nil {
		return *f.committed, true, nil
	}
	return hostruntime.OrdinaryResumeCleanupResult{}, false, nil
}

func TestOrdinaryCleanupHelperSeparatesInventoryAndMutationAuthority(t *testing.T) {
	for _, action := range []string{"ordinary-resume-cleanup-prepare", "ordinary-resume-cleanup"} {
		for _, kind := range []string{"valid", "repair_valid", "repair_wrong_operation", "wrong_scope", "wrong_hash", "expired", "wrong_node", "changed_inventory", "invalid_result", "historical_match", "historical_wrong"} {
			t.Run(action+"/"+kind, func(t *testing.T) {
				c := ordinaryCleanupHelperCommand()
				now := time.Now().UTC()
				if !c.Valid() {
					t.Fatal("invalid command fixture")
				}
				q := hostruntime.OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
				if strings.HasPrefix(kind, "repair_") {
					q.Repair = hostruntime.OrdinaryResumeCleanupRepair{Generation: 1, OperationID: strings.Repeat("9", 32), PriorExecutionSHA256: strings.Repeat("8", 64)}
				}
				p := ordinaryCleanupHelperPreparation(q)
				x := hostruntime.OrdinaryResumeCleanupExecution{Command: c, Preparation: p}
				scope, hash := executiongrant.OrdinaryResumeCleanupPrepareScope, q.SHA256()
				if action == "ordinary-resume-cleanup" {
					scope, hash = executiongrant.OrdinaryResumeCleanupScope, x.SHA256()
				}
				if kind == "wrong_scope" {
					if action == "ordinary-resume-cleanup" {
						scope = executiongrant.OrdinaryResumeCleanupPrepareScope
					} else {
						scope = executiongrant.OrdinaryResumeCleanupScope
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
				node := c.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID
				if kind == "wrong_node" {
					node = "foreign"
				}
				operation := c.OperationID
				if kind == "repair_valid" {
					operation = q.Repair.OperationID
				}
				grant, err := signer.SignCheckpoint(scope, hash, node, c.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256, operation, issued, expires)
				if err != nil {
					t.Fatal(err)
				}
				if kind == "changed_inventory" {
					x.Preparation.RemainingInventorySHA256 = strings.Repeat("c", 64)
					q.ExpiresAt = q.ExpiresAt.Add(-time.Second)
				}
				var in any = ordinaryResumeCleanupPrepareRequest{q, grant}
				if action == "ordinary-resume-cleanup" {
					in = ordinaryResumeCleanupExecuteRequest{x, grant}
				}
				raw, _ := json.Marshal(in)
				fake := &ordinaryCleanupHelperFake{bad: kind == "invalid_result"}
				h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
				if kind == "historical_match" {
					h.historicalGeneration = c.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256
				}
				if kind == "historical_wrong" {
					h.historicalGeneration = strings.Repeat("f", 64)
				}
				request := httptest.NewRequest("POST", checkpointPrefix+action, bytes.NewReader(raw))
				request.Header.Set("Content-Type", "application/json")
				response := &ordinaryCleanupDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
				h.ServeHTTP(response, request)
				if action == "ordinary-resume-cleanup-prepare" && (kind == "valid" || kind == "repair_valid" || kind == "historical_match" || kind == "invalid_result") {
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

func (f *ordinaryCleanupHelperFake) InspectOrdinaryResumeCleanup(_ context.Context, c hostruntime.OrdinaryResumeCleanupCommand) (hostruntime.OrdinaryResumeCleanupProgress, error) {
	return hostruntime.OrdinaryResumeCleanupProgress{Version: 1, CommandSHA256: c.SHA256()}, nil
}

func largeOrdinaryCleanupHelperCommand(t *testing.T) hostruntime.OrdinaryResumeCleanupCommand {
	t.Helper()
	c := ordinaryCleanupHelperCommand()
	for i := 1; i < 1024; i++ {
		c.Checkpoints = append(c.Checkpoints, hostruntime.CheckpointPin{CheckpointID: fmt.Sprintf("%032x", i), ManifestSHA256: strings.Repeat("a", 64)})
	}
	sort.Slice(c.Checkpoints, func(i, j int) bool { return c.Checkpoints[i].CheckpointID < c.Checkpoints[j].CheckpointID })
	raw, _ := json.Marshal(c)
	if !c.Valid() || len(raw) <= 128<<10 || len(raw) > hostruntime.OrdinaryResumeCleanupCommandMaxBytes {
		t.Fatalf("invalid maximum lineage fixture: %d", len(raw))
	}
	return c
}
func TestOrdinaryCleanupHelperRefusesInvalidEnvelopes(t *testing.T) {
	c := ordinaryCleanupHelperCommand()
	raw, _ := json.Marshal(ordinaryResumeCleanupLookupRequest{c})
	for _, tc := range []struct{ name, method, suffix, body string }{
		{"unknown", "POST", "", string(raw[:len(raw)-1]) + ",\"unknown\":true}"},
		{"trailing", "POST", "", string(raw) + " {}"},
		{"oversized", "POST", "", string(raw) + strings.Repeat(" ", 1<<20)},
		{"query", "POST", "?x=1", string(raw)},
		{"method", "GET", "", string(raw)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &ordinaryCleanupHelperFake{}
			h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID}}
			req := httptest.NewRequest(tc.method, checkpointPrefix+"ordinary-resume-cleanup-lookup"+tc.suffix, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			if out.Code == 200 || fake.calls != 0 {
				t.Fatalf("invalid envelope accepted: %d/%d", out.Code, fake.calls)
			}
		})
	}
}
