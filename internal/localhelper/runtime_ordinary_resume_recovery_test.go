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

type ordinaryDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *ordinaryDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func ordinaryHelperCommand() hostruntime.OrdinaryResumeRecoveryCommand {
	c := retirementHelperCommand()
	c.Resume.MachineCommandSHA256 = strings.Repeat("9", 64)
	c.Resume.IssuedAt = time.Now().UTC().Add(-time.Minute)
	p := hostruntime.PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: c.Resume.Identity.OperationID, CommandSHA256: c.Resume.SHA256(), ProfileSHA256: c.Resume.ProfileSHA256, RuntimeProfileSHA256: c.Resume.Manifest.Resources.SHA256(), NetworkMode: c.Resume.Manifest.Source.NetworkMode, RuntimeUID: 61001, RuntimeGID: 61001, BootID: c.Resume.CurrentCompatibility.HostBootID, Helper: hostruntime.ProcessIdentity{PID: 123, StartTicks: 42}, Work: hostruntime.ObjectIdentity{Device: 1, Inode: 1}, Jail: hostruntime.ObjectIdentity{Device: 1, Inode: 2}, RootDisk: hostruntime.ObjectIdentity{Device: 1, Inode: 3}, DataDisk: hostruntime.ObjectIdentity{Device: 1, Inode: 4}, Cgroup: hostruntime.ObjectIdentity{Device: 2, Inode: 5}, Namespace: hostruntime.ObjectIdentity{Device: 3, Inode: 6}, RootSize: c.Resume.Manifest.Artifacts.Root.Bytes, DataSize: c.Resume.Manifest.Artifacts.Data.Bytes, PreparedAtUTC: c.Resume.IssuedAt.Add(time.Second)}
	hash, _ := p.SHA256()
	l := hostruntime.LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", PreparedSHA256: hash, OperationID: p.OperationID, Process: hostruntime.ProcessIdentity{PID: 124, StartTicks: 44}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 9}, LaunchedAt: p.PreparedAtUTC.Add(time.Second)}
	resume := c.Resume.ResumeIdentity()
	c.ExpectedOwnership.Resume = &resume
	issued := l.LaunchedAt.Add(time.Second)
	return hostruntime.OrdinaryResumeRecoveryCommand{Version: 1, OperationID: c.OperationID, Resume: c.Resume, ExpectedOwnership: c.ExpectedOwnership, Prepared: p, Launched: l, HistoricalHelperSHA256: c.HistoricalHelperSHA256, HistoricalProvenanceSHA256: c.HistoricalProvenanceSHA256, RecoveryHelperSHA256: strings.Repeat("3", 64), IssuedAt: issued, NotBefore: issued.Add(hostruntime.OrdinaryResumeRecoveryGrantDrain)}
}
func ordinaryHelperPreparation(q hostruntime.OrdinaryResumeRecoveryPreparationRequest) hostruntime.OrdinaryResumeRecoveryPreparation {
	now := time.Now().UTC()
	return hostruntime.OrdinaryResumeRecoveryPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("a", 64), SourceEvidenceSHA256: strings.Repeat("b", 64), Executor: hostruntime.OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: q.Command.Prepared.BootID, Process: hostruntime.ProcessIdentity{PID: 125, StartTicks: 46}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 10}, HelperSHA256: q.Command.RecoveryHelperSHA256, ObservedAt: now}, PreparedAt: now, ExpiresAt: q.ExpiresAt}
}

type ordinaryHelperFake struct {
	committed *hostruntime.OrdinaryResumeRecoveryResult
	runtimeFake
	calls int
	bad   bool
}

func (f *ordinaryHelperFake) PrepareOrdinaryResumeRecovery(_ context.Context, q hostruntime.OrdinaryResumeRecoveryPreparationRequest, public string) (hostruntime.OrdinaryResumeRecoveryPreparation, error) {
	f.calls++
	p := ordinaryHelperPreparation(q)
	if f.bad {
		p.RequestSHA256 = strings.Repeat("b", 64)
	}
	return p, nil
}
func (f *ordinaryHelperFake) ExecuteOrdinaryResumeRecovery(_ context.Context, q hostruntime.OrdinaryResumeRecoveryExecution) (hostruntime.OrdinaryResumeRecoveryResult, error) {
	f.calls++
	r := hostruntime.OrdinaryResumeRecoveryResult{Version: 1, Command: q.Command, FenceSHA256: q.Command.FenceSHA256(), Preparation: q.Preparation, ExecutionSHA256: q.SHA256(), ProcessInventorySHA256: strings.Repeat("a", 64), ResourceInventorySHA256: strings.Repeat("b", 64), OriginalExecutorsAbsent: true, ResourcesDrained: true, PayloadPreserved: true, CompletedAt: time.Now().UTC()}
	if f.bad {
		r.Preparation.InventorySHA256 = strings.Repeat("c", 64)
	}
	f.committed = &r
	return r, nil
}
func (f *ordinaryHelperFake) LookupOrdinaryResumeRecovery(context.Context, hostruntime.OrdinaryResumeRecoveryCommand) (hostruntime.OrdinaryResumeRecoveryResult, bool, error) {
	f.calls++
	if f.committed != nil {
		return *f.committed, true, nil
	}
	return hostruntime.OrdinaryResumeRecoveryResult{}, false, nil
}

func TestOrdinaryRecoveryHelperSeparatesInventoryAndMutationAuthority(t *testing.T) {
	for _, action := range []string{"ordinary-resume-recovery-prepare", "ordinary-resume-recovery"} {
		for _, kind := range []string{"valid", "wrong_scope", "wrong_hash", "expired", "wrong_node", "changed_inventory", "invalid_result", "historical_match", "historical_wrong"} {
			t.Run(action+"/"+kind, func(t *testing.T) {
				c := ordinaryHelperCommand()
				now := time.Now().UTC()
				if !c.Valid() {
					t.Fatal("invalid command fixture")
				}
				q := hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
				p := ordinaryHelperPreparation(q)
				x := hostruntime.OrdinaryResumeRecoveryExecution{Command: c, Preparation: p}
				scope, hash := executiongrant.OrdinaryResumeRecoveryPrepareScope, q.SHA256()
				if action == "ordinary-resume-recovery" {
					scope, hash = executiongrant.OrdinaryResumeRecoveryScope, x.SHA256()
				}
				if kind == "wrong_scope" {
					if action == "ordinary-resume-recovery" {
						scope = executiongrant.OrdinaryResumeRecoveryPrepareScope
					} else {
						scope = executiongrant.OrdinaryResumeRecoveryScope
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
				node := c.Resume.Manifest.Source.NodeID
				if kind == "wrong_node" {
					node = "foreign"
				}
				grant, err := signer.SignCheckpoint(scope, hash, node, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, issued, expires)
				if err != nil {
					t.Fatal(err)
				}
				if kind == "changed_inventory" {
					x.Preparation.InventorySHA256 = strings.Repeat("b", 64)
					q.ExpiresAt = q.ExpiresAt.Add(-time.Second)
				}
				var in any = ordinaryResumeRecoveryPrepareRequest{q, grant}
				if action == "ordinary-resume-recovery" {
					in = ordinaryResumeRecoveryExecuteRequest{x, grant}
				}
				raw, _ := json.Marshal(in)
				fake := &ordinaryHelperFake{bad: kind == "invalid_result"}
				h := runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
				if kind == "historical_match" {
					h.historicalGeneration = c.Resume.Identity.NodeGenerationSHA256
				}
				if kind == "historical_wrong" {
					h.historicalGeneration = strings.Repeat("f", 64)
				}
				request := httptest.NewRequest("POST", checkpointPrefix+action, bytes.NewReader(raw))
				request.Header.Set("Content-Type", "application/json")
				response := &ordinaryDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
				h.ServeHTTP(response, request)
				if action == "ordinary-resume-recovery-prepare" && (kind == "valid" || kind == "historical_match" || kind == "invalid_result") {
					if !response.deadline.Equal(q.ExpiresAt) {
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
