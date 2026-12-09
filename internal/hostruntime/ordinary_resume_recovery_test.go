package hostruntime

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"strings"
	"testing"
	"time"
)

func ordinaryRecoveryFixture() (OrdinaryResumeRecoveryCommand, OrdinaryResumeRecoveryExecution, OrdinaryResumeRecoveryResult) {
	_, m, r := checkpointCommandFixture()
	r.MachineCommandSHA256 = strings.Repeat("9", 64)
	exit := checkpoint.ExitProof{Runtime: checkpointRuntimeFixture(m.Source.StartOperationID, m.Source.StartCommandSHA256, m.Compatibility.HostBootID), ReceiptSHA256: strings.Repeat("8", 64), ExitedAt: m.CreatedAt.Add(time.Second)}
	retired, _ := retirementFixture(r, exit)
	p := PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: r.Identity.OperationID, CommandSHA256: r.SHA256(), ProfileSHA256: r.ProfileSHA256, RuntimeProfileSHA256: r.Manifest.Resources.SHA256(), NetworkMode: r.Manifest.Source.NetworkMode, RuntimeUID: 61001, RuntimeGID: 61001, BootID: m.Compatibility.HostBootID, Helper: ProcessIdentity{2000000123, 42}, Work: ObjectIdentity{1, 1}, Jail: ObjectIdentity{1, 2}, RootDisk: ObjectIdentity{1, 3}, DataDisk: ObjectIdentity{1, 4}, Cgroup: ObjectIdentity{2, 5}, Namespace: ObjectIdentity{3, 6}, RootSize: r.Manifest.Artifacts.Root.Bytes, DataSize: r.Manifest.Artifacts.Data.Bytes, PreparedAtUTC: r.IssuedAt.Add(time.Second)}
	hash, _ := p.SHA256()
	l := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", PreparedSHA256: hash, OperationID: p.OperationID, Process: ProcessIdentity{2000000124, 44}, Executable: ObjectIdentity{1, 9}, LaunchedAt: p.PreparedAtUTC.Add(time.Second)}
	issued := l.LaunchedAt.Add(time.Second)
	c := OrdinaryResumeRecoveryCommand{Version: 1, OperationID: strings.Repeat("7", 32), Resume: r, ExpectedOwnership: retired.ExpectedOwnership, Prepared: p, Launched: l, HistoricalHelperSHA256: strings.Repeat("1", 64), HistoricalProvenanceSHA256: strings.Repeat("2", 64), RecoveryHelperSHA256: strings.Repeat("3", 64), IssuedAt: issued, NotBefore: issued.Add(OrdinaryResumeRecoveryGrantDrain)}
	q := OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: c.NotBefore, ExpiresAt: c.NotBefore.Add(time.Minute)}
	prep := OrdinaryResumeRecoveryPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("4", 32), InventorySHA256: strings.Repeat("5", 64), SourceEvidenceSHA256: strings.Repeat("6", 64), Executor: OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: p.BootID, Process: ProcessIdentity{2000000125, 46}, Executable: ObjectIdentity{1, 10}, HelperSHA256: c.RecoveryHelperSHA256, ObservedAt: c.NotBefore}, PreparedAt: c.NotBefore.Add(time.Second), ExpiresAt: q.ExpiresAt}
	e := OrdinaryResumeRecoveryExecution{Command: c, Preparation: prep}
	result := OrdinaryResumeRecoveryResult{Version: 1, Command: c, Preparation: prep, ExecutionSHA256: e.SHA256(), FenceSHA256: c.FenceSHA256(), ProcessInventorySHA256: strings.Repeat("a", 64), ResourceInventorySHA256: strings.Repeat("b", 64), OriginalExecutorsAbsent: true, ResourcesDrained: true, PayloadPreserved: true, CompletedAt: prep.PreparedAt.Add(time.Second)}
	return c, e, result
}
func TestOrdinaryResumeRecoveryContracts(t *testing.T) {
	c, e, r := ordinaryRecoveryFixture()
	if !c.Valid() || !e.Valid() || !r.ValidFor(c) || !e.AcceptsResult(r) || r.SHA256() == "" {
		t.Fatal("invalid fixture")
	}
	for name, change := range map[string]func(*OrdinaryResumeRecoveryCommand){
		"short drain":       func(c *OrdinaryResumeRecoveryCommand) { c.NotBefore = c.NotBefore.Add(-time.Nanosecond) },
		"caller long drain": func(c *OrdinaryResumeRecoveryCommand) { c.NotBefore = c.NotBefore.Add(time.Second) },

		"missing machine command": func(c *OrdinaryResumeRecoveryCommand) { c.Resume.MachineCommandSHA256 = "" },
		"wrong disk sizes": func(c *OrdinaryResumeRecoveryCommand) {
			c.Prepared.RootSize++
			c.Launched.PreparedSHA256, _ = c.Prepared.SHA256()
		},
		"other launched":      func(c *OrdinaryResumeRecoveryCommand) { c.Launched.PreparedSHA256 = strings.Repeat("f", 64) },
		"same pid":            func(c *OrdinaryResumeRecoveryCommand) { c.Launched.Process = c.Prepared.Helper },
		"running owner":       func(c *OrdinaryResumeRecoveryCommand) { c.ExpectedOwnership.Phase = "resume_running" },
		"operation collision": func(c *OrdinaryResumeRecoveryCommand) { c.OperationID = c.Resume.Identity.OperationID },
	} {
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(c)
			var v OrdinaryResumeRecoveryCommand
			json.Unmarshal(raw, &v)
			change(&v)
			if v.Valid() || v.SHA256() != "" {
				t.Fatal("unsafe command accepted")
			}
		})
	}
	sameBinary := c
	sameBinary.RecoveryHelperSHA256 = sameBinary.HistoricalHelperSHA256
	if !sameBinary.Valid() {
		t.Fatal("same binary revision must permit distinct recovery executor")
	}
	executor := e.Preparation.Executor
	executor.HelperSHA256 = sameBinary.RecoveryHelperSHA256
	if !executor.ValidFor(sameBinary) {
		t.Fatal("distinct process with same binary rejected")
	}
	executor.Process = sameBinary.Prepared.Helper
	if executor.ValidFor(sameBinary) {
		t.Fatal("original helper process reused")
	}
	q := OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: c.NotBefore, ExpiresAt: c.NotBefore.Add(time.Minute)}
	if !q.ValidAt(c.NotBefore) || q.ValidAt(c.NotBefore.Add(-time.Nanosecond)) {
		t.Fatal("expiry drain not enforced")
	}
	q.IssuedAt = c.IssuedAt
	if q.Valid() {
		t.Fatal("early preparation")
	}
	for _, change := range []func(*OrdinaryResumeRecoveryResult){func(r *OrdinaryResumeRecoveryResult) { r.OriginalExecutorsAbsent = false }, func(r *OrdinaryResumeRecoveryResult) { r.ResourcesDrained = false }, func(r *OrdinaryResumeRecoveryResult) { r.PayloadPreserved = false }, func(r *OrdinaryResumeRecoveryResult) { r.CompletedAt = r.Preparation.ExpiresAt }, func(r *OrdinaryResumeRecoveryResult) { r.Preparation.Executor.Process = c.Prepared.Helper }, func(r *OrdinaryResumeRecoveryResult) { r.ExecutionSHA256 = strings.Repeat("f", 64) }} {
		v := r
		change(&v)
		if v.ValidFor(c) || e.AcceptsResult(v) {
			t.Fatal("unsafe terminal receipt")
		}
	}
}
