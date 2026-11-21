package hostruntime

import (
	"strings"
	"testing"
	"time"
)

func TestTransitionAmbiguousContractDoesNotInventRuntime(t *testing.T) {
	terminal, _ := transitionTerminalFixture(t, "never_launched")
	execution := transitionPreparedExecutionFixture(terminal.Resume)
	at := execution.Preparation.PreparedAt.Add(time.Second)
	p := PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: terminal.Resume.Identity.OperationID, CommandSHA256: terminal.Resume.SHA256(), ProfileSHA256: terminal.Resume.ProfileSHA256, RuntimeProfileSHA256: terminal.Resume.Manifest.Resources.SHA256(), NetworkMode: terminal.Resume.Manifest.Source.NetworkMode, RuntimeUID: 61001, RuntimeGID: 61001, BootID: terminal.Resume.CurrentCompatibility.HostBootID, Helper: ProcessIdentity{2000000999, 2}, Work: ObjectIdentity{1, 2}, Jail: ObjectIdentity{1, 3}, RootDisk: ObjectIdentity{1, 4}, DataDisk: ObjectIdentity{1, 5}, Cgroup: ObjectIdentity{1, 6}, Namespace: ObjectIdentity{1, 7}, RootSize: 4096, DataSize: 4096, PreparedAtUTC: at}
	if p.NetworkMode == "restricted_ipv4_egress" {
		p.NetworkClaimSHA256 = strings.Repeat("8", 64)
	}
	c := TransitionAmbiguousCommand{Version: 1, OperationID: terminal.OperationID, Execution: execution, ExecutionGrantSHA256: strings.Repeat("9", 64), ExecutionGrantExpiresAt: at.Add(time.Second), ExpectedOwnership: terminal.ExpectedOwnership, Prepared: p, IssuedAt: at.Add(2 * time.Second)}
	if !c.Valid() {
		t.Fatal("invalid ambiguous command")
	}
	pin, _ := p.SHA256()
	a := TransitionAmbiguousAbsence{Version: 1, CommandSHA256: c.SHA256(), PreparedSHA256: pin, Cgroup: p.Cgroup, Helper: p.Helper, HelperAbsent: true, CgroupSubtreeEmpty: true, OwnedProcessesAbsent: true, ProcessInventorySHA256: strings.Repeat("1", 64), ResourceInventorySHA256: strings.Repeat("2", 64), ObservedAt: c.IssuedAt}
	if !a.ValidFor(c) {
		t.Fatal("invalid absence")
	}
	prep := TransitionAmbiguousPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: strings.Repeat("3", 64), SessionID: strings.Repeat("4", 32), InventorySHA256: strings.Repeat("5", 64), PreparedAt: c.IssuedAt, ExpiresAt: c.IssuedAt.Add(time.Minute)}
	result := TransitionAmbiguousResult{Version: 1, Command: c, Preparation: prep, Absence: a, QuarantineSHA256: strings.Repeat("6", 64), RetainedDiskMiB: 64, CompletedAt: c.IssuedAt.Add(time.Second)}
	executionRecovery := TransitionAmbiguousExecution{Command: c, Preparation: prep}
	if !result.ValidFor(c) || !executionRecovery.AcceptsResult(result) || result.StoreRetirement().PreparedSHA256 != pin || result.StoreRetirement().ReceiptSHA256 != result.SHA256() {
		t.Fatal("invalid exact ambiguous receipt")
	}

	disposal := TransitionAmbiguousDisposalCommand{Version: 1, OperationID: strings.Repeat("8", 32), Retirement: result, IssuedAt: result.CompletedAt.Add(time.Second)}
	if !disposal.Valid() {
		t.Fatal("ambiguous disposal command")
	}
	disposalPrep := TransitionAmbiguousDisposalPreparation{Version: 1, CommandSHA256: disposal.SHA256(), RequestSHA256: strings.Repeat("b", 64), SessionID: strings.Repeat("c", 32), InventorySHA256: strings.Repeat("d", 64), PreparedAt: disposal.IssuedAt, ExpiresAt: disposal.IssuedAt.Add(time.Minute)}
	drain := TransitionAmbiguousDrain{Version: 1, CommandSHA256: disposal.SHA256(), PreparedSHA256: pin, RetirementSHA256: result.SHA256(), DrainedAt: disposal.IssuedAt}
	disposed := TransitionAmbiguousDisposalResult{Version: 1, Command: disposal, Preparation: disposalPrep, Drain: drain, QuarantineSHA256: result.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: disposal.CopyBudgetMiB(), CompletedAt: disposal.IssuedAt.Add(time.Second)}
	if !disposed.ValidFor(disposal) || disposed.StoreDisposal().RetirementSHA256 != result.StoreRetirement().SHA256() {
		t.Fatal("ambiguous physical disposal receipt")
	}
	missingDrain := disposed
	missingDrain.Drain.PreparedSHA256 = ""
	if missingDrain.ValidFor(disposal) {
		t.Fatal("missing drain accepted")
	}
	altered := result
	altered.Absence.OwnedProcessesAbsent = false
	if executionRecovery.AcceptsResult(altered) {
		t.Fatal("missing absence accepted")
	}
	replay := executionRecovery
	replay.Preparation.SessionID = strings.Repeat("7", 32)
	replay.Preparation.ExistingResultSHA256 = result.SHA256()
	if !replay.AcceptsResult(result) {
		t.Fatal("exact durable replay refused")
	}
	replay.Preparation.ExistingResultSHA256 = strings.Repeat("8", 64)
	if replay.AcceptsResult(result) {
		t.Fatal("substituted replay accepted")
	}
	for _, kind := range []string{"live_grant", "prepared", "ownership", "cgroup", "helper", "process", "subtree"} {
		t.Run(kind, func(t *testing.T) {
			cmd, proof := c, a
			switch kind {
			case "live_grant":
				cmd.IssuedAt = cmd.ExecutionGrantExpiresAt.Add(-time.Nanosecond)
			case "prepared":
				cmd.Prepared.CommandSHA256 = strings.Repeat("f", 64)
			case "ownership":
				cmd.ExpectedOwnership.Phase = "transition_running"
			case "cgroup":
				proof.Cgroup.Inode++
			case "helper":
				proof.HelperAbsent = false
			case "process":
				proof.OwnedProcessesAbsent = false
			case "subtree":
				proof.CgroupSubtreeEmpty = false
			}
			if proof.ValidFor(cmd) {
				t.Fatal("unsafe ambiguous proof accepted")
			}
		})
	}
}
