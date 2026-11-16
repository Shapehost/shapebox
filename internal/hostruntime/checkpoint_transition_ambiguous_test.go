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
	p := PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: terminal.Resume.Identity.OperationID, CommandSHA256: terminal.Resume.SHA256(), ProfileSHA256: terminal.Resume.ProfileSHA256, RuntimeProfileSHA256: terminal.Resume.Manifest.Resources.SHA256(), NetworkMode: terminal.Resume.Manifest.Source.NetworkMode, RuntimeUID: 61001, RuntimeGID: 61001, BootID: terminal.Resume.CurrentCompatibility.HostBootID, Helper: ProcessIdentity{999, 2}, Work: ObjectIdentity{1, 2}, Jail: ObjectIdentity{1, 3}, RootDisk: ObjectIdentity{1, 4}, DataDisk: ObjectIdentity{1, 5}, Cgroup: ObjectIdentity{1, 6}, Namespace: ObjectIdentity{1, 7}, RootSize: 4096, DataSize: 4096, PreparedAtUTC: at}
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
