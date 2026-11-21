package hostruntime

import (
	"strings"
	"testing"
	"time"
)

// Every enclosing transition DTO embeds the same TransitionResumeCommand.
// Re-validating it for each derived digest multiplied the cost per nesting
// level, which made checkpoint-transition paths CPU-bound enough to exceed
// request deadlines on loaded hosts. Allocation counts are deterministic, so
// cost is measured in units of one command validation.
func TestTransitionValidationValidatesResumeCommandOnce(t *testing.T) {
	terminal, _ := transitionTerminalFixture(t, "never_launched")
	execution := transitionPreparedExecutionFixture(terminal.Resume)
	at := execution.Preparation.PreparedAt.Add(time.Second)
	p := PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: terminal.Resume.Identity.OperationID, CommandSHA256: terminal.Resume.SHA256(), ProfileSHA256: terminal.Resume.ProfileSHA256, RuntimeProfileSHA256: terminal.Resume.Manifest.Resources.SHA256(), NetworkMode: terminal.Resume.Manifest.Source.NetworkMode, RuntimeUID: 61001, RuntimeGID: 61001, BootID: terminal.Resume.CurrentCompatibility.HostBootID, Helper: ProcessIdentity{2000000999, 2}, Work: ObjectIdentity{1, 2}, Jail: ObjectIdentity{1, 3}, RootDisk: ObjectIdentity{1, 4}, DataDisk: ObjectIdentity{1, 5}, Cgroup: ObjectIdentity{1, 6}, Namespace: ObjectIdentity{1, 7}, RootSize: 4096, DataSize: 4096, PreparedAtUTC: at}
	if p.NetworkMode == "restricted_ipv4_egress" {
		p.NetworkClaimSHA256 = strings.Repeat("8", 64)
	}
	c := TransitionAmbiguousCommand{Version: 1, OperationID: terminal.OperationID, Execution: execution, ExecutionGrantSHA256: strings.Repeat("9", 64), ExecutionGrantExpiresAt: at.Add(time.Second), ExpectedOwnership: terminal.ExpectedOwnership, Prepared: p, IssuedAt: at.Add(2 * time.Second)}
	if !execution.Valid() || !terminal.Valid() || !c.Valid() {
		t.Fatal("fixture")
	}
	unit := testing.AllocsPerRun(20, func() { terminal.Resume.Valid() })
	for _, tc := range []struct {
		name string
		max  float64
		run  func() bool
	}{
		{"execution", 2, execution.Valid},
		{"terminal", 2, terminal.Valid},
		{"ambiguous", 2.5, c.Valid},
	} {
		got := testing.AllocsPerRun(20, func() { tc.run() }) / unit
		t.Logf("%s: %.2f command validations", tc.name, got)
		if got > tc.max {
			t.Fatalf("%s costs %.2f command validations, want at most %.1f", tc.name, got, tc.max)
		}
	}
}
