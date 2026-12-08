package hostruntime

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// The receipt/disposal DTOs below embed their whole authority chain. They used
// to re-validate the embedded command for every derived digest, so the cost
// multiplied at each nesting level. The fast paths validate each embedded
// command once. These tests pin (1) exact equivalence with the previous
// formulas, copied verbatim as legacy* below and expressed over the public
// methods of the next layer down, and (2) the cost bound.

func ambiguousResultFixture(t *testing.T) TransitionAmbiguousResult {
	t.Helper()
	terminal, _ := transitionTerminalFixture(t, "never_launched")
	execution := transitionPreparedExecutionFixture(terminal.Resume)
	at := execution.Preparation.PreparedAt.Add(time.Second)
	p := PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: terminal.Resume.Identity.OperationID, CommandSHA256: terminal.Resume.SHA256(), ProfileSHA256: terminal.Resume.ProfileSHA256, RuntimeProfileSHA256: terminal.Resume.Manifest.Resources.SHA256(), NetworkMode: terminal.Resume.Manifest.Source.NetworkMode, RuntimeUID: 61001, RuntimeGID: 61001, BootID: terminal.Resume.CurrentCompatibility.HostBootID, Helper: ProcessIdentity{2000000999, 2}, Work: ObjectIdentity{1, 2}, Jail: ObjectIdentity{1, 3}, RootDisk: ObjectIdentity{1, 4}, DataDisk: ObjectIdentity{1, 5}, Cgroup: ObjectIdentity{1, 6}, Namespace: ObjectIdentity{1, 7}, RootSize: 4096, DataSize: 4096, PreparedAtUTC: at}
	if p.NetworkMode == "restricted_ipv4_egress" {
		p.NetworkClaimSHA256 = strings.Repeat("8", 64)
	}
	c := TransitionAmbiguousCommand{Version: 1, OperationID: terminal.OperationID, Execution: execution, ExecutionGrantSHA256: strings.Repeat("9", 64), ExecutionGrantExpiresAt: at.Add(time.Second), ExpectedOwnership: terminal.ExpectedOwnership, Prepared: p, IssuedAt: at.Add(2 * time.Second)}
	pin, _ := p.SHA256()
	a := TransitionAmbiguousAbsence{Version: 1, CommandSHA256: c.SHA256(), PreparedSHA256: pin, Cgroup: p.Cgroup, Helper: p.Helper, HelperAbsent: true, CgroupSubtreeEmpty: true, OwnedProcessesAbsent: true, ProcessInventorySHA256: strings.Repeat("1", 64), ResourceInventorySHA256: strings.Repeat("2", 64), ObservedAt: c.IssuedAt}
	prep := TransitionAmbiguousPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: strings.Repeat("3", 64), SessionID: strings.Repeat("4", 32), InventorySHA256: strings.Repeat("5", 64), PreparedAt: c.IssuedAt, ExpiresAt: c.IssuedAt.Add(time.Minute)}
	r := TransitionAmbiguousResult{Version: 1, Command: c, Preparation: prep, Absence: a, QuarantineSHA256: strings.Repeat("6", 64), RetainedDiskMiB: 64, CompletedAt: c.IssuedAt.Add(time.Second)}
	if !c.Valid() || !r.ValidFor(c) {
		t.Fatal("ambiguous result fixture")
	}
	return r
}

func ambiguousDisposalResultFixture(t *testing.T) TransitionAmbiguousDisposalResult {
	t.Helper()
	retirement := ambiguousResultFixture(t)
	c := TransitionAmbiguousDisposalCommand{Version: 1, OperationID: strings.Repeat("8", 32), Retirement: retirement, IssuedAt: retirement.CompletedAt.Add(time.Second)}
	pin, _ := retirement.Command.Prepared.SHA256()
	drain := TransitionAmbiguousDrain{Version: 1, CommandSHA256: c.SHA256(), PreparedSHA256: pin, RetirementSHA256: retirement.SHA256(), DrainedAt: c.IssuedAt}
	p := TransitionAmbiguousDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: strings.Repeat("a", 64), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("c", 64), PreparedAt: c.IssuedAt, ExpiresAt: c.IssuedAt.Add(time.Minute)}
	r := TransitionAmbiguousDisposalResult{Drain: drain, Version: 1, Command: c, Preparation: p, QuarantineSHA256: retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: c.CopyBudgetMiB(), CompletedAt: c.IssuedAt.Add(time.Second)}
	if !c.Valid() || !r.ValidFor(c) {
		t.Fatal("ambiguous disposal result fixture")
	}
	return r
}

func transitionDisposalResultFixture(t *testing.T) TransitionDisposalResult {
	t.Helper()
	_, retirement := transitionTerminalFixture(t, "never_launched")
	c := TransitionDisposalCommand{Version: 1, OperationID: strings.Repeat("7", 32), Retirement: retirement, IssuedAt: retirement.CompletedAt.Add(time.Second)}
	p := TransitionDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: strings.Repeat("a", 64), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("c", 64), PreparedAt: c.IssuedAt, ExpiresAt: c.IssuedAt.Add(time.Minute)}
	r := TransitionDisposalResult{Version: 1, Command: c, Preparation: p, QuarantineSHA256: retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: c.CopyBudgetMiB(), CompletedAt: c.IssuedAt.Add(time.Second)}
	if !c.Valid() || !r.ValidFor(c) {
		t.Fatal("transition disposal result fixture")
	}
	return r
}

func coldLeafFixtures(t *testing.T) (CheckpointColdDisposalResult, CheckpointColdContainedRecoveryResult, CheckpointColdLaunchRecoveryResult) {
	t.Helper()
	q, _ := coldRecoveryFixture()
	boot := q.Abort.Command.Resume.Manifest.Compatibility.HostBootID
	d := CheckpointColdDisposalCommand{Version: 1, OperationID: strings.Repeat("6", 32), Cold: q, IssuedAt: q.IssuedAt}
	dr := CheckpointColdDisposalResult{Version: 1, Command: d, FenceSHA256: d.FenceSHA256(), ColdCommandSHA256: q.SHA256(), NoLaunchVerified: true, ArtifactsRemoved: true, CompletedAt: d.IssuedAt}
	k := CheckpointColdContainedRecoveryCommand{Version: 1, OperationID: strings.Repeat("3", 32), Cold: q, IssuedAt: q.IssuedAt.Add(time.Millisecond), TargetDataLossAcknowledged: true, TerminationAcknowledged: true}
	kr := CheckpointColdContainedRecoveryResult{Version: 1, Command: k, FenceSHA256: k.FenceSHA256(), ColdCommandSHA256: q.SHA256(), TargetProfileSHA256: strings.Repeat("9", 64), PreparedSHA256: strings.Repeat("8", 64), ContainmentSHA256: strings.Repeat("6", 64), HostBootID: boot, Helper: ProcessIdentity{PID: 2000000100, StartTicks: 1000}, Cgroup: ObjectIdentity{Device: 1, Inode: 2}, HelperExited: true, KillIssued: true, KillRequestedAt: k.IssuedAt, DrainedAt: k.IssuedAt, ResourcesRemoved: true, ArtifactsRemoved: true, CompletedAt: k.IssuedAt}
	l := CheckpointColdLaunchRecoveryCommand{Version: 1, OperationID: strings.Repeat("4", 32), Cold: q, IssuedAt: q.IssuedAt.Add(time.Millisecond), TargetDataLossAcknowledged: true}
	lr := CheckpointColdLaunchRecoveryResult{Version: 1, Command: l, FenceSHA256: l.FenceSHA256(), ColdCommandSHA256: q.SHA256(), TargetProfileSHA256: strings.Repeat("9", 64), PreparedSHA256: strings.Repeat("8", 64), LaunchedSHA256: strings.Repeat("7", 64), HostBootID: boot, Helper: ProcessIdentity{PID: 2000000100, StartTicks: 1000}, Process: ProcessIdentity{PID: 2000000101, StartTicks: 1001}, ExecutorsExited: true, ResourcesRemoved: true, ArtifactsRemoved: true, CompletedAt: l.IssuedAt}
	if !dr.ValidFor(d) || !kr.ValidFor(k) || !lr.ValidFor(l) {
		t.Fatal("cold leaf fixtures", dr.ValidFor(d), kr.ValidFor(k), lr.ValidFor(l))
	}
	return dr, kr, lr
}

// jsonVariants returns copies of v with exactly one JSON leaf (at most depth
// object/array levels below v) replaced: digests and identifiers change one
// character, instants move by one second either way, numbers by one either
// way, booleans flip, other strings grow or empty. Arrays are walked through
// their first element only. Variants that no longer decode are dropped.
func jsonVariants[T any](t *testing.T, v T, depth int) []T {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	decode := func() any {
		var tree any
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		if err := d.Decode(&tree); err != nil {
			t.Fatal(err)
		}
		return tree
	}
	var out []T
	emit := func(path []any, value any) {
		tree := decode()
		node := tree
		for _, step := range path[:len(path)-1] {
			switch k := step.(type) {
			case string:
				node = node.(map[string]any)[k]
			case int:
				node = node.([]any)[k]
			}
		}
		switch k := path[len(path)-1].(type) {
		case string:
			node.(map[string]any)[k] = value
		case int:
			node.([]any)[k] = value
		}
		b, err := json.Marshal(tree)
		if err != nil {
			t.Fatal(err)
		}
		var m T
		if json.Unmarshal(b, &m) == nil {
			out = append(out, m)
		}
	}
	var walk func(any, []any)
	walk = func(node any, path []any) {
		next := func(step any) []any { return append(append([]any(nil), path...), step) }
		switch n := node.(type) {
		case map[string]any:
			if len(path) >= depth {
				return
			}
			keys := make([]string, 0, len(n))
			for k := range n {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(n[k], next(k))
			}
		case []any:
			if len(path) < depth && len(n) > 0 {
				walk(n[0], next(0))
			}
		case bool:
			emit(path, !n)
		case json.Number:
			if i, err := n.Int64(); err == nil {
				emit(path, json.Number(fmt.Sprint(i+1)))
				emit(path, json.Number(fmt.Sprint(i-1)))
			}
		case string:
			if at, err := time.Parse(time.RFC3339Nano, n); err == nil {
				emit(path, at.Add(time.Second).Format(time.RFC3339Nano))
				emit(path, at.Add(-time.Second).Format(time.RFC3339Nano))
			} else if n != "" && strings.Trim(n, "0123456789abcdef") == "" {
				if n[0] == '0' {
					emit(path, "1"+n[1:])
				} else {
					emit(path, "0"+n[1:])
				}
			} else {
				emit(path, n+"x")
				emit(path, "")
			}
		}
	}
	walk(decode(), nil)
	return out
}

type equivalence struct {
	t                   *testing.T
	checks, valid, kind int
}

func (e *equivalence) same(label string, legacy, current any) {
	e.t.Helper()
	e.checks++
	if !reflect.DeepEqual(legacy, current) {
		e.t.Errorf("%s: legacy %v, current %v", label, legacy, current)
	}
}

// run evaluates check on the base fixture and every single-leaf variant, and
// requires both accepted and rejected variants so the comparison is not vacuous.
func runEquivalence[T any](t *testing.T, name string, base T, depth int, valid func(T) bool, check func(e *equivalence, label string, m T)) {
	t.Run(name, func(t *testing.T) {
		t.Parallel()
		e := &equivalence{t: t}
		if !valid(base) {
			t.Fatal("base fixture invalid")
		}
		check(e, "base", base)
		variants := jsonVariants(t, base, depth)
		accepted := 0
		for i, m := range variants {
			if valid(m) {
				accepted++
			}
			check(e, fmt.Sprintf("variant %d", i), m)
		}
		if accepted == 0 || accepted == len(variants) {
			t.Fatalf("%d of %d variants valid; mutation coverage is vacuous", accepted, len(variants))
		}
		t.Logf("%d variants (%d valid), %d comparisons", len(variants), accepted, e.checks)
	})
}

// Legacy formulas, verbatim apart from receivers becoming parameters.

func legacyAmbiguousCommandSHA256(c TransitionAmbiguousCommand) string {
	if !c.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-ambiguous-command/v1", c)
}
func legacyAmbiguousAbsenceValidFor(a TransitionAmbiguousAbsence, c TransitionAmbiguousCommand) bool {
	pin, err := c.Prepared.SHA256()
	return c.Valid() && err == nil && a.Version == 1 && a.CommandSHA256 == c.SHA256() && a.PreparedSHA256 == pin && a.Cgroup == c.Prepared.Cgroup && a.Helper == c.Prepared.Helper && a.HelperAbsent && a.CgroupSubtreeEmpty && a.OwnedProcessesAbsent && digestPattern.MatchString(a.ProcessInventorySHA256) && digestPattern.MatchString(a.ResourceInventorySHA256) && checkpointTime(a.ObservedAt) && !a.ObservedAt.Before(c.IssuedAt)
}
func legacyAmbiguousPreparationValidFor(p TransitionAmbiguousPreparation, c TransitionAmbiguousCommand) bool {
	return c.Valid() && p.Version == 1 && p.CommandSHA256 == c.SHA256() && digestPattern.MatchString(p.RequestSHA256) && operationPattern.MatchString(p.SessionID) && digestPattern.MatchString(p.InventorySHA256) && (p.ExistingResultSHA256 == "" || digestPattern.MatchString(p.ExistingResultSHA256)) && checkpointTime(p.PreparedAt) && checkpointTime(p.ExpiresAt) && !p.PreparedAt.Before(c.IssuedAt) && p.ExpiresAt.After(p.PreparedAt) && p.ExpiresAt.Sub(p.PreparedAt) <= 10*time.Minute
}
func legacyAmbiguousResultValidFor(r TransitionAmbiguousResult, c TransitionAmbiguousCommand) bool {
	b := c.Execution.Request.Command.Manifest.Resources
	return c.Valid() && r.Version == 1 && r.Command.SHA256() == c.SHA256() && r.Preparation.ValidFor(c) && r.Absence.ValidFor(c) && !r.Absence.ObservedAt.Before(r.Preparation.PreparedAt) && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(r.Absence.ObservedAt) && r.CompletedAt.Before(r.Preparation.ExpiresAt) && digestPattern.MatchString(r.QuarantineSHA256) && r.RetainedDiskMiB >= 0 && r.RetainedDiskMiB <= b.MemoryMiB+b.DiskMiB+64 && checkpointPrelaunchBounded(r)
}
func legacyAmbiguousResultSHA256(r TransitionAmbiguousResult) string {
	if !legacyAmbiguousResultValidFor(r, r.Command) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-ambiguous-result/v1", r)
}
func legacyAmbiguousStoreRetirement(r TransitionAmbiguousResult) checkpoint.TransitionAmbiguousRetirement {
	if !legacyAmbiguousResultValidFor(r, r.Command) {
		return checkpoint.TransitionAmbiguousRetirement{}
	}
	pin, _ := r.Command.Prepared.SHA256()
	return checkpoint.TransitionAmbiguousRetirement{Version: 1, ClaimSHA256: r.Command.ExpectedOwnership.ClaimSHA256(), ExecutionSHA256: r.Command.Execution.SHA256(), PreparedSHA256: pin, AbsenceSHA256: r.Absence.SHA256(), ReceiptSHA256: legacyAmbiguousResultSHA256(r), QuarantineSHA256: r.QuarantineSHA256, RetainedDiskMiB: r.RetainedDiskMiB, RetiredAt: r.CompletedAt}
}

func legacyAmbiguousDisposalValid(c TransitionAmbiguousDisposalCommand) bool {
	r := c.Retirement
	return c.Version == 1 && r.ValidFor(r.Command) && c.OperationID != r.Command.OperationID && transitionOperationDistinct(c.OperationID, r.Command.Execution.Request.Command, r.Command.ExpectedOwnership) && checkpointTime(c.IssuedAt) && !c.IssuedAt.Before(r.CompletedAt) && checkpointPrelaunchBounded(c)
}
func legacyAmbiguousDisposalSHA256(c TransitionAmbiguousDisposalCommand) string {
	if !legacyAmbiguousDisposalValid(c) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-ambiguous-disposal-command/v1", c)
}
func legacyAmbiguousDisposalCopyBudget(c TransitionAmbiguousDisposalCommand) int64 {
	if !legacyAmbiguousDisposalValid(c) {
		return 0
	}
	r := c.Retirement.Command.Execution.Request.Command.Manifest.Resources
	return r.MemoryMiB + r.DiskMiB + 64
}
func legacyAmbiguousDisposalPreparationValidFor(p TransitionAmbiguousDisposalPreparation, c TransitionAmbiguousDisposalCommand) bool {
	return p.Version == 1 && c.Valid() && p.CommandSHA256 == c.SHA256() && digestPattern.MatchString(p.RequestSHA256) && operationPattern.MatchString(p.SessionID) && digestPattern.MatchString(p.InventorySHA256) && (p.ExistingResultSHA256 == "" || digestPattern.MatchString(p.ExistingResultSHA256)) && checkpointTime(p.PreparedAt) && checkpointTime(p.ExpiresAt) && !p.PreparedAt.Before(c.IssuedAt) && p.ExpiresAt.After(p.PreparedAt) && p.ExpiresAt.Sub(p.PreparedAt) <= 10*time.Minute
}
func legacyAmbiguousDrainValidFor(d TransitionAmbiguousDrain, c TransitionAmbiguousDisposalCommand) bool {
	pin, err := c.Retirement.Command.Prepared.SHA256()
	return c.Valid() && err == nil && d.Version == 1 && d.CommandSHA256 == c.SHA256() && d.PreparedSHA256 == pin && d.RetirementSHA256 == c.Retirement.SHA256() && checkpointTime(d.DrainedAt) && !d.DrainedAt.Before(c.IssuedAt)
}
func legacyAmbiguousDisposalResultValidFor(r TransitionAmbiguousDisposalResult, c TransitionAmbiguousDisposalCommand) bool {
	return r.Version == 1 && c.Valid() && r.Drain.ValidFor(c) && !r.CompletedAt.Before(r.Drain.DrainedAt) && r.Command.SHA256() == c.SHA256() && r.Preparation.ValidFor(c) && r.QuarantineSHA256 == c.Retirement.QuarantineSHA256 && r.ObjectsRemoved && r.ReleasedCopyDiskMiB == c.CopyBudgetMiB() && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(r.Preparation.PreparedAt) && r.CompletedAt.Before(r.Preparation.ExpiresAt) && checkpointPrelaunchBounded(r)
}
func legacyAmbiguousDisposalResultSHA256(r TransitionAmbiguousDisposalResult) string {
	if !legacyAmbiguousDisposalResultValidFor(r, r.Command) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-ambiguous-disposal-result/v1", r)
}
func legacyAmbiguousStoreDisposal(r TransitionAmbiguousDisposalResult) checkpoint.ResumeRetirementDisposalReference {
	if !legacyAmbiguousDisposalResultValidFor(r, r.Command) {
		return checkpoint.ResumeRetirementDisposalReference{}
	}
	return checkpoint.ResumeRetirementDisposalReference{Version: 1, OperationID: r.Command.OperationID, RetirementSHA256: r.Command.Retirement.StoreRetirement().SHA256(), ReceiptSHA256: legacyAmbiguousDisposalResultSHA256(r), DisposedAt: r.CompletedAt}
}
func legacyAmbiguousIntentValidFor(i transitionAmbiguousDisposalIntent, c TransitionAmbiguousDisposalCommand) bool {
	return i.Version == 1 && c.Valid() && i.Command.SHA256() == c.SHA256() && i.QuarantineSHA256 == c.Retirement.QuarantineSHA256 && checkpointPrelaunchBounded(i)
}

func legacyTerminalSHA256(c TransitionTerminalCommand) string {
	if !c.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-terminal-command/v1", c)
}
func legacyTerminalPreparationValidFor(p TransitionTerminalPreparation, c TransitionTerminalCommand) bool {
	return c.Valid() && p.Version == 1 && p.CommandSHA256 == c.SHA256() && digestPattern.MatchString(p.RequestSHA256) && operationPattern.MatchString(p.SessionID) && digestPattern.MatchString(p.InventorySHA256) && (p.ExistingResultSHA256 == "" || digestPattern.MatchString(p.ExistingResultSHA256)) && checkpointTime(p.PreparedAt) && checkpointTime(p.ExpiresAt) && !p.PreparedAt.Before(c.IssuedAt) && p.ExpiresAt.After(p.PreparedAt) && p.ExpiresAt.Sub(p.PreparedAt) <= 10*time.Minute
}
func legacyTerminalExitReceipt(r TransitionTerminalResult) string {
	if r.Exit == nil {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-exit-proof/v1", struct {
		Command, Inventory, Prepared, Launched string
		Runtime                                checkpoint.RuntimeIdentity
		At                                     time.Time
	}{r.Command.SHA256(), r.Preparation.InventorySHA256, r.PreparedSHA256, r.LaunchedSHA256, r.Exit.Runtime, r.CompletedAt})
}
func legacyTerminalResultValidFor(r TransitionTerminalResult, c TransitionTerminalCommand) bool {
	if !c.Valid() || r.Version != 1 || r.Command.SHA256() != c.SHA256() || !r.Preparation.ValidFor(c) || !checkpointTime(r.CompletedAt) || r.CompletedAt.Before(r.Preparation.PreparedAt) || !r.CompletedAt.Before(r.Preparation.ExpiresAt) || !checkpointPrelaunchBounded(r) {
		return false
	}
	switch c.Kind {
	case "dead_exit":
		return digestPattern.MatchString(r.PreparedSHA256) && digestPattern.MatchString(r.LaunchedSHA256) && r.Exit != nil && r.Exit.Runtime == c.deadRuntime() && (c.Unacknowledged == nil || (r.PreparedSHA256 == c.Unacknowledged.PreparedSHA256 && r.LaunchedSHA256 == c.Unacknowledged.LaunchedSHA256)) && r.Exit.ExitedAt == r.CompletedAt && r.Exit.ReceiptSHA256 == legacyTerminalExitReceipt(r) && r.QuarantineSHA256 == "" && r.RetainedDiskMiB == 0
	case "never_launched":
		b := c.Resume.Manifest.Resources
		return r.Exit == nil && r.LaunchedSHA256 == "" && (r.PreparedSHA256 == "" || digestPattern.MatchString(r.PreparedSHA256)) && digestPattern.MatchString(r.QuarantineSHA256) && r.RetainedDiskMiB >= 0 && r.RetainedDiskMiB <= b.MemoryMiB+b.DiskMiB+64
	}
	return false
}
func legacyTerminalResultSHA256(r TransitionTerminalResult) string {
	if !legacyTerminalResultValidFor(r, r.Command) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-terminal-result/v1", r)
}
func legacyTerminalStoreRetirement(r TransitionTerminalResult) checkpoint.TransitionResumeRetirement {
	if r.Command.Kind != "never_launched" || !legacyTerminalResultValidFor(r, r.Command) {
		return checkpoint.TransitionResumeRetirement{}
	}
	return checkpoint.TransitionResumeRetirement{Version: 1, ClaimSHA256: r.Command.ExpectedOwnership.ClaimSHA256(), ReceiptSHA256: legacyTerminalResultSHA256(r), QuarantineSHA256: r.QuarantineSHA256, RetainedDiskMiB: r.RetainedDiskMiB, RetiredAt: r.CompletedAt}
}

func legacyDisposalValid(c TransitionDisposalCommand) bool {
	r := c.Retirement
	return c.Version == 1 && r.ValidFor(r.Command) && r.Command.Kind == "never_launched" && c.OperationID != r.Command.OperationID && transitionOperationDistinct(c.OperationID, r.Command.Resume, r.Command.ExpectedOwnership) && checkpointTime(c.IssuedAt) && !c.IssuedAt.Before(r.CompletedAt) && checkpointPrelaunchBounded(c)
}
func legacyDisposalSHA256(c TransitionDisposalCommand) string {
	if !legacyDisposalValid(c) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-disposal-command/v1", c)
}
func legacyDisposalCopyBudget(c TransitionDisposalCommand) int64 {
	if !legacyDisposalValid(c) {
		return 0
	}
	r := c.Retirement.Command.Resume.Manifest.Resources
	return r.MemoryMiB + r.DiskMiB + 64
}
func legacyDisposalPreparationValidFor(p TransitionDisposalPreparation, c TransitionDisposalCommand) bool {
	return p.Version == 1 && c.Valid() && p.CommandSHA256 == c.SHA256() && digestPattern.MatchString(p.RequestSHA256) && operationPattern.MatchString(p.SessionID) && digestPattern.MatchString(p.InventorySHA256) && (p.ExistingResultSHA256 == "" || digestPattern.MatchString(p.ExistingResultSHA256)) && checkpointTime(p.PreparedAt) && checkpointTime(p.ExpiresAt) && !p.PreparedAt.Before(c.IssuedAt) && p.ExpiresAt.After(p.PreparedAt) && p.ExpiresAt.Sub(p.PreparedAt) <= 10*time.Minute
}
func legacyDisposalResultValidFor(r TransitionDisposalResult, c TransitionDisposalCommand) bool {
	return r.Version == 1 && c.Valid() && r.Command.SHA256() == c.SHA256() && r.Preparation.ValidFor(c) && r.QuarantineSHA256 == c.Retirement.QuarantineSHA256 && r.ObjectsRemoved && r.ReleasedCopyDiskMiB == c.CopyBudgetMiB() && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(r.Preparation.PreparedAt) && r.CompletedAt.Before(r.Preparation.ExpiresAt) && checkpointPrelaunchBounded(r)
}
func legacyDisposalResultSHA256(r TransitionDisposalResult) string {
	if !legacyDisposalResultValidFor(r, r.Command) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-disposal-result/v1", r)
}
func legacyDisposalStoreDisposal(r TransitionDisposalResult) checkpoint.ResumeRetirementDisposalReference {
	if !legacyDisposalResultValidFor(r, r.Command) {
		return checkpoint.ResumeRetirementDisposalReference{}
	}
	return checkpoint.ResumeRetirementDisposalReference{Version: 1, OperationID: r.Command.OperationID, RetirementSHA256: r.Command.Retirement.StoreRetirement().SHA256(), ReceiptSHA256: legacyDisposalResultSHA256(r), DisposedAt: r.CompletedAt}
}

func legacyRetirementSHA256(c CheckpointResumeRetirementCommand) string {
	if !c.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-resume-retirement-command/v1", c)
}
func legacyRetirementFence(c CheckpointResumeRetirementCommand) string {
	if !c.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-resume-retirement-fence/v1", c)
}
func legacyRetirementPreparationValidFor(p CheckpointResumeRetirementPreparation, c CheckpointResumeRetirementCommand) bool {
	return (p.ExistingResultSHA256 == "" || digestPattern.MatchString(p.ExistingResultSHA256)) && p.Version == 1 && c.Valid() && p.CommandSHA256 == c.SHA256() && digestPattern.MatchString(p.RequestSHA256) && operationPattern.MatchString(p.SessionID) && digestPattern.MatchString(p.InventorySHA256) && checkpointTime(p.PreparedAt) && checkpointTime(p.ExpiresAt) && !p.PreparedAt.Before(c.IssuedAt) && p.ExpiresAt.After(p.PreparedAt) && p.ExpiresAt.Sub(p.PreparedAt) <= 10*time.Minute
}
func legacyRetirementResultValidFor(r CheckpointResumeRetirementResult, c CheckpointResumeRetirementCommand) bool {
	return c.Valid() && r.Version == 1 && r.Command.SHA256() == c.SHA256() && r.FenceSHA256 == c.FenceSHA256() && r.Preparation.ValidFor(c) && digestPattern.MatchString(r.QuarantineSHA256) && r.QuarantineSHA256 == r.Preparation.InventorySHA256 && r.RetainedDiskMiB >= 0 && r.RetainedDiskMiB <= c.Resume.Manifest.Resources.MemoryMiB+c.Resume.Manifest.Resources.DiskMiB+64 && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(r.Preparation.PreparedAt) && r.CompletedAt.Before(r.Preparation.ExpiresAt) && checkpointPrelaunchBounded(r)
}
func legacyRetirementResultSHA256(r CheckpointResumeRetirementResult) string {
	if !legacyRetirementResultValidFor(r, r.Command) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-resume-retirement-result/v1", r)
}
func legacyRetirementStore(r CheckpointResumeRetirementResult) checkpoint.UnlaunchedResumeRetirement {
	if !legacyRetirementResultValidFor(r, r.Command) {
		return checkpoint.UnlaunchedResumeRetirement{}
	}
	return checkpoint.UnlaunchedResumeRetirement{Version: 1, Resume: r.Command.Resume.ResumeIdentity(), ManifestSHA256: r.Command.Resume.ManifestSHA256, ReceiptSHA256: legacyRetirementResultSHA256(r), QuarantineSHA256: r.QuarantineSHA256, RetainedDiskMiB: r.RetainedDiskMiB, RetiredAt: r.CompletedAt}
}

func legacyPredecessorValid(c TransitionPredecessorDisposalCommand) bool {
	r, t := c.Retirement, c.Transition
	if c.Version != 1 || !t.Valid() || !r.ValidFor(r.Command) || r.Command.Resume.ManifestSHA256 != t.ManifestSHA256 || r.Command.Resume.Manifest.SHA256() != t.ManifestSHA256 || c.OperationID == r.Command.OperationID || !transitionOperationDistinct(c.OperationID, t, checkpoint.TransitionOwnership{PriorOwnership: t.PriorOwnership}) || !checkpointTime(c.IssuedAt) || c.IssuedAt.Before(t.IssuedAt) || c.IssuedAt.Before(r.CompletedAt) || !checkpointPrelaunchBounded(c) {
		return false
	}
	if previous := c.PreviousDisposal; previous != nil {
		if !previous.Valid() || previous.Retirement.SHA256() != r.SHA256() || previous.OperationID == c.OperationID || !transitionOperationDistinct(previous.OperationID, t, checkpoint.TransitionOwnership{PriorOwnership: t.PriorOwnership}) || previous.IssuedAt.After(c.IssuedAt) {
			return false
		}
	}
	prior := t.PriorOwnership
	for i, old := range prior.RetiredAttempts {
		if old != r.StoreRetirement() {
			continue
		}
		expected := r.Command.ExpectedOwnership
		if expected.SourceExit == nil || prior.SourceExit == nil || *expected.SourceExit != *prior.SourceExit || len(expected.RetiredAttempts) != i {
			return false
		}
		for j := 0; j < i; j++ {
			if expected.RetiredAttempts[j] != prior.RetiredAttempts[j] {
				return false
			}
		}
		return true
	}
	return false
}
func legacyPredecessorSHA256(c TransitionPredecessorDisposalCommand) string {
	if !legacyPredecessorValid(c) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-predecessor-disposal-command/v1", c)
}
func legacyPredecessorCopyBudget(c TransitionPredecessorDisposalCommand) int64 {
	if !legacyPredecessorValid(c) {
		return 0
	}
	r := c.Retirement.Command.Resume.Manifest.Resources
	return r.MemoryMiB + r.DiskMiB + 64
}
func legacyPredecessorPreparationValidFor(p TransitionPredecessorDisposalPreparation, c TransitionPredecessorDisposalCommand) bool {
	return p.Version == 1 && c.Valid() && p.CommandSHA256 == c.SHA256() && digestPattern.MatchString(p.RequestSHA256) && operationPattern.MatchString(p.SessionID) && digestPattern.MatchString(p.InventorySHA256) && (p.ExistingResultSHA256 == "" || digestPattern.MatchString(p.ExistingResultSHA256)) && checkpointTime(p.PreparedAt) && checkpointTime(p.ExpiresAt) && !p.PreparedAt.Before(c.IssuedAt) && p.ExpiresAt.After(p.PreparedAt) && p.ExpiresAt.Sub(p.PreparedAt) <= 10*time.Minute
}
func legacyPredecessorResultValidFor(r TransitionPredecessorDisposalResult, c TransitionPredecessorDisposalCommand) bool {
	return r.Version == 1 && c.Valid() && r.Command.SHA256() == c.SHA256() && r.Preparation.ValidFor(c) && r.QuarantineSHA256 == c.Retirement.QuarantineSHA256 && r.ObjectsRemoved && r.ReleasedCopyDiskMiB == c.CopyBudgetMiB() && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(r.Preparation.PreparedAt) && r.CompletedAt.Before(r.Preparation.ExpiresAt) && checkpointPrelaunchBounded(r)
}
func legacyPredecessorResultSHA256(r TransitionPredecessorDisposalResult) string {
	if !legacyPredecessorResultValidFor(r, r.Command) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-predecessor-disposal-result/v1", r)
}
func legacyPredecessorStoreDisposal(r TransitionPredecessorDisposalResult) checkpoint.ResumeRetirementDisposalReference {
	if !legacyPredecessorResultValidFor(r, r.Command) {
		return checkpoint.ResumeRetirementDisposalReference{}
	}
	return checkpoint.ResumeRetirementDisposalReference{Version: 1, OperationID: r.Command.OperationID, RetirementSHA256: r.Command.Retirement.StoreRetirement().SHA256(), ReceiptSHA256: legacyPredecessorResultSHA256(r), DisposedAt: r.CompletedAt}
}

func legacyCollectSHA256(c TransitionCollectCommand) string {
	if !c.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-collect-command/v1", c)
}
func legacyCollectResultValidFor(r TransitionCollectResult, c TransitionCollectCommand) bool {
	if !transitionCleanupBounded(r) || r.Version != 1 || !c.Valid() || r.Command.SHA256() != c.SHA256() || !r.Collection.Valid() || r.Collection.Manifest.SHA256() != c.Resume.Command.ManifestSHA256 || !r.ArtifactsRemoved || !r.BackingRemoved || !checkpointTime(r.CompletedAt) || r.CompletedAt.Before(r.Collection.CollectedAt) || r.Collection.CollectedAt.Before(c.IssuedAt) {
		return false
	}
	o, want := r.Collection.Ownership, c.ExpectedOwnership
	want.Phase = "transition_retired"
	want.Revision++
	want.PriorDisposals = c.PriorDisposals
	return o.SHA256() == want.SHA256()
}
func legacyCollectResultSHA256(r TransitionCollectResult) string {
	if !legacyCollectResultValidFor(r, r.Command) {
		return ""
	}
	return transitionCleanupHash("agents-cloud/checkpoint-transition-collect-result/v1", r)
}

func legacyProbeSHA256(q CheckpointResumeRefusalProbe) string {
	if !q.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-resume-refusal-probe/v1", q)
}
func legacyRefusalValidFor(r CheckpointResumeRefusalResult, q CheckpointResumeRefusalProbe) bool {
	current, expected := r.CurrentCompatibility, q.Resume.CurrentCompatibility
	classificationValid := false
	switch r.Classification {
	case CheckpointResumeRefusalClassification:
		classificationValid = r.Integrity == nil && current != expected
	case CheckpointIntegrityRefusalClassification:
		source := q.Resume.Manifest.Compatibility
		classificationValid = r.Integrity != nil && r.Integrity.ValidFor(q.Resume.Manifest) && current.HostID == source.HostID && current.HostBootID == source.HostBootID && current.Architecture == source.Architecture
	}
	return classificationValid && q.Valid() && r.Version == 1 && r.Probe.SHA256() == q.SHA256() && r.RequestSHA256 == q.SHA256() && current.Valid() && current.HostID == expected.HostID && current.HostBootID == expected.HostBootID && current.Architecture == expected.Architecture && r.OwnershipRevision == 1 && checkpointPrelaunchExitValid(r.SourceExit, q.Resume) && checkpointTime(r.ObservedAt) && q.ValidAt(r.ObservedAt) && !r.ObservedAt.Before(r.SourceExit.ExitedAt) && checkpointPrelaunchBounded(r)
}
func legacyAbortValid(c CheckpointAbortCommand) bool {
	s := c.Resume.Manifest.Source
	return c.Version == 1 && operationPattern.MatchString(c.OperationID) && c.OperationID != c.Resume.Identity.OperationID && c.OperationID != s.StartOperationID && c.OperationID != s.SuspendOperationID && c.OperationID != s.DiskOwnerOperationID && c.Resume.Valid() && c.Refusal.ValidFor(c.Refusal.Probe) && c.Refusal.Probe.Resume.SHA256() == c.Resume.SHA256() && checkpointTime(c.IssuedAt) && !c.IssuedAt.Before(c.Refusal.ObservedAt) && checkpointPrelaunchBounded(c)
}
func legacyAbortSHA256(c CheckpointAbortCommand) string {
	if !legacyAbortValid(c) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-abort-command/v1", c)
}
func legacyAbortFence(c CheckpointAbortCommand) string {
	if !legacyAbortValid(c) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-abort-fence/v1", c)
}
func legacyAbortResultValidFor(r CheckpointAbortResult, c CheckpointAbortCommand) bool {
	return c.Valid() && r.Version == 1 && r.Command.SHA256() == c.SHA256() && r.FenceSHA256 == c.FenceSHA256() && r.SourceExit == c.Refusal.SourceExit && r.OwnershipRevision == c.Refusal.OwnershipRevision && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(c.IssuedAt) && checkpointPrelaunchBounded(r)
}

func legacyColdValid(c CheckpointColdRecoveryCommand) bool {
	if c.Version != 1 || !c.Abort.ValidFor(c.Abort.Command) || !c.ProcessLossAcknowledged || c.DiskConsistency != CheckpointColdDiskConsistency || !checkpointTime(c.IssuedAt) || c.IssuedAt.Before(c.Abort.CompletedAt) || (c.MachineCommandSHA256 != "" && !digestPattern.MatchString(c.MachineCommandSHA256)) || !checkpointPrelaunchBounded(c) {
		return false
	}
	r := c.Identity
	old := c.Abort.Command.Resume
	s := old.Manifest.Source
	if r.CommandSHA256 != "" || !operationPattern.MatchString(r.OperationID) || !operationPattern.MatchString(r.AssignmentID) || r.AssignmentEpoch != 1 || !digestPattern.MatchString(r.NodeGenerationSHA256) || r.MachineGeneration != old.Identity.MachineGeneration+1 || r.MachineGeneration > 1024 {
		return false
	}
	for _, id := range []string{old.Identity.OperationID, c.Abort.Command.OperationID, s.StartOperationID, s.SuspendOperationID, s.DiskOwnerOperationID} {
		if r.OperationID == id {
			return false
		}
	}
	return r.AssignmentID != old.Identity.AssignmentID && r.AssignmentID != s.AssignmentID
}
func legacyColdSHA256(c CheckpointColdRecoveryCommand) string {
	if !legacyColdValid(c) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-cold-recovery-command/v1", c)
}
func legacyColdResultValidFor(r CheckpointColdRecoveryResult, c CheckpointColdRecoveryCommand) bool {
	if !c.Valid() || r.Version != 1 || r.Command.SHA256() != c.SHA256() || !r.ProcessStateLost || !checkpointPrelaunchBounded(r) {
		return false
	}
	s := r.Status
	m := c.Abort.Command.Resume.Manifest
	if !ColdCompatibilityMatches(m.Compatibility, r.CurrentCompatibility) || !s.ValidObservation() || s.State != "running" || !s.StartedSuccessfully() || s.OperationID != c.Identity.OperationID || s.CommandSHA256 != c.SHA256() || !digestPattern.MatchString(s.ProfileSHA256) || s.NetworkMode != m.Source.NetworkMode || s.GuestBootID == m.Source.GuestBootID || s.RuntimeProfile == nil || *s.RuntimeProfile != m.Resources || s.RuntimeProfileSHA256 != m.Resources.SHA256() || !checkpointTime(s.StartedAt) || s.StartedAt.Before(c.IssuedAt) || !checkpointTime(r.CompletedAt) || r.CompletedAt.Before(s.StartedAt) {
		return false
	}
	return checkpointRuntimeMatches(r.Runtime, c.Identity.OperationID, c.SHA256(), r.CurrentCompatibility.HostBootID)
}
func legacyColdDisposalResultValidFor(r CheckpointColdDisposalResult, c CheckpointColdDisposalCommand) bool {
	if !c.Valid() || r.Version != 1 || r.Command.SHA256() != c.SHA256() || r.FenceSHA256 != c.FenceSHA256() || r.ColdCommandSHA256 != c.Cold.SHA256() || !r.NoLaunchVerified || !r.ArtifactsRemoved || !checkpointTime(r.CompletedAt) || r.CompletedAt.Before(c.IssuedAt) || !checkpointPrelaunchBounded(r) {
		return false
	}
	if r.TargetAllocated {
		return digestPattern.MatchString(r.TargetProfileSHA256)
	}
	return r.TargetProfileSHA256 == ""
}
func legacyColdContainedResultValidFor(r CheckpointColdContainedRecoveryResult, c CheckpointColdContainedRecoveryCommand) bool {
	return c.Valid() && r.Version == 1 && r.Command.SHA256() == c.SHA256() && r.FenceSHA256 == c.FenceSHA256() && r.ColdCommandSHA256 == c.Cold.SHA256() && digestPattern.MatchString(r.TargetProfileSHA256) && digestPattern.MatchString(r.PreparedSHA256) && digestPattern.MatchString(r.ContainmentSHA256) && r.HostBootID == c.Cold.Abort.Command.Resume.Manifest.Compatibility.HostBootID && r.Helper.Valid() && r.Cgroup.Valid() && r.HelperExited && r.KillIssued && checkpointTime(r.KillRequestedAt) && !r.KillRequestedAt.Before(c.IssuedAt) && checkpointTime(r.DrainedAt) && !r.DrainedAt.Before(r.KillRequestedAt) && !r.CompletedAt.Before(r.DrainedAt) && r.ResourcesRemoved && r.ArtifactsRemoved && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(c.IssuedAt) && checkpointPrelaunchBounded(r)
}
func legacyColdLaunchResultValidFor(r CheckpointColdLaunchRecoveryResult, c CheckpointColdLaunchRecoveryCommand) bool {
	return c.Valid() && r.Version == 1 && r.Command.SHA256() == c.SHA256() && r.FenceSHA256 == c.FenceSHA256() && r.ColdCommandSHA256 == c.Cold.SHA256() && digestPattern.MatchString(r.TargetProfileSHA256) && digestPattern.MatchString(r.PreparedSHA256) && digestPattern.MatchString(r.LaunchedSHA256) && r.HostBootID == c.Cold.Abort.Command.Resume.Manifest.Compatibility.HostBootID && r.Helper.Valid() && r.Process.Valid() && r.Helper.PID != r.Process.PID && r.ExecutorsExited && r.ResourcesRemoved && r.ArtifactsRemoved && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(c.IssuedAt) && checkpointPrelaunchBounded(r)
}

// TestValidateOnceMatchesLegacyFormulas compares every changed public method,
// and the unexported once-validated paths, with the previous formula on each
// fixture and on every single-leaf mutation of it. Each case also binds the
// mutated value against the unmutated counterpart, covering a result bound to
// a different command and a command bound to a different result.
func TestValidateOnceMatchesLegacyFormulas(t *testing.T) {
	t.Parallel()
	ambiguous := ambiguousResultFixture(t)
	runEquivalence(t, "ambiguous_result", ambiguous, 3, func(r TransitionAmbiguousResult) bool { return legacyAmbiguousResultValidFor(r, r.Command) }, func(e *equivalence, l string, r TransitionAmbiguousResult) {
		base := ambiguous
		for _, pair := range [][2]TransitionAmbiguousResult{{r, r}, {r, base}, {base, r}} {
			x, c := pair[0], pair[1].Command
			e.same(l+" ValidFor", legacyAmbiguousResultValidFor(x, c), x.ValidFor(c))
			e.same(l+" Preparation.ValidFor", legacyAmbiguousPreparationValidFor(x.Preparation, c), x.Preparation.ValidFor(c))
			e.same(l+" Absence.ValidFor", legacyAmbiguousAbsenceValidFor(x.Absence, c), x.Absence.ValidFor(c))
			e.same(l+" Execution.AcceptsResult", legacyAmbiguousPreparationValidFor(pair[1].Preparation, c) && legacyAmbiguousResultValidFor(x, c) && ((pair[1].Preparation.ExistingResultSHA256 != "" && pair[1].Preparation.ExistingResultSHA256 == legacyAmbiguousResultSHA256(x)) || (pair[1].Preparation.ExistingResultSHA256 == "" && pair[1].Preparation == x.Preparation)), TransitionAmbiguousExecution{Command: c, Preparation: pair[1].Preparation}.AcceptsResult(x))
		}
		e.same(l+" validSelf", legacyAmbiguousResultValidFor(r, r.Command), r.validSelf())
		e.same(l+" Command.SHA256", legacyAmbiguousCommandSHA256(r.Command), r.Command.SHA256())
		e.same(l+" SHA256", legacyAmbiguousResultSHA256(r), r.SHA256())
		e.same(l+" StoreRetirement", legacyAmbiguousStoreRetirement(r), r.StoreRetirement())
		if r.Command.Valid() {
			e.same(l+" digest", r.Command.SHA256(), r.Command.digest())
		}
	})

	disposal := ambiguousDisposalResultFixture(t)
	runEquivalence(t, "ambiguous_disposal_result", disposal, 3, func(r TransitionAmbiguousDisposalResult) bool {
		return legacyAmbiguousDisposalResultValidFor(r, r.Command)
	}, func(e *equivalence, l string, r TransitionAmbiguousDisposalResult) {
		base := disposal
		for _, pair := range [][2]TransitionAmbiguousDisposalResult{{r, r}, {r, base}, {base, r}} {
			x, c := pair[0], pair[1].Command
			e.same(l+" ValidFor", legacyAmbiguousDisposalResultValidFor(x, c), x.ValidFor(c))
			e.same(l+" Preparation.ValidFor", legacyAmbiguousDisposalPreparationValidFor(x.Preparation, c), x.Preparation.ValidFor(c))
			e.same(l+" Drain.ValidFor", legacyAmbiguousDrainValidFor(x.Drain, c), x.Drain.ValidFor(c))
			intent := transitionAmbiguousDisposalIntent{Version: 1, Command: x.Command, QuarantineSHA256: x.QuarantineSHA256}
			e.same(l+" intent.validFor", legacyAmbiguousIntentValidFor(intent, c), intent.validFor(c))
		}
		c := r.Command
		e.same(l+" Valid", legacyAmbiguousDisposalValid(c), c.Valid())
		e.same(l+" Command.SHA256", legacyAmbiguousDisposalSHA256(c), c.SHA256())
		e.same(l+" CopyBudgetMiB", legacyAmbiguousDisposalCopyBudget(c), c.CopyBudgetMiB())
		e.same(l+" validSelf", legacyAmbiguousDisposalResultValidFor(r, c), r.validSelf())
		e.same(l+" SHA256", legacyAmbiguousDisposalResultSHA256(r), r.SHA256())
		e.same(l+" StoreDisposal", legacyAmbiguousStoreDisposal(r), r.StoreDisposal())
		if c.Valid() {
			e.same(l+" digest", c.SHA256(), c.digest())
			e.same(l+" copyBudgetMiB", c.CopyBudgetMiB(), c.copyBudgetMiB())
			e.same(l+" Retirement.storeRetirement", c.Retirement.StoreRetirement(), c.Retirement.storeRetirement())
		}
	})

	for _, kind := range []string{"dead_exit", "never_launched"} {
		_, terminal := transitionTerminalFixture(t, kind)
		runEquivalence(t, "terminal_result_"+kind, terminal, 3, func(r TransitionTerminalResult) bool { return legacyTerminalResultValidFor(r, r.Command) }, func(e *equivalence, l string, r TransitionTerminalResult) {
			base := terminal
			for _, pair := range [][2]TransitionTerminalResult{{r, r}, {r, base}, {base, r}} {
				x, c := pair[0], pair[1].Command
				e.same(l+" ValidFor", legacyTerminalResultValidFor(x, c), x.ValidFor(c))
				e.same(l+" Preparation.ValidFor", legacyTerminalPreparationValidFor(x.Preparation, c), x.Preparation.ValidFor(c))
			}
			e.same(l+" validSelf", legacyTerminalResultValidFor(r, r.Command), r.validSelf())
			e.same(l+" Command.SHA256", legacyTerminalSHA256(r.Command), r.Command.SHA256())
			e.same(l+" exitReceiptSHA256", legacyTerminalExitReceipt(r), r.exitReceiptSHA256())
			e.same(l+" SHA256", legacyTerminalResultSHA256(r), r.SHA256())
			e.same(l+" StoreRetirement", legacyTerminalStoreRetirement(r), r.StoreRetirement())
		})
	}

	transitionDisposal := transitionDisposalResultFixture(t)
	runEquivalence(t, "transition_disposal_result", transitionDisposal, 3, func(r TransitionDisposalResult) bool { return legacyDisposalResultValidFor(r, r.Command) }, func(e *equivalence, l string, r TransitionDisposalResult) {
		base := transitionDisposal
		for _, pair := range [][2]TransitionDisposalResult{{r, r}, {r, base}, {base, r}} {
			x, c := pair[0], pair[1].Command
			e.same(l+" ValidFor", legacyDisposalResultValidFor(x, c), x.ValidFor(c))
			e.same(l+" Preparation.ValidFor", legacyDisposalPreparationValidFor(x.Preparation, c), x.Preparation.ValidFor(c))
		}
		c := r.Command
		e.same(l+" Valid", legacyDisposalValid(c), c.Valid())
		e.same(l+" Command.SHA256", legacyDisposalSHA256(c), c.SHA256())
		e.same(l+" CopyBudgetMiB", legacyDisposalCopyBudget(c), c.CopyBudgetMiB())
		e.same(l+" validSelf", legacyDisposalResultValidFor(r, c), r.validSelf())
		e.same(l+" SHA256", legacyDisposalResultSHA256(r), r.SHA256())
		e.same(l+" StoreDisposal", legacyDisposalStoreDisposal(r), r.StoreDisposal())
	})

	_, retirement := transitionExecutionAndRetirementFixture(t)
	runEquivalence(t, "resume_retirement_result", retirement, 3, func(r CheckpointResumeRetirementResult) bool { return legacyRetirementResultValidFor(r, r.Command) }, func(e *equivalence, l string, r CheckpointResumeRetirementResult) {
		base := retirement
		for _, pair := range [][2]CheckpointResumeRetirementResult{{r, r}, {r, base}, {base, r}} {
			x, c := pair[0], pair[1].Command
			e.same(l+" ValidFor", legacyRetirementResultValidFor(x, c), x.ValidFor(c))
			e.same(l+" Preparation.ValidFor", legacyRetirementPreparationValidFor(x.Preparation, c), x.Preparation.ValidFor(c))
		}
		e.same(l+" Command.SHA256", legacyRetirementSHA256(r.Command), r.Command.SHA256())
		e.same(l+" Command.FenceSHA256", legacyRetirementFence(r.Command), r.Command.FenceSHA256())
		e.same(l+" validSelf", legacyRetirementResultValidFor(r, r.Command), r.validSelf())
		e.same(l+" SHA256", legacyRetirementResultSHA256(r), r.SHA256())
		e.same(l+" StoreRetirement", legacyRetirementStore(r), r.StoreRetirement())
	})

	_, predecessor := transitionPredecessorDisposalFixture(t)
	runEquivalence(t, "predecessor_disposal_result", predecessor, 3, func(r TransitionPredecessorDisposalResult) bool { return legacyPredecessorResultValidFor(r, r.Command) }, func(e *equivalence, l string, r TransitionPredecessorDisposalResult) {
		base := predecessor
		for _, pair := range [][2]TransitionPredecessorDisposalResult{{r, r}, {r, base}, {base, r}} {
			x, c := pair[0], pair[1].Command
			e.same(l+" ValidFor", legacyPredecessorResultValidFor(x, c), x.ValidFor(c))
			e.same(l+" Preparation.ValidFor", legacyPredecessorPreparationValidFor(x.Preparation, c), x.Preparation.ValidFor(c))
		}
		c := r.Command
		e.same(l+" Valid", legacyPredecessorValid(c), c.Valid())
		e.same(l+" Command.SHA256", legacyPredecessorSHA256(c), c.SHA256())
		e.same(l+" CopyBudgetMiB", legacyPredecessorCopyBudget(c), c.CopyBudgetMiB())
		e.same(l+" validSelf", legacyPredecessorResultValidFor(r, c), r.validSelf())
		e.same(l+" SHA256", legacyPredecessorResultSHA256(r), r.SHA256())
		e.same(l+" StoreDisposal", legacyPredecessorStoreDisposal(r), r.StoreDisposal())
	})

	_, collect := transitionCollectFixture(t)
	runEquivalence(t, "transition_collect_result", collect, 3, func(r TransitionCollectResult) bool { return legacyCollectResultValidFor(r, r.Command) }, func(e *equivalence, l string, r TransitionCollectResult) {
		base := collect
		for _, pair := range [][2]TransitionCollectResult{{r, r}, {r, base}, {base, r}} {
			e.same(l+" ValidFor", legacyCollectResultValidFor(pair[0], pair[1].Command), pair[0].ValidFor(pair[1].Command))
		}
		e.same(l+" Command.SHA256", legacyCollectSHA256(r.Command), r.Command.SHA256())
		e.same(l+" validSelf", legacyCollectResultValidFor(r, r.Command), r.validSelf())
		e.same(l+" SHA256", legacyCollectResultSHA256(r), r.SHA256())
	})

	_, _, _, abort := prelaunchFixture()
	runEquivalence(t, "abort_result", abort, 4, func(r CheckpointAbortResult) bool { return legacyAbortResultValidFor(r, r.Command) }, func(e *equivalence, l string, r CheckpointAbortResult) {
		base := abort
		for _, pair := range [][2]CheckpointAbortResult{{r, r}, {r, base}, {base, r}} {
			e.same(l+" ValidFor", legacyAbortResultValidFor(pair[0], pair[1].Command), pair[0].ValidFor(pair[1].Command))
			e.same(l+" Refusal.ValidFor", legacyRefusalValidFor(pair[0].Command.Refusal, pair[1].Command.Refusal.Probe), pair[0].Command.Refusal.ValidFor(pair[1].Command.Refusal.Probe))
		}
		c := r.Command
		e.same(l+" Refusal.validSelf", legacyRefusalValidFor(c.Refusal, c.Refusal.Probe), c.Refusal.validSelf())
		e.same(l+" Probe.SHA256", legacyProbeSHA256(c.Refusal.Probe), c.Refusal.Probe.SHA256())
		e.same(l+" Valid", legacyAbortValid(c), c.Valid())
		e.same(l+" Command.SHA256", legacyAbortSHA256(c), c.SHA256())
		e.same(l+" Command.FenceSHA256", legacyAbortFence(c), c.FenceSHA256())
		e.same(l+" validSelf", legacyAbortResultValidFor(r, c), r.validSelf())
	})

	_, cold := coldRecoveryFixture()
	runEquivalence(t, "cold_recovery_result", cold, 3, func(r CheckpointColdRecoveryResult) bool { return legacyColdResultValidFor(r, r.Command) }, func(e *equivalence, l string, r CheckpointColdRecoveryResult) {
		base := cold
		for _, pair := range [][2]CheckpointColdRecoveryResult{{r, r}, {r, base}, {base, r}} {
			e.same(l+" ValidFor", legacyColdResultValidFor(pair[0], pair[1].Command), pair[0].ValidFor(pair[1].Command))
		}
		e.same(l+" Valid", legacyColdValid(r.Command), r.Command.Valid())
		e.same(l+" Command.SHA256", legacyColdSHA256(r.Command), r.Command.SHA256())
	})

	coldDisposal, contained, launch := coldLeafFixtures(t)
	runEquivalence(t, "cold_disposal_result", coldDisposal, 2, func(r CheckpointColdDisposalResult) bool { return legacyColdDisposalResultValidFor(r, r.Command) }, func(e *equivalence, l string, r CheckpointColdDisposalResult) {
		for _, pair := range [][2]CheckpointColdDisposalResult{{r, r}, {r, coldDisposal}, {coldDisposal, r}} {
			e.same(l+" ValidFor", legacyColdDisposalResultValidFor(pair[0], pair[1].Command), pair[0].ValidFor(pair[1].Command))
		}
	})
	runEquivalence(t, "cold_contained_result", contained, 2, func(r CheckpointColdContainedRecoveryResult) bool {
		return legacyColdContainedResultValidFor(r, r.Command)
	}, func(e *equivalence, l string, r CheckpointColdContainedRecoveryResult) {
		for _, pair := range [][2]CheckpointColdContainedRecoveryResult{{r, r}, {r, contained}, {contained, r}} {
			e.same(l+" ValidFor", legacyColdContainedResultValidFor(pair[0], pair[1].Command), pair[0].ValidFor(pair[1].Command))
		}
	})
	runEquivalence(t, "cold_launch_result", launch, 2, func(r CheckpointColdLaunchRecoveryResult) bool { return legacyColdLaunchResultValidFor(r, r.Command) }, func(e *equivalence, l string, r CheckpointColdLaunchRecoveryResult) {
		for _, pair := range [][2]CheckpointColdLaunchRecoveryResult{{r, r}, {r, launch}, {launch, r}} {
			e.same(l+" ValidFor", legacyColdLaunchResultValidFor(pair[0], pair[1].Command), pair[0].ValidFor(pair[1].Command))
		}
	})
}

// TestReceiptValidationValidatesEmbeddedCommandOnce bounds each receipt's
// self-validation in units of one validation of its innermost re-validated
// command. Allocation counts are deterministic, unlike timings. The previous
// formulas' costs, measured the same way, are noted per row.
func TestReceiptValidationValidatesEmbeddedCommandOnce(t *testing.T) {
	ambiguous := ambiguousDisposalResultFixture(t)
	_, terminal := transitionTerminalFixture(t, "never_launched")
	transitionDisposal := transitionDisposalResultFixture(t)
	_, predecessor := transitionPredecessorDisposalFixture(t)
	_, cold := coldRecoveryFixture()
	coldDisposal, _, _ := coldLeafFixtures(t)
	units := map[string]float64{
		"ambiguous":   testing.AllocsPerRun(10, func() { ambiguous.Command.Retirement.Command.Valid() }),
		"terminal":    testing.AllocsPerRun(10, func() { terminal.Command.Valid() }),
		"retirement":  testing.AllocsPerRun(10, func() { predecessor.Command.Retirement.Command.Valid() }),
		"predecessor": testing.AllocsPerRun(10, func() { predecessor.Command.Valid() }),
		"abort":       testing.AllocsPerRun(10, func() { cold.Command.Abort.Command.Valid() }),
		"probeResume": testing.AllocsPerRun(10, func() { cold.Command.Abort.Command.Resume.Valid() }),
	}
	for _, tc := range []struct {
		name, unit string
		max        float64
		run        func()
	}{
		{"ambiguous result SHA256", "ambiguous", 1.5, func() { ambiguous.Command.Retirement.SHA256() }},       // was 7.1
		{"ambiguous disposal Valid", "ambiguous", 1.5, func() { ambiguous.Command.Valid() }},                  // was 7.1
		{"ambiguous disposal result SHA256", "ambiguous", 1.5, func() { ambiguous.SHA256() }},                 // was 64
		{"ambiguous disposal StoreDisposal", "ambiguous", 2.5, func() { ambiguous.StoreDisposal() }},          // was 144
		{"terminal result SHA256", "terminal", 1.5, func() { terminal.SHA256() }},                             // was 5.1
		{"transition disposal result SHA256", "terminal", 1.5, func() { transitionDisposal.SHA256() }},        // was 31
		{"retirement result SHA256", "retirement", 2, func() { predecessor.Command.Retirement.SHA256() }},     // was 6.7
		{"predecessor disposal result SHA256", "predecessor", 1.5, func() { predecessor.SHA256() }},           // was 6.0
		{"abort command Valid", "probeResume", 7, func() { cold.Command.Abort.Command.Valid() }},              // was 11.5
		{"cold recovery command SHA256", "abort", 2, func() { cold.Command.SHA256() }},                        // was 4.3
		{"cold recovery result ValidFor", "abort", 4, func() { cold.ValidFor(cold.Command) }},                 // was 21.6
		{"cold disposal result ValidFor", "abort", 4, func() { coldDisposal.ValidFor(coldDisposal.Command) }}, // was 21.4
	} {
		got := testing.AllocsPerRun(10, tc.run) / units[tc.unit]
		t.Logf("%s: %.2f %s validations", tc.name, got, tc.unit)
		if got > tc.max {
			t.Errorf("%s costs %.2f %s validations, want at most %.1f", tc.name, got, tc.unit, tc.max)
		}
	}
}
