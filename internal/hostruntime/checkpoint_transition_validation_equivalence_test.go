package hostruntime

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
)

// The legacy* functions below are verbatim copies of the validators before the
// embedded TransitionResumeCommand was validated once per enclosing check. They
// re-validate the command for every derived digest. The differential test
// requires the current public validators to agree with them on the valid
// fixtures and on every single-field mutation of every JSON leaf, so skipping
// the redundant re-validation cannot change any authority decision.

func legacyTransitionResumeCommandSHA256(c TransitionResumeCommand) string {
	if !c.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-resume-command/v1", c)
}

func legacyTransitionResumeIdentity(c TransitionResumeCommand) checkpoint.ResumeIdentity {
	r := c.Identity
	r.CommandSHA256 = legacyTransitionResumeCommandSHA256(c)
	return r
}

func legacyTransitionResumePreparationRequestSHA256(q TransitionResumePreparationRequest) string {
	if !q.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-resume-preparation-request/v1", q)
}

func legacyTransitionResumePreparationValidFor(p TransitionResumePreparation, q TransitionResumePreparationRequest) bool {
	e := q.Command.Evidence
	return q.Valid() && p.Version == 1 && p.CommandSHA256 == legacyTransitionResumeCommandSHA256(q.Command) && p.RequestSHA256 == legacyTransitionResumePreparationRequestSHA256(q) && operationPattern.MatchString(p.SessionID) && p.SourceProvenanceSHA256 == e.Source.ProvenanceSHA256 && p.TargetProvenanceSHA256 == e.Target.ProvenanceSHA256 && p.CurrentRootSHA256 == e.Target.Root.hash() && p.CurrentLaneSHA256 == e.Target.Qualification.hash() && digestPattern.MatchString(p.PayloadInventorySHA256) && checkpointTime(p.PreparedAt) && checkpointTime(p.ExpiresAt) && q.ValidAt(p.PreparedAt) && p.ExpiresAt.Equal(q.ExpiresAt) && checkpointPrelaunchBounded(p)
}

func legacyTransitionResumeExecutionValid(e TransitionResumeExecution) bool {
	return e.Version == 1 && legacyTransitionResumePreparationValidFor(e.Preparation, e.Request) && checkpointPrelaunchBounded(e)
}

func legacyTransitionResumeExecutionSHA256(e TransitionResumeExecution) string {
	if !legacyTransitionResumeExecutionValid(e) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-resume-execution/v1", e)
}

func legacyTransitionAmbiguousCommandValid(c TransitionAmbiguousCommand) bool {
	r, o, p := c.Execution.Request.Command, c.ExpectedOwnership, c.Prepared
	return c.Version == 1 && legacyTransitionResumeExecutionValid(c.Execution) && digestPattern.MatchString(c.ExecutionGrantSHA256) && checkpointTime(c.ExecutionGrantExpiresAt) && !c.ExecutionGrantExpiresAt.After(c.Execution.Preparation.ExpiresAt) && c.ExecutionGrantExpiresAt.After(c.Execution.Preparation.PreparedAt) && checkpointTime(c.IssuedAt) && !c.IssuedAt.Before(c.ExecutionGrantExpiresAt) && o.ValidFor(r.Manifest) && o.Phase == "transition_claimed" && o.Resume == legacyTransitionResumeIdentity(r) && o.Transition == r.Proof && checkpoint.OwnershipSHA256(o.PriorOwnership) == checkpoint.OwnershipSHA256(r.PriorOwnership) && transitionOperationDistinct(c.OperationID, r, o) && p.Validate() == nil && p.OperationID == r.Identity.OperationID && p.CommandSHA256 == legacyTransitionResumeCommandSHA256(r) && p.ProfileSHA256 == r.ProfileSHA256 && p.RuntimeProfileSHA256 == r.Manifest.Resources.SHA256() && p.BootID == r.CurrentCompatibility.HostBootID && p.NetworkMode == r.Manifest.Source.NetworkMode && !p.PreparedAtUTC.Before(c.Execution.Preparation.PreparedAt) && p.PreparedAtUTC.Before(c.ExecutionGrantExpiresAt) && checkpointPrelaunchBounded(c)
}

func legacyTransitionTerminalCommandValid(c TransitionTerminalCommand) bool {
	o, r := c.ExpectedOwnership, c.Resume
	if c.NoDelivery && c.RepairAuthorization == nil {
		return false
	}
	if c.Version != 1 || !r.Valid() || !o.ValidFor(r.Manifest) || o.Resume != legacyTransitionResumeIdentity(r) || o.Transition != r.Proof || checkpoint.OwnershipSHA256(o.PriorOwnership) != checkpoint.OwnershipSHA256(r.PriorOwnership) || !transitionOperationDistinct(c.OperationID, r, o) || !checkpointTime(c.IssuedAt) || c.IssuedAt.Before(r.IssuedAt) || !checkpointPrelaunchBounded(c) {
		return false
	}
	if a := c.RepairAuthorization; a != nil {
		initial := checkpoint.TransitionOwnership{Version: 3, CheckpointID: r.Manifest.CheckpointID, ManifestSHA256: r.ManifestSHA256, Revision: r.PriorOwnership.Revision + 1, Phase: "transition_claimed", PriorOwnership: r.PriorOwnership, Transition: r.Proof, Resume: legacyTransitionResumeIdentity(r)}
		p := a.Grant.Payload
		if c.Kind != "never_launched" || c.Unacknowledged != nil || o.SHA256() != initial.SHA256() || a.Version != 1 || !legacyTransitionResumeExecutionValid(a.Execution) || legacyTransitionResumeCommandSHA256(a.Execution.Request.Command) != legacyTransitionResumeCommandSHA256(r) || a.Grant.Signature == "" || p.Scope != executiongrant.CheckpointTransitionResumeScope || p.CommandSHA256 != legacyTransitionResumeExecutionSHA256(a.Execution) || p.OperationID != r.Identity.OperationID || p.NodeID != r.Evidence.NodeID || p.NodeGenerationSHA256 != r.Identity.NodeGenerationSHA256 || !p.ExpiresAt.After(p.IssuedAt) || p.IssuedAt.Before(a.Execution.Preparation.PreparedAt) || p.ExpiresAt.After(a.Execution.Preparation.ExpiresAt) || c.IssuedAt.Before(p.ExpiresAt) {
			return false
		}
	}
	switch c.Kind {
	case "dead_exit":
		if o.Phase == "transition_running" {
			return o.Runtime != nil && c.Unacknowledged == nil
		}
		if o.Phase != "transition_claimed" || o.Runtime != nil || c.Unacknowledged == nil {
			return false
		}
		a := c.Unacknowledged
		runtime := a.Runtime
		return digestPattern.MatchString(a.PreparedSHA256) && digestPattern.MatchString(a.LaunchedSHA256) && runtime.OperationID == r.Identity.OperationID && runtime.CommandSHA256 == legacyTransitionResumeCommandSHA256(r) && runtime.HostBootID == r.CurrentCompatibility.HostBootID && runtime.PID > 0 && runtime.StartTicks > 0 && runtime.CgroupDevice > 0 && runtime.CgroupInode > 0
	case "never_launched":
		return o.Phase == "transition_claimed" && o.Runtime == nil && c.Unacknowledged == nil
	default:
		return false
	}
}

// legacyTransitionCleanupEdgeValid differs from the current validator only in
// its prefix; nested Ambiguous/Terminal/Disposal results are checked through
// their (separately compared) current validators exactly as before.
func legacyTransitionCleanupEdgeValid(e TransitionCleanupEdge) bool {
	r, o := e.Resume, e.Ownership
	if !r.Valid() || !o.ValidFor(r.Manifest) || o.Resume != legacyTransitionResumeIdentity(r) || o.Transition != r.Proof || checkpoint.OwnershipSHA256(o.PriorOwnership) != checkpoint.OwnershipSHA256(r.PriorOwnership) {
		return false
	}
	if o.Phase != "transition_exited" && o.Phase != "transition_quarantined" && o.Phase != "transition_ambiguous_quarantined" && o.Phase != "transition_retired" {
		return false
	}
	if o.AmbiguousRetirement != nil {
		return e.Terminal == nil && e.Disposal == nil && e.Ambiguous != nil && e.Ambiguous.ValidFor(e.Ambiguous.Command) && legacyTransitionResumeCommandSHA256(e.Ambiguous.Command.Execution.Request.Command) == legacyTransitionResumeCommandSHA256(r) && e.Ambiguous.StoreRetirement() == *o.AmbiguousRetirement && e.AmbiguousDisposal != nil && e.AmbiguousDisposal.ValidFor(e.AmbiguousDisposal.Command) && e.AmbiguousDisposal.Command.Retirement.SHA256() == e.Ambiguous.SHA256()
	}
	if e.Ambiguous != nil || e.AmbiguousDisposal != nil {
		return false
	}
	if o.UnlaunchedRetirement != nil {
		return e.Terminal != nil && e.Terminal.ValidFor(e.Terminal.Command) && legacyTransitionResumeCommandSHA256(e.Terminal.Command.Resume) == legacyTransitionResumeCommandSHA256(r) && e.Terminal.StoreRetirement() == *o.UnlaunchedRetirement && e.Disposal != nil && e.Disposal.ValidFor(e.Disposal.Command) && e.Disposal.Command.Retirement.SHA256() == e.Terminal.SHA256()
	}
	if o.ResumeExit == nil || e.Disposal != nil {
		return false
	}
	if e.Terminal != nil {
		return e.Terminal.ValidFor(e.Terminal.Command) && legacyTransitionResumeCommandSHA256(e.Terminal.Command.Resume) == legacyTransitionResumeCommandSHA256(r) && e.Terminal.Exit != nil && *e.Terminal.Exit == *o.ResumeExit
	}
	return true
}

// transitionJSONMutants returns base followed by every decodable value that
// differs from base in exactly one JSON leaf (string, number or bool), plus
// one dropped trailing element per array. Strings that are RFC3339 instants
// move by one microsecond either way; other strings change their last
// character (staying hex for digests) or become empty.
//
// Each reseal function adds a second variant of every mutant whose derived
// digests are recomputed without validation, as a node that controls the
// whole DTO could. Those are the inputs where an embedded command is invalid
// but every outer hash binding still matches, so a validator that skipped
// the embedded check would accept them.
func transitionJSONMutants[T any](t *testing.T, base T, reseal ...func(*T)) []T {
	t.Helper()
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	decode := func() any {
		var v any
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		if err := d.Decode(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	type edit struct {
		path []any
		set  func(any) any
	}
	var edits []edit
	var walk func(v any, path []any)
	at := func(path []any, set func(any) any) {
		edits = append(edits, edit{append([]any(nil), path...), set})
	}
	walk = func(v any, path []any) {
		switch x := v.(type) {
		case map[string]any:
			for k, child := range x {
				walk(child, append(path, k))
			}
		case []any:
			if len(x) > 0 {
				at(path, func(v any) any { a := v.([]any); return a[:len(a)-1] })
			}
			for i, child := range x {
				walk(child, append(path, i))
			}
		case bool:
			at(path, func(v any) any { return !v.(bool) })
		case json.Number:
			at(path, func(v any) any { n, _ := v.(json.Number).Int64(); return n + 1 })
			at(path, func(v any) any { n, _ := v.(json.Number).Int64(); return n - 1 })
		case string:
			if ts, err := time.Parse(time.RFC3339Nano, x); err == nil {
				at(path, func(any) any { return ts.Add(time.Microsecond).Format(time.RFC3339Nano) })
				at(path, func(any) any { return ts.Add(-time.Microsecond).Format(time.RFC3339Nano) })
				return
			}
			at(path, func(v any) any {
				s := v.(string)
				if s == "" {
					return "a"
				}
				last := s[len(s)-1]
				repl := byte('0')
				if last == '0' {
					repl = '1'
				}
				return s[:len(s)-1] + string(repl)
			})
			if x != "" {
				at(path, func(any) any { return "" })
			}
		}
	}
	walk(decode(), nil)
	out := []T{base}
	for _, e := range edits {
		root := decode()
		var parent any
		var key any
		cur := root
		for _, k := range e.path {
			parent, key = cur, k
			switch k := k.(type) {
			case string:
				cur = cur.(map[string]any)[k]
			case int:
				cur = cur.([]any)[k]
			}
		}
		next := e.set(cur)
		if parent == nil {
			root = next
		} else {
			switch k := key.(type) {
			case string:
				parent.(map[string]any)[k] = next
			case int:
				parent.([]any)[k] = next
			}
		}
		b, err := json.Marshal(root)
		if err != nil {
			continue
		}
		var v T
		if json.Unmarshal(b, &v) != nil {
			continue
		}
		out = append(out, v)
		for _, f := range reseal {
			var w T
			if json.Unmarshal(b, &w) != nil {
				t.Fatal("mutant decode")
			}
			f(&w)
			out = append(out, w)
		}
	}
	return out
}

// The reseal helpers bind outer digests to the (possibly invalid) embedded
// values with the unchecked hash, never with a validating accessor.
func resealTransitionExecution(e *TransitionResumeExecution) {
	e.Preparation.CommandSHA256 = e.Request.Command.digest()
	e.Preparation.RequestSHA256 = e.Request.digest()
	e.Preparation.ExpiresAt = e.Request.ExpiresAt
}

func resealTransitionOwnership(o *checkpoint.TransitionOwnership, r TransitionResumeCommand) {
	o.Resume = r.validResumeIdentity()
	if o.Runtime != nil {
		rt := *o.Runtime
		rt.CommandSHA256 = r.digest()
		o.Runtime = &rt
	}
	if o.ResumeExit != nil {
		x := *o.ResumeExit
		x.Runtime.CommandSHA256 = r.digest()
		o.ResumeExit = &x
	}
}

func resealTransitionAmbiguous(c *TransitionAmbiguousCommand) {
	resealTransitionExecution(&c.Execution)
	r := c.Execution.Request.Command
	resealTransitionOwnership(&c.ExpectedOwnership, r)
	c.Prepared.CommandSHA256 = r.digest()
}

// resealTransitionTerminal reseals the terminal command; with syncRepair the
// repair execution also adopts the (mutated) resume command first.
func resealTransitionTerminal(syncRepair bool) func(*TransitionTerminalCommand) {
	return func(c *TransitionTerminalCommand) {
		resealTransitionOwnership(&c.ExpectedOwnership, c.Resume)
		if u := c.Unacknowledged; u != nil {
			x := *u
			x.Runtime.CommandSHA256 = c.Resume.digest()
			c.Unacknowledged = &x
		}
		if a := c.RepairAuthorization; a != nil {
			x := *a
			if syncRepair {
				x.Execution.Request.Command = c.Resume
			}
			resealTransitionExecution(&x.Execution)
			x.Grant.Payload.CommandSHA256 = checkpointPrelaunchHash("agents-cloud/checkpoint-transition-resume-execution/v1", x.Execution)
			c.RepairAuthorization = &x
		}
	}
}

func resealTransitionCleanupEdge(e *TransitionCleanupEdge) {
	resealTransitionOwnership(&e.Ownership, e.Resume)
}

func transitionRepairTerminalFixture(t *testing.T, noDelivery bool) TransitionTerminalCommand {
	t.Helper()
	c, _ := transitionTerminalFixture(t, "never_launched")
	e := transitionPreparedExecutionFixture(c.Resume)
	at := e.Preparation.PreparedAt
	a := TransitionExecutionAuthorization{Version: 1, Execution: e, Grant: executiongrant.Grant{Signature: "signature", Payload: executiongrant.Payload{Version: 1, Scope: executiongrant.CheckpointTransitionResumeScope, KeyID: "key", CommandSHA256: e.SHA256(), NodeID: c.Resume.Evidence.NodeID, NodeGenerationSHA256: c.Resume.Identity.NodeGenerationSHA256, OperationID: c.Resume.Identity.OperationID, IssuedAt: at, ExpiresAt: at.Add(30 * time.Second)}}}
	c.RepairAuthorization = &a
	c.NoDelivery = noDelivery
	c.IssuedAt = a.Grant.Payload.ExpiresAt
	if !c.Valid() {
		t.Fatal("invalid repair terminal fixture")
	}
	return c
}

func TestTransitionValidationMatchesLegacyValidators(t *testing.T) {
	never, _ := transitionTerminalFixture(t, "never_launched")
	dead, _ := transitionTerminalFixture(t, "dead_exit")
	execution := transitionPreparedExecutionFixture(never.Resume)
	at := execution.Preparation.PreparedAt.Add(time.Second)
	p := PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: never.Resume.Identity.OperationID, CommandSHA256: never.Resume.SHA256(), ProfileSHA256: never.Resume.ProfileSHA256, RuntimeProfileSHA256: never.Resume.Manifest.Resources.SHA256(), NetworkMode: never.Resume.Manifest.Source.NetworkMode, RuntimeUID: 61001, RuntimeGID: 61001, BootID: never.Resume.CurrentCompatibility.HostBootID, Helper: ProcessIdentity{999, 2}, Work: ObjectIdentity{1, 2}, Jail: ObjectIdentity{1, 3}, RootDisk: ObjectIdentity{1, 4}, DataDisk: ObjectIdentity{1, 5}, Cgroup: ObjectIdentity{1, 6}, Namespace: ObjectIdentity{1, 7}, RootSize: 4096, DataSize: 4096, PreparedAtUTC: at}
	if p.NetworkMode == "restricted_ipv4_egress" {
		p.NetworkClaimSHA256 = strings.Repeat("8", 64)
	}
	ambiguous := TransitionAmbiguousCommand{Version: 1, OperationID: never.OperationID, Execution: execution, ExecutionGrantSHA256: strings.Repeat("9", 64), ExecutionGrantExpiresAt: at.Add(time.Second), ExpectedOwnership: never.ExpectedOwnership, Prepared: p, IssuedAt: at.Add(2 * time.Second)}
	collect, _ := transitionCollectFixture(t)
	edge := TransitionCleanupEdge{Resume: collect.Resume.Command, Ownership: collect.ExpectedOwnership}
	if !execution.Valid() || !ambiguous.Valid() || !edge.Valid() {
		t.Fatal("fixture")
	}

	type outcome struct{ valid int }
	report := func(name string, o outcome, total int) {
		t.Logf("%s: %d inputs, %d valid under both, %d invalid under both", name, total, o.valid, total-o.valid)
		if o.valid == 0 || o.valid == total {
			t.Fatalf("%s: mutants did not exercise both outcomes", name)
		}
	}

	t.Run("command", func(t *testing.T) {
		var o outcome
		inputs := transitionJSONMutants(t, never.Resume)
		for i, c := range inputs {
			if got, want := c.SHA256(), legacyTransitionResumeCommandSHA256(c); got != want {
				t.Fatalf("mutant %d: SHA256 %q, legacy %q", i, got, want)
			}
			if got, want := c.ResumeIdentity(), legacyTransitionResumeIdentity(c); got != want {
				t.Fatalf("mutant %d: ResumeIdentity differs", i)
			}
			if c.Valid() {
				o.valid++
				if c.validResumeIdentity() != c.ResumeIdentity() || c.digest() != c.SHA256() {
					t.Fatalf("mutant %d: unchecked helpers differ for a valid command", i)
				}
			}
		}
		report("command", o, len(inputs))
	})
	t.Run("execution", func(t *testing.T) {
		var o outcome
		inputs := transitionJSONMutants(t, execution, resealTransitionExecution)
		for i, e := range inputs {
			got, want := e.Valid(), legacyTransitionResumeExecutionValid(e)
			if got != want || e.Preparation.ValidFor(e.Request) != legacyTransitionResumePreparationValidFor(e.Preparation, e.Request) || e.SHA256() != legacyTransitionResumeExecutionSHA256(e) || e.Request.SHA256() != legacyTransitionResumePreparationRequestSHA256(e.Request) {
				t.Fatalf("mutant %d: execution validation %v, legacy %v", i, got, want)
			}
			for _, now := range []time.Time{e.Preparation.PreparedAt, e.Preparation.ExpiresAt.Add(-time.Microsecond), e.Preparation.ExpiresAt} {
				if e.ValidAt(now) != (want && !now.Before(e.Preparation.PreparedAt) && now.Before(e.Preparation.ExpiresAt)) {
					t.Fatalf("mutant %d: ValidAt(%v) differs", i, now)
				}
			}
			if got {
				o.valid++
			}
		}
		report("execution", o, len(inputs))
	})
	for _, tc := range []struct {
		name string
		c    TransitionTerminalCommand
	}{
		{"terminal_never_launched", never},
		{"terminal_dead_exit", dead},
		{"terminal_repair", transitionRepairTerminalFixture(t, false)},
		{"terminal_no_delivery", transitionRepairTerminalFixture(t, true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var o outcome
			inputs := transitionJSONMutants(t, tc.c, resealTransitionTerminal(false), resealTransitionTerminal(true))
			for i, c := range inputs {
				got, want := c.Valid(), legacyTransitionTerminalCommandValid(c)
				if got != want {
					t.Fatalf("mutant %d: terminal validation %v, legacy %v", i, got, want)
				}
				if got {
					o.valid++
				}
			}
			report(tc.name, o, len(inputs))
		})
	}
	t.Run("ambiguous", func(t *testing.T) {
		var o outcome
		inputs := transitionJSONMutants(t, ambiguous, resealTransitionAmbiguous)
		for i, c := range inputs {
			got, want := c.Valid(), legacyTransitionAmbiguousCommandValid(c)
			if got != want {
				t.Fatalf("mutant %d: ambiguous validation %v, legacy %v", i, got, want)
			}
			if got {
				o.valid++
			}
		}
		report("ambiguous", o, len(inputs))
	})
	t.Run("cleanup_edge", func(t *testing.T) {
		var o outcome
		inputs := transitionJSONMutants(t, edge, resealTransitionCleanupEdge)
		for i, e := range inputs {
			got, want := e.Valid(), legacyTransitionCleanupEdgeValid(e)
			if got != want {
				t.Fatalf("mutant %d: cleanup edge validation %v, legacy %v", i, got, want)
			}
			if got {
				o.valid++
			}
		}
		report("cleanup_edge", o, len(inputs))
	})
	// Validation reads only its value receiver: checking a value, mutating a
	// copy and checking again must not let the first result leak into the second.
	t.Run("no_reuse_after_mutation", func(t *testing.T) {
		c := ambiguous
		if !c.Valid() {
			t.Fatal("fixture")
		}
		swapped := strings.Repeat("7", 64)
		if c.Execution.Request.Command.MachineCommandSHA256 == swapped {
			swapped = strings.Repeat("6", 64)
		}
		c.Execution.Request.Command.MachineCommandSHA256 = swapped
		if !c.Execution.Request.Command.Valid() || c.Execution.Request.Command.SHA256() == ambiguous.Execution.Request.Command.SHA256() {
			t.Fatal("swapped command fixture")
		}
		if c.Valid() || legacyTransitionAmbiguousCommandValid(c) {
			t.Fatal("swapped embedded command accepted")
		}
		if !ambiguous.Valid() {
			t.Fatal("original rejected after validating a mutated copy")
		}
	})
}
