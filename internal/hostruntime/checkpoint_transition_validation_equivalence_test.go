package hostruntime

import (
	"bytes"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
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

// Mutation kinds. Every JSON leaf gets each kind that applies to its type.
const (
	transitionMutBoolFlip    = "bool_flip"
	transitionMutIntInc      = "int_inc"
	transitionMutIntDec      = "int_dec"
	transitionMutTimeLater   = "time_later"
	transitionMutTimeEarlier = "time_earlier"
	transitionMutStringLast  = "string_last"
	transitionMutStringEmpty = "string_empty"
	transitionMutArrayDrop   = "array_drop"
)

// transitionMutation is one single-leaf edit of a fixture's JSON: Path holds
// the object keys and array indices from the root, Kind names the edit.
type transitionMutation struct {
	Path []any
	Kind string
	set  func(any) any
}

// transitionJSONPointer renders a path as an RFC 6901 JSON pointer.
func transitionJSONPointer(path []any) string {
	var b strings.Builder
	for _, k := range path {
		b.WriteByte('/')
		switch k := k.(type) {
		case string:
			b.WriteString(strings.NewReplacer("~", "~0", "/", "~1").Replace(k))
		case int:
			b.WriteString(strconv.Itoa(k))
		}
	}
	return b.String()
}

// Field is the mutated leaf (or dropped array) as a JSON pointer; its depth is
// the nesting level.
func (m transitionMutation) Field() string { return transitionJSONPointer(m.Path) }

// Parent is the object or array that holds the mutated leaf.
func (m transitionMutation) Parent() string { return transitionJSONPointer(m.Path[:len(m.Path)-1]) }

func transitionDecodeJSON(t testing.TB, raw []byte) any {
	t.Helper()
	var v any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// transitionMutations lists every single-leaf edit of raw: each string,
// number and bool leaf changes, plus one dropped trailing element per array.
// Strings that are RFC3339 instants move by one microsecond either way; other
// strings change their last character (staying hex for digests) or become
// empty. Object keys are visited in sorted order, so the list (and any subset
// chosen from it) is the same on every run.
func transitionMutations(t testing.TB, raw []byte) []transitionMutation {
	t.Helper()
	var edits []transitionMutation
	at := func(path []any, kind string, set func(any) any) {
		edits = append(edits, transitionMutation{append([]any(nil), path...), kind, set})
	}
	var walk func(v any, path []any)
	walk = func(v any, path []any) {
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(x[k], append(path, k))
			}
		case []any:
			if len(x) > 0 {
				at(path, transitionMutArrayDrop, func(v any) any { a := v.([]any); return a[:len(a)-1] })
			}
			for i, child := range x {
				walk(child, append(path, i))
			}
		case bool:
			at(path, transitionMutBoolFlip, func(v any) any { return !v.(bool) })
		case json.Number:
			at(path, transitionMutIntInc, func(v any) any { n, _ := v.(json.Number).Int64(); return n + 1 })
			at(path, transitionMutIntDec, func(v any) any { n, _ := v.(json.Number).Int64(); return n - 1 })
		case string:
			if ts, err := time.Parse(time.RFC3339Nano, x); err == nil {
				at(path, transitionMutTimeLater, func(any) any { return ts.Add(time.Microsecond).Format(time.RFC3339Nano) })
				at(path, transitionMutTimeEarlier, func(any) any { return ts.Add(-time.Microsecond).Format(time.RFC3339Nano) })
				return
			}
			at(path, transitionMutStringLast, func(v any) any {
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
				at(path, transitionMutStringEmpty, func(any) any { return "" })
			}
		}
	}
	walk(transitionDecodeJSON(t, raw), nil)
	return edits
}

// apply returns raw with the edit applied, or false when the result does not
// marshal. It decodes a fresh tree, so nothing is shared between mutants.
func (m transitionMutation) apply(t testing.TB, raw []byte) ([]byte, bool) {
	t.Helper()
	root := transitionDecodeJSON(t, raw)
	var parent, key any
	cur := root
	for _, k := range m.Path {
		parent, key = cur, k
		switch k := k.(type) {
		case string:
			cur = cur.(map[string]any)[k]
		case int:
			cur = cur.([]any)[k]
		}
	}
	next := m.set(cur)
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
	return b, err == nil
}

// transitionMutantInput identifies one differential input: Variant 0 is the
// plain mutant and Variant k > 0 is that mutant resealed by the k-th reseal
// function.
type transitionMutantInput struct {
	Mutation transitionMutation
	Variant  int
}

func (in transitionMutantInput) String() string {
	if in.Variant < 0 {
		return "base fixture"
	}
	return fmt.Sprintf("%s %s variant %d", in.Mutation.Field(), in.Mutation.Kind, in.Variant)
}

// forEachTransitionMutant feeds check the base value and then, one at a time,
// every decodable single-leaf mutant of it (edits, from transitionMutations)
// whose variant selected marks (see transitionMutantSelection). Inputs are decoded, checked and dropped in turn,
// never collected, so a family's memory stays at one input whatever its size.
//
// Each reseal function adds a variant of every mutant whose derived digests
// are recomputed without validation, as a node that controls the whole DTO
// could. Those are the inputs where an embedded command is invalid but every
// outer hash binding still matches, so a validator that skipped the embedded
// check would accept them.
//
// Shard shard of shards checks only the edits whose index is shard modulo
// shards (and shard 0 the base), so shards of one family run in parallel and
// together check every input exactly once. It returns the number of inputs
// checked.
func forEachTransitionMutant[T any](t *testing.T, base T, edits []transitionMutation, selected [][]bool, shard, shards int, check func(in transitionMutantInput, v T), reseal ...func(*T)) int {
	t.Helper()
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	if shard == 0 {
		check(transitionMutantInput{Variant: -1}, base)
		n++
	}
	for i, e := range edits {
		if i%shards != shard || !anyTrue(selected[i]) {
			continue
		}
		b, ok := e.apply(t, raw)
		if !ok {
			continue
		}
		var v T
		if json.Unmarshal(b, &v) != nil {
			continue
		}
		if selected[i][0] {
			check(transitionMutantInput{e, 0}, v)
			n++
		}
		for k, f := range reseal {
			if !selected[i][k+1] {
				continue
			}
			var w T
			if json.Unmarshal(b, &w) != nil {
				t.Fatal("mutant decode")
			}
			f(&w)
			check(transitionMutantInput{e, k + 1}, w)
			n++
		}
	}
	return n
}

// transitionMutantDecoder returns a memoized report of whether edit i's
// mutant of base decodes into T. Only those mutants are inputs
// (forEachTransitionMutant skips the rest), so the -race selection must pick
// its stratum representatives among them. The result is for one goroutine.
func transitionMutantDecoder[T any](t testing.TB, base T, edits []transitionMutation) func(i int) bool {
	t.Helper()
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	known := make([]int8, len(edits)) // 0 unknown, 1 decodes, -1 does not
	return func(i int) bool {
		if known[i] == 0 {
			known[i] = -1
			if b, ok := edits[i].apply(t, raw); ok {
				var v T
				if json.Unmarshal(b, &v) == nil {
					known[i] = 1
				}
			}
		}
		return known[i] > 0
	}
}

func anyTrue(v []bool) bool {
	for _, b := range v {
		if b {
			return true
		}
	}
	return false
}

// transitionEditsPerShard sizes the parallel shards of a family.
const transitionEditsPerShard = 250

// transitionRaceSubsetSeed fixes the race-build sample. Changing it changes
// which resealed variants run under -race, never which plain mutants run.
const transitionRaceSubsetSeed = "hostruntime/transition-validation-race-subset/v1"

// transitionRaceResealOneIn is the share (1 in N) of resealed variants that
// run under -race beyond the per-stratum representatives.
const transitionRaceResealOneIn = 4

// transitionMutantSelection returns, per edit, which of its variants run
// (index 0 the plain mutant, k the k-th reseal). Undecodable mutants never
// run, whatever is selected. Without subset every variant runs and decodes is
// not called. With subset (the -race build, see transitionRaceSubset):
//
//   - every plain mutant runs, so every field at every nesting level of every
//     receipt family still sees every mutation kind once;
//   - for every reseal function, every (holding object, mutation kind) stratum
//     runs its decodable member (decodes, from transitionMutantDecoder) with
//     the lowest seeded hash, so each object at each nesting level keeps a
//     resealed input of each kind it has;
//   - beyond those, a seeded 1-in-transitionRaceResealOneIn share of the
//     remaining resealed variants runs.
//
// The choice depends only on the family, edit identity and seed, so it is the
// same on every run and every machine.
func transitionMutantSelection(family string, edits []transitionMutation, decodes func(i int) bool, reseals int, subset bool) [][]bool {
	out := make([][]bool, len(edits))
	for i := range out {
		out[i] = make([]bool, reseals+1)
		for k := range out[i] {
			out[i][k] = true
		}
	}
	if !subset {
		return out
	}
	type stratum struct {
		parent, kind string
		variant      int
	}
	type member struct {
		score uint64
		edit  int
	}
	strata := map[stratum][]member{}
	for i, e := range edits {
		for k := 1; k <= reseals; k++ {
			h := fnv.New64a()
			fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%d", transitionRaceSubsetSeed, family, e.Field(), e.Kind, k)
			v := h.Sum64()
			out[i][k] = v%transitionRaceResealOneIn == 0
			s := stratum{e.Parent(), e.Kind, k}
			strata[s] = append(strata[s], member{v, i})
		}
	}
	for s, ms := range strata {
		sort.Slice(ms, func(a, b int) bool {
			return ms[a].score < ms[b].score || (ms[a].score == ms[b].score && ms[a].edit < ms[b].edit)
		})
		for _, m := range ms {
			if decodes(m.edit) {
				out[m.edit][s.variant] = true
				break
			}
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

// transitionEquivalenceFamily is one receipt family of the differential test:
// how many reseal variants each mutant gets, the edits of its valid fixture,
// which of those decode (transitionMutantDecoder), and run, which streams the
// selected inputs of one shard through the current and legacy validators.
type transitionEquivalenceFamily struct {
	name    string
	reseals int
	edits   func(t testing.TB) []transitionMutation
	decodes func(t testing.TB, edits []transitionMutation) func(i int) bool
	run     func(t *testing.T, edits []transitionMutation, selected [][]bool, shard, shards int) (valid, total int)
}

// transitionFamily builds a family whose check fails the test when the current
// and legacy validators disagree on an input and reports whether it is valid.
func transitionFamily[T any](name string, base T, check func(t *testing.T, in transitionMutantInput, v T) bool, reseal ...func(*T)) transitionEquivalenceFamily {
	edits := func(t testing.TB) []transitionMutation {
		t.Helper()
		raw, err := json.Marshal(base)
		if err != nil {
			t.Fatal(err)
		}
		return transitionMutations(t, raw)
	}
	decodes := func(t testing.TB, edits []transitionMutation) func(int) bool {
		return transitionMutantDecoder(t, base, edits)
	}
	return transitionEquivalenceFamily{name: name, reseals: len(reseal), edits: edits, decodes: decodes, run: func(t *testing.T, edits []transitionMutation, selected [][]bool, shard, shards int) (valid, total int) {
		total = forEachTransitionMutant(t, base, edits, selected, shard, shards, func(in transitionMutantInput, v T) {
			if check(t, in, v) {
				valid++
			}
		}, reseal...)
		return valid, total
	}}
}

func transitionEquivalenceFamilies(t *testing.T) (families []transitionEquivalenceFamily, ambiguous TransitionAmbiguousCommand) {
	t.Helper()
	never, _ := transitionTerminalFixture(t, "never_launched")
	dead, _ := transitionTerminalFixture(t, "dead_exit")
	execution := transitionPreparedExecutionFixture(never.Resume)
	at := execution.Preparation.PreparedAt.Add(time.Second)
	p := PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: never.Resume.Identity.OperationID, CommandSHA256: never.Resume.SHA256(), ProfileSHA256: never.Resume.ProfileSHA256, RuntimeProfileSHA256: never.Resume.Manifest.Resources.SHA256(), NetworkMode: never.Resume.Manifest.Source.NetworkMode, RuntimeUID: 61001, RuntimeGID: 61001, BootID: never.Resume.CurrentCompatibility.HostBootID, Helper: ProcessIdentity{2000000999, 2}, Work: ObjectIdentity{1, 2}, Jail: ObjectIdentity{1, 3}, RootDisk: ObjectIdentity{1, 4}, DataDisk: ObjectIdentity{1, 5}, Cgroup: ObjectIdentity{1, 6}, Namespace: ObjectIdentity{1, 7}, RootSize: 4096, DataSize: 4096, PreparedAtUTC: at}
	if p.NetworkMode == "restricted_ipv4_egress" {
		p.NetworkClaimSHA256 = strings.Repeat("8", 64)
	}
	ambiguous = TransitionAmbiguousCommand{Version: 1, OperationID: never.OperationID, Execution: execution, ExecutionGrantSHA256: strings.Repeat("9", 64), ExecutionGrantExpiresAt: at.Add(time.Second), ExpectedOwnership: never.ExpectedOwnership, Prepared: p, IssuedAt: at.Add(2 * time.Second)}
	collect, _ := transitionCollectFixture(t)
	edge := TransitionCleanupEdge{Resume: collect.Resume.Command, Ownership: collect.ExpectedOwnership}
	if !execution.Valid() || !ambiguous.Valid() || !edge.Valid() {
		t.Fatal("fixture")
	}

	terminal := func(t *testing.T, in transitionMutantInput, c TransitionTerminalCommand) bool {
		got, want := c.Valid(), legacyTransitionTerminalCommandValid(c)
		if got != want {
			t.Fatalf("%v: terminal validation %v, legacy %v", in, got, want)
		}
		return got
	}
	families = []transitionEquivalenceFamily{
		transitionFamily("command", never.Resume, func(t *testing.T, in transitionMutantInput, c TransitionResumeCommand) bool {
			if got, want := c.SHA256(), legacyTransitionResumeCommandSHA256(c); got != want {
				t.Fatalf("%v: SHA256 %q, legacy %q", in, got, want)
			}
			if got, want := c.ResumeIdentity(), legacyTransitionResumeIdentity(c); got != want {
				t.Fatalf("%v: ResumeIdentity differs", in)
			}
			if !c.Valid() {
				return false
			}
			if c.validResumeIdentity() != c.ResumeIdentity() || c.digest() != c.SHA256() {
				t.Fatalf("%v: unchecked helpers differ for a valid command", in)
			}
			return true
		}),
		transitionFamily("execution", execution, func(t *testing.T, in transitionMutantInput, e TransitionResumeExecution) bool {
			got, want := e.Valid(), legacyTransitionResumeExecutionValid(e)
			if got != want || e.Preparation.ValidFor(e.Request) != legacyTransitionResumePreparationValidFor(e.Preparation, e.Request) || e.SHA256() != legacyTransitionResumeExecutionSHA256(e) || e.Request.SHA256() != legacyTransitionResumePreparationRequestSHA256(e.Request) {
				t.Fatalf("%v: execution validation %v, legacy %v", in, got, want)
			}
			for _, now := range []time.Time{e.Preparation.PreparedAt, e.Preparation.ExpiresAt.Add(-time.Microsecond), e.Preparation.ExpiresAt} {
				if e.ValidAt(now) != (want && !now.Before(e.Preparation.PreparedAt) && now.Before(e.Preparation.ExpiresAt)) {
					t.Fatalf("%v: ValidAt(%v) differs", in, now)
				}
			}
			return got
		}, resealTransitionExecution),
		transitionFamily("terminal_never_launched", never, terminal, resealTransitionTerminal(false), resealTransitionTerminal(true)),
		transitionFamily("terminal_dead_exit", dead, terminal, resealTransitionTerminal(false), resealTransitionTerminal(true)),
		transitionFamily("terminal_repair", transitionRepairTerminalFixture(t, false), terminal, resealTransitionTerminal(false), resealTransitionTerminal(true)),
		transitionFamily("terminal_no_delivery", transitionRepairTerminalFixture(t, true), terminal, resealTransitionTerminal(false), resealTransitionTerminal(true)),
		transitionFamily("ambiguous", ambiguous, func(t *testing.T, in transitionMutantInput, c TransitionAmbiguousCommand) bool {
			got, want := c.Valid(), legacyTransitionAmbiguousCommandValid(c)
			if got != want {
				t.Fatalf("%v: ambiguous validation %v, legacy %v", in, got, want)
			}
			return got
		}, resealTransitionAmbiguous),
		transitionFamily("cleanup_edge", edge, func(t *testing.T, in transitionMutantInput, e TransitionCleanupEdge) bool {
			got, want := e.Valid(), legacyTransitionCleanupEdgeValid(e)
			if got != want {
				t.Fatalf("%v: cleanup edge validation %v, legacy %v", in, got, want)
			}
			return got
		}, resealTransitionCleanupEdge),
	}
	return families, ambiguous
}

func TestTransitionValidationMatchesLegacyValidators(t *testing.T) {
	families, ambiguous := transitionEquivalenceFamilies(t)
	// Families share only read-only fixtures and validation reads only its
	// value receiver, so families, and interleaved shards of each family, run
	// as parallel subtests (which also lets -race see any shared state the
	// validators might grow). Shards keep the largest families off the
	// critical path; each family's totals are checked once all its shards end.
	for _, f := range families {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()
			edits := f.edits(t)
			selected := transitionMutantSelection(f.name, edits, f.decodes(t, edits), f.reseals, transitionRaceSubset)
			shards := 1 + len(edits)/transitionEditsPerShard
			var mu sync.Mutex
			var valid, total int
			t.Cleanup(func() {
				if t.Failed() {
					return
				}
				t.Logf("%s: %d inputs in %d shards (race subset %v), %d valid under both, %d invalid under both", f.name, total, shards, transitionRaceSubset, valid, total-valid)
				if valid == 0 || valid == total {
					t.Errorf("%s: mutants did not exercise both outcomes", f.name)
				}
			})
			for shard := range shards {
				t.Run(fmt.Sprintf("shard_%d", shard), func(t *testing.T) {
					t.Parallel()
					v, n := f.run(t, edits, selected, shard, shards)
					mu.Lock()
					valid, total = valid+v, total+n
					mu.Unlock()
				})
			}
		})
	}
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

// TestTransitionRaceSubsetCoversEveryMutation proves, in every build, that the
// -race subset of the differential test loses no field, nesting level,
// receipt family or mutation kind: every plain (family, field, kind) tuple of
// the full set is selected, and for every reseal function every (family,
// holding object, kind) stratum keeps at least one resealed input. Both sets
// count only mutants that decode, as only those are ever checked.
func TestTransitionRaceSubsetCoversEveryMutation(t *testing.T) {
	families, _ := transitionEquivalenceFamilies(t)
	var names []string
	for _, f := range families {
		names = append(names, f.name)
	}
	want := []string{"command", "execution", "terminal_never_launched", "terminal_dead_exit", "terminal_repair", "terminal_no_delivery", "ambiguous", "cleanup_edge"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("receipt families %v, want %v", names, want)
	}
	var mu sync.Mutex
	var fullInputs, raceInputs int
	t.Run("families", func(t *testing.T) {
		for _, f := range families {
			t.Run(f.name, func(t *testing.T) {
				t.Parallel()
				full, race := proveTransitionRaceSubset(t, f)
				mu.Lock()
				fullInputs, raceInputs = fullInputs+full, raceInputs+race
				mu.Unlock()
			})
		}
	})
	if t.Failed() {
		return
	}
	t.Logf("race subset: %d of %d mutant inputs", raceInputs, fullInputs)
	if raceInputs >= fullInputs {
		t.Fatal("race subset is not smaller than the full set")
	}
}

// proveTransitionRaceSubset checks one family's race subset against its full
// set and returns how many decodable inputs each holds.
func proveTransitionRaceSubset(t *testing.T, f transitionEquivalenceFamily) (fullInputs, raceInputs int) {
	t.Helper()
	edits := f.edits(t)
	decodes := f.decodes(t, edits)
	full := transitionMutantSelection(f.name, edits, decodes, f.reseals, false)
	race := transitionMutantSelection(f.name, edits, decodes, f.reseals, true)
	// A second enumeration must list the same edits in the same order (so
	// decodability carries over) and select the same subset.
	again := f.edits(t)
	if len(again) != len(edits) {
		t.Fatalf("%s: enumeration is not deterministic", f.name)
	}
	for i := range again {
		if again[i].Field() != edits[i].Field() || again[i].Kind != edits[i].Kind {
			t.Fatalf("%s: enumeration is not deterministic at %d", f.name, i)
		}
	}
	if !reflect.DeepEqual(race, transitionMutantSelection(f.name, again, decodes, f.reseals, true)) {
		t.Fatalf("%s: race subset is not deterministic", f.name)
	}
	type tuple struct{ field, kind string }
	type stratum struct {
		parent, kind string
		variant      int
	}
	fullTuples, raceTuples := map[tuple]bool{}, map[tuple]bool{}
	fullStrata, raceStrata := map[stratum]bool{}, map[stratum]bool{}
	fullDepths, raceDepths := map[int]bool{}, map[int]bool{}
	for i, e := range edits {
		// A mutant that does not decode is no input in either set, so it
		// covers nothing.
		if !decodes(i) {
			continue
		}
		for k := 0; k <= f.reseals; k++ {
			if !full[i][k] {
				t.Fatalf("%s: full set skips %v", f.name, transitionMutantInput{e, k})
			}
			fullInputs++
			fullStrata[stratum{e.Parent(), e.Kind, k}] = true
			if k == 0 {
				fullTuples[tuple{e.Field(), e.Kind}] = true
				fullDepths[len(e.Path)] = true
			}
			if !race[i][k] {
				continue
			}
			raceInputs++
			raceStrata[stratum{e.Parent(), e.Kind, k}] = true
			if k == 0 {
				raceTuples[tuple{e.Field(), e.Kind}] = true
				raceDepths[len(e.Path)] = true
			}
		}
	}
	if len(edits) == 0 || len(fullTuples) == 0 {
		t.Fatalf("%s: no mutations", f.name)
	}
	if !reflect.DeepEqual(fullTuples, raceTuples) || !reflect.DeepEqual(fullDepths, raceDepths) {
		t.Fatalf("%s: race subset drops a (field, mutation kind) tuple: %d of %d kept", f.name, len(raceTuples), len(fullTuples))
	}
	if !reflect.DeepEqual(fullStrata, raceStrata) {
		for s := range fullStrata {
			if !raceStrata[s] {
				t.Errorf("%s: race subset has no input for variant %d of %s in %q", f.name, s.variant, s.kind, s.parent)
			}
		}
		t.FailNow()
	}
	t.Logf("%s: %d edits, %d reseal variants, %d (field, kind) tuples, %d nesting levels, %d strata", f.name, len(edits), f.reseals, len(fullTuples), len(fullDepths), len(fullStrata))
	return fullInputs, raceInputs
}
