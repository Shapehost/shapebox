//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// transitionCorpusFixtures are accepted retained roots of every supported
// history group: plain prepared owners, warm suspend/resume, collected
// (version 1, #427 real plans), retired and disposed never-launched resumes
// (#413), a version 2 collection bound to its disposal (#427), ordinary
// terminal recovery with and without failed-copy disposal (#424), and an
// ordinary cleaned owner (#437).
var transitionCorpusFixtures = []struct {
	name  string
	build func(*testing.T) RecoveryInventoryRequest
}{
	{"plain", func(t *testing.T) RecoveryInventoryRequest {
		q, add := inventoryFixture(t)
		owner, peer := strings.Repeat("a", 32), strings.Repeat("c", 32)
		add(owner, owner, 65536)
		add(peer, peer, 65537)
		q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}, {peer, strings.Repeat("1", 32), strings.Repeat("2", 32)}}
		return q
	}},
	{"warm", func(t *testing.T) RecoveryInventoryRequest {
		q, _, _, _ := inventoryWarmFixture(t)
		return q
	}},
	{"collected-v1", func(t *testing.T) RecoveryInventoryRequest {
		q, _ := inventoryCollectedFixture(t)
		inventoryHistoricalCollectionGroup(t, &q, 61002)
		return q
	}},
	{"resume-retired", func(t *testing.T) RecoveryInventoryRequest {
		return newRetiredResumeInventory(t, false, false).q
	}},
	{"resume-disposed", func(t *testing.T) RecoveryInventoryRequest {
		return newRetiredResumeInventory(t, false, true).q
	}},
	{"collected-v2", func(t *testing.T) RecoveryInventoryRequest {
		f := newRetiredResumeInventory(t, false, true)
		retry := f.launchRetry(t)
		f.collectAfterRetry(t, retry, []checkpoint.ResumeRetirementDisposalReference{f.disposed.StoreDisposal()})
		inventoryHistoricalCollectionGroup(t, &f.q, 61002)
		return f.q
	}},
	{"ordinary-terminal", func(t *testing.T) RecoveryInventoryRequest {
		return newOrdinaryResumeInventory(t, ordinaryInventoryOptions{}).q
	}},
	{"ordinary-disposed", func(t *testing.T) RecoveryInventoryRequest {
		return newOrdinaryResumeInventory(t, ordinaryInventoryOptions{dispose: true}).q
	}},
	{"ordinary-cleaned", func(t *testing.T) RecoveryInventoryRequest {
		return newOrdinaryCleanedInventory(t, ordinaryCleanupOptions{}).q
	}},
}

// transitionCorpusRoot locates, in an accepted root, the first owner record of
// persistent-checkpoints and the first checkpoint ownership, which the
// mutations below copy or rewrite.
type transitionCorpusRoot struct {
	root, owner  string
	record       string // fleet/<owner>/persistent-checkpoints/<op>.<phase>.json, or ""
	recordID     string
	ownership    string // fleet/<owner>/checkpoint-artifacts/<cp>.ownership.json, or ""
	checkpointID string
}

func locateTransitionCorpusRoot(t *testing.T, q RecoveryInventoryRequest) transitionCorpusRoot {
	t.Helper()
	r := transitionCorpusRoot{root: q.FleetProfile.Workspace, owner: q.Owners[0].OwnerOperationID}
	owners := make([]string, 0, len(q.Owners))
	for _, o := range q.Owners {
		owners = append(owners, o.OwnerOperationID)
	}
	sort.Strings(owners)
	for _, owner := range owners {
		base := "fleet/" + owner + "/"
		if r.record == "" {
			leaves, _ := filepath.Glob(filepath.Join(r.root, base+"persistent-checkpoints", "*.json"))
			sort.Strings(leaves)
			for _, leaf := range leaves {
				name := filepath.Base(leaf)
				if len(name) > 33 && operationPattern.MatchString(name[:32]) && name[32] == '.' {
					r.owner, r.record, r.recordID = owner, base+"persistent-checkpoints/"+name, name[:32]
					break
				}
			}
		}
		if r.ownership == "" {
			leaves, _ := filepath.Glob(filepath.Join(r.root, base+"checkpoint-artifacts", "*.ownership.json"))
			sort.Strings(leaves)
			for _, leaf := range leaves {
				id := strings.TrimSuffix(filepath.Base(leaf), ".ownership.json")
				if operationPattern.MatchString(id) {
					r.ownership, r.checkpointID = base+"checkpoint-artifacts/"+id+".ownership.json", id
					break
				}
			}
		}
	}
	return r
}

// transitionCorpusMutation changes the accepted root and returns the undo.
// want is the exact path the typed refusal must name, or "" when the mutation
// is a near miss that must be refused with an untyped (pre-existing) reason.
type transitionCorpusMutation struct {
	name  string
	apply func(*testing.T, transitionCorpusRoot) (want string, undo func())
}

func corpusWrite(t *testing.T, r transitionCorpusRoot, relative string, raw []byte) func() {
	t.Helper()
	file := filepath.Join(r.root, relative)
	created := ""
	for dir := filepath.Dir(file); dir != r.root; dir = filepath.Dir(dir) {
		if _, e := os.Lstat(dir); os.IsNotExist(e) {
			created = dir
		}
	}
	if e := os.MkdirAll(filepath.Dir(file), 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Lstat(file); e == nil {
		t.Fatal("corpus mutation would overwrite", relative)
	}
	if e := os.WriteFile(file, raw, 0600); e != nil {
		t.Fatal(e)
	}
	return func() {
		os.Remove(file)
		if created != "" {
			os.RemoveAll(created)
		}
	}
}

// corpusVersion rewrites (or, when absent, creates from the ownership) a
// checkpoint-artifacts metadata file with the given JSON version value.
func corpusVersion(t *testing.T, r transitionCorpusRoot, relative string, version any) func() {
	t.Helper()
	file := filepath.Join(r.root, relative)
	original, e := os.ReadFile(file)
	existed := e == nil
	source := original
	if !existed {
		if source, e = os.ReadFile(filepath.Join(r.root, r.ownership)); e != nil {
			t.Fatal(e)
		}
	}
	var value map[string]any
	if e = json.Unmarshal(source, &value); e != nil {
		t.Fatal(e)
	}
	value["version"] = version
	raw, e := json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	if !existed {
		return corpusWrite(t, r, relative, raw)
	}
	if e = os.WriteFile(file, raw, 0600); e != nil {
		t.Fatal(e)
	}
	return func() {
		if e := os.WriteFile(file, original, 0600); e != nil {
			t.Fatal(e)
		}
	}
}

func corpusRecord(t *testing.T, r transitionCorpusRoot) ([]byte, string) {
	t.Helper()
	if r.record == "" {
		return []byte(`{"version":1}`), strings.Repeat("9", 32)
	}
	raw, e := os.ReadFile(filepath.Join(r.root, r.record))
	if e != nil {
		t.Fatal(e)
	}
	return raw, r.recordID
}

func transitionCorpusMutations() []transitionCorpusMutation {
	var out []transitionCorpusMutation
	for _, phase := range rebootInventoryTransitionPhases {
		out = append(out, transitionCorpusMutation{"phase" + phase, func(t *testing.T, r transitionCorpusRoot) (string, func()) {
			raw, id := corpusRecord(t, r)
			name := "fleet/" + r.owner + "/persistent-checkpoints/" + id + phase
			return name, corpusWrite(t, r, name, raw)
		}})
	}
	out = append(out, transitionCorpusMutation{"family", func(t *testing.T, r transitionCorpusRoot) (string, func()) {
		dir := "fleet/" + r.owner + "/checkpoint-transition-collections"
		return dir, corpusWrite(t, r, dir+"/"+strings.Repeat("9", 32)+".intent.json", []byte(`{"version":1}`))
	}})
	for _, suffix := range []string{".ownership.json", ".collection-intent.json", ".collected.json"} {
		out = append(out, transitionCorpusMutation{"v3" + suffix, func(t *testing.T, r transitionCorpusRoot) (string, func()) {
			if r.ownership == "" {
				return "", nil
			}
			name := strings.TrimSuffix(r.ownership, ".ownership.json") + suffix
			return name, corpusVersion(t, r, name, 3)
		}})
	}
	// Near misses: each is refused by the pre-existing validators, never with
	// the transition reason.
	nearPhase := func(name string, leaf func(id string) string) transitionCorpusMutation {
		return transitionCorpusMutation{"near-" + name, func(t *testing.T, r transitionCorpusRoot) (string, func()) {
			raw, id := corpusRecord(t, r)
			return "", corpusWrite(t, r, "fleet/"+r.owner+"/"+leaf(id), raw)
		}}
	}
	out = append(out,
		nearPhase("uppercase-id", func(id string) string {
			return "persistent-checkpoints/" + strings.ToUpper(strings.Repeat("a", 32)) + ".transition-resumed.json"
		}),
		nearPhase("short-id", func(id string) string { return "persistent-checkpoints/" + id[:31] + ".transition-resumed.json" }),
		nearPhase("prefixed-id", func(id string) string { return "persistent-checkpoints/x" + id + ".transition-resumed.json" }),
		nearPhase("phase-case", func(id string) string { return "persistent-checkpoints/" + id + ".Transition-resumed.json" }),
		nearPhase("unknown-phase", func(id string) string { return "persistent-checkpoints/" + id + ".transition-unknown.json" }),
		nearPhase("phase-suffix", func(id string) string { return "persistent-checkpoints/" + id + ".transition-resumed.json.tmp" }),
		nearPhase("phase-nested", func(id string) string { return "persistent-checkpoints/" + id + "/" + id + ".transition-resumed.json" }),
		nearPhase("phase-other-family", func(id string) string { return "checkpoint-artifacts/" + id + ".transition-resumed.json" }),
		nearPhase("family-case", func(id string) string { return "Checkpoint-Transition-collections/" + id + ".json" }),
		transitionCorpusMutation{"near-phase-symlink", func(t *testing.T, r transitionCorpusRoot) (string, func()) {
			if r.record == "" {
				return "", nil
			}
			link := filepath.Join(r.root, "fleet", r.owner, "persistent-checkpoints", r.recordID+".transition-resumed.json")
			if e := os.Symlink(filepath.Base(r.record), link); e != nil {
				t.Fatal(e)
			}
			return "", func() { os.Remove(link) }
		}},
		transitionCorpusMutation{"near-v3-ordinary-collection-name", func(t *testing.T, r transitionCorpusRoot) (string, func()) {
			if r.ownership == "" {
				return "", nil
			}
			return "", corpusVersion(t, r, strings.TrimSuffix(r.ownership, ".ownership.json")+".ordinary-collection-intent.json", 3)
		}},
		transitionCorpusMutation{"near-v3-ownership-other-family", func(t *testing.T, r transitionCorpusRoot) (string, func()) {
			if r.ownership == "" {
				return "", nil
			}
			return "", corpusVersion(t, r, "fleet/"+r.owner+"/persistent-checkpoints/"+r.checkpointID+".ownership.json", 3)
		}},
		transitionCorpusMutation{"near-v3-ownership-nested", func(t *testing.T, r transitionCorpusRoot) (string, func()) {
			if r.ownership == "" {
				return "", nil
			}
			return "", corpusVersion(t, r, strings.TrimSuffix(r.ownership, ".ownership.json")+"-copy/"+r.checkpointID+".ownership.json", 3)
		}},
		transitionCorpusMutation{"near-v3-ownership-prefixed-id", func(t *testing.T, r transitionCorpusRoot) (string, func()) {
			if r.ownership == "" {
				return "", nil
			}
			return "", corpusVersion(t, r, strings.TrimSuffix(r.ownership, r.checkpointID+".ownership.json")+"x"+r.checkpointID+".ownership.json", 3)
		}},
		transitionCorpusMutation{"near-v3-collected-uppercase-id", func(t *testing.T, r transitionCorpusRoot) (string, func()) {
			if r.ownership == "" {
				return "", nil
			}
			return "", corpusVersion(t, r, strings.TrimSuffix(r.ownership, r.checkpointID+".ownership.json")+strings.ToUpper(strings.Repeat("b", 32))+".collected.json", 3)
		}},
		transitionCorpusMutation{"near-ownership-version-string", func(t *testing.T, r transitionCorpusRoot) (string, func()) {
			if r.ownership == "" {
				return "", nil
			}
			return "", corpusVersion(t, r, r.ownership, "3")
		}},
		transitionCorpusMutation{"near-ownership-version-4", func(t *testing.T, r transitionCorpusRoot) (string, func()) {
			if r.ownership == "" {
				return "", nil
			}
			return "", corpusVersion(t, r, r.ownership, 4)
		}},
	)
	return out
}

// TestRebootInventoryTransitionRefusalCorpus checks the precision of the
// early typed refusal against every accepted history group. Each fixture is
// accepted first; each mutation is applied and undone in place, and the root
// must be accepted again afterwards.
//
//   - An exact transition record (any of the 10 phases, a transition family,
//     or version 3 store metadata under the transition names) is refused
//     with RecoveryRefusalTransitionHistory naming that path, in every group.
//   - A near miss (wrong case or id shape, unknown phase, wrong family,
//     nesting, symlink, other version value, other metadata name) is refused
//     with the pre-existing reason and never with the transition reason, so
//     no supported record can be misreported as transition history.
func TestRebootInventoryTransitionRefusalCorpus(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	mutations := transitionCorpusMutations()
	for _, fixture := range transitionCorpusFixtures {
		t.Run(fixture.name, func(t *testing.T) {
			q := fixture.build(t)
			if _, e := InspectRecoveryInventory(context.Background(), q); e != nil {
				t.Fatal("baseline fixture refused", e)
			}
			r := locateTransitionCorpusRoot(t, q)
			typed := 0
			for _, m := range mutations {
				t.Run(m.name, func(t *testing.T) {
					want, undo := m.apply(t, r)
					if undo == nil {
						t.Skip("fixture holds no checkpoint ownership")
					}
					_, e := InspectRecoveryInventory(context.Background(), q)
					undo()
					var refusal *RecoveryInventoryRefusal
					isTyped := errors.As(e, &refusal) && refusal.Reason == RecoveryRefusalTransitionHistory
					switch {
					case e == nil:
						t.Fatal("mutated root accepted")
					case want != "" && (!isTyped || refusal.Path != want || !errors.Is(e, ErrRecoveryRequired)):
						t.Fatalf("transition record %s not refused by name: %v", want, e)
					case want == "" && isTyped:
						t.Fatalf("near miss misreported as transition history: %v", e)
					}
					if want != "" {
						typed++
					}
					if _, e := InspectRecoveryInventory(context.Background(), q); e != nil {
						t.Fatal("undo left the root refused", e)
					}
				})
			}
			if typed < len(rebootInventoryTransitionPhases)+1 {
				t.Fatalf("only %d typed cases ran", typed)
			}
		})
	}
}
