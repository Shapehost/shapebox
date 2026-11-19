//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// rebootInventoryPendingFamilies are the owner-workspace record families that
// integration added after the 15 November reboot inventory and that are not
// parsed or bound to the retained graph, so a root holding any of them is
// refused before registration. The never-launched resume retirement and
// disposal families (checkpoint-resume-*), ordinary launched-resume recovery
// and failed-copy disposal (ordinary-resume-{recovery,disposals,quarantine})
// and completed ordinary source cleanup (ordinary-resume-cleanups) are
// supported. Every transition family is refused with the typed
// RecoveryRefusalTransitionHistory reason: transition history spans two node
// generations, and a reboot registration binds exactly one (see that
// constant). Support must be added per family with full semantic binding
// (records, quarantined trees, ownership changes), never by accepting the
// directory name.
var rebootInventoryPendingFamilies = []string{
	"checkpoint-transition-ambiguous-disposals",
	"checkpoint-transition-ambiguous-quarantine",
	"checkpoint-transition-ambiguous-retirements",
	"checkpoint-transition-collections",
	"checkpoint-transition-deletions",
	"checkpoint-transition-disposals",
	"checkpoint-transition-predecessor-disposals",
	"checkpoint-transition-quarantine",
	"checkpoint-transition-retirements",
}

// rebootInventoryPendingPhases are post-15-November records written into the
// supported persistent-checkpoints family. They are all transition phases,
// refused by name with RecoveryRefusalTransitionHistory before any record is
// decoded. The resume retirement and disposal phases and the ordinary terminal
// and disposal phases are supported.
var rebootInventoryPendingPhases = []string{
	".transition-ambiguous-disposed.json", ".transition-ambiguous-intent.json", ".transition-ambiguous.json",
	".transition-disposed.json", ".transition-execution.json", ".transition-predecessor-disposed.json",
	".transition-resume-intent.json", ".transition-resumed.json", ".transition-terminal-intent.json", ".transition-terminal.json",
}

// TestRebootInventoryHistoryFamiliesClassified pins every
// checkpoint-resume-*, checkpoint-transition-* and ordinary-resume-* family
// name in the runtime sources: each is either supported by the inventory or
// listed as pending (and therefore refused). A new family cannot appear
// without a decision here.
func TestRebootInventoryHistoryFamiliesClassified(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	literal := regexp.MustCompile(`"((?:checkpoint-resume|checkpoint-transition|ordinary-resume)-[a-z]+(?:-[a-z]+)*)"`)
	found := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range literal.FindAllStringSubmatch(string(raw), -1) {
			found[m[1]] = true
		}
	}
	pending := map[string]bool{}
	for _, family := range rebootInventoryPendingFamilies {
		pending[family] = true
		if inventorySupportedFamily(family) {
			t.Errorf("%s is both supported and pending", family)
		}
		if !found[family] {
			t.Errorf("pending family %s no longer appears in runtime sources", family)
		}
	}
	var unclassified []string
	for family := range found {
		if !pending[family] && !inventorySupportedFamily(family) {
			unclassified = append(unclassified, family)
		}
	}
	sort.Strings(unclassified)
	for _, family := range unclassified {
		t.Errorf("runtime family %s is neither supported by the reboot inventory nor pending", family)
	}
}

// TestRebootInventoryRefusesPendingHistoryFamilies places one record of each
// pending family, and each pending persistent-checkpoints phase, in an
// otherwise valid retained root and requires a typed refusal naming it.
// Refusal is the fail-closed direction: the root stays held and unregistered.
func TestRebootInventoryRefusesPendingHistoryFamilies(t *testing.T) {
	for _, family := range rebootInventoryPendingFamilies {
		t.Run(family, func(t *testing.T) {
			q, _, resumed, _ := inventoryWarmFixture(t)
			if _, e := InspectRecoveryInventory(context.Background(), q); e != nil {
				t.Fatal("baseline fixture refused", e)
			}
			owner := q.Owners[0].OwnerOperationID
			relative := "fleet/" + owner + "/" + family
			inventoryJSON(t, q.FleetProfile.Workspace, relative+"/"+resumed.Command.Identity.OperationID+".json", map[string]int{"version": 1})
			_, e := InspectRecoveryInventory(context.Background(), q)
			var refusal *RecoveryInventoryRefusal
			if !errors.As(e, &refusal) || refusal.Reason != RecoveryRefusalTransitionHistory || refusal.Path != relative || !errors.Is(e, ErrRecoveryRequired) {
				t.Fatalf("pending transition family not refused by name: %#v %v", refusal, e)
			}
		})
	}
	for _, phase := range rebootInventoryPendingPhases {
		t.Run("persistent-checkpoints"+phase, func(t *testing.T) {
			q, _, resumed, _ := inventoryWarmFixture(t)
			owner := q.Owners[0].OwnerOperationID
			// A copy of the valid resume result under the new phase name, so the
			// refusal is about the phase rather than undecodable content.
			src := filepath.Join(q.FleetProfile.Workspace, "fleet", owner, "persistent-checkpoints", resumed.Command.Identity.OperationID+".resumed.json")
			raw, e := os.ReadFile(src)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(filepath.Dir(src), resumed.Command.Identity.OperationID+phase), raw, 0600); e != nil {
				t.Fatal(e)
			}
			_, e = InspectRecoveryInventory(context.Background(), q)
			var refusal *RecoveryInventoryRefusal
			// Refused by name, before decoding. (No phase suffix matches a
			// supported one: ".transition-resumed.json" ends in "-resumed.json",
			// so the base inventory refused each as an unsupported phase.)
			want := "fleet/" + owner + "/persistent-checkpoints/" + resumed.Command.Identity.OperationID + phase
			if !errors.As(e, &refusal) || refusal.Reason != RecoveryRefusalTransitionHistory || refusal.Path != want || !errors.Is(e, ErrRecoveryRequired) {
				t.Fatalf("pending transition phase not refused by name: %#v %v", refusal, e)
			}
		})
	}
}

// TestRebootInventoryTransitionPhasesClassified pins the transition phases the
// runtime writes into persistent-checkpoints. It parses the non-test sources
// of this package and of internal/checkpoint (the store) and takes every
// string literal unquoted (so raw strings and escapes cannot hide a name),
// plus the folded value of every constant concatenation of literals. Every
// such string containing ".transition-" must be exactly a phase refused by
// name: a fragment such as ".transition-" or "%s.transition-x.json" that
// would assemble a phase at run time fails the test until it is classified.
// The production list must equal the pinned pending list, and every pinned
// phase must still be written by the runtime, so no phase can be dropped or
// added silently. A transition record under a name without ".transition-"
// is outside this guard; it stays refused as an unsupported checkpoint
// phase or unclaimed record, only without the typed reason.
func TestRebootInventoryTransitionPhasesClassified(t *testing.T) {
	found := map[string][]string{}
	for _, pattern := range []string{"*.go", filepath.Join("..", "checkpoint", "*.go")} {
		files, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		if len(files) == 0 {
			t.Fatal("no sources match", pattern)
		}
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			for _, value := range sourceStringValues(t, name) {
				if strings.Contains(value, ".transition-") {
					found[value] = append(found[value], name)
				}
			}
		}
	}
	pinned := map[string]bool{}
	for _, phase := range rebootInventoryPendingPhases {
		pinned[phase] = true
	}
	production := map[string]bool{}
	for _, phase := range rebootInventoryTransitionPhases {
		production[phase] = true
		if !pinned[phase] {
			t.Errorf("refused transition phase %s is not pinned as pending", phase)
		}
		if !inventoryTransitionPhase(strings.Repeat("a", 32) + phase) {
			t.Errorf("transition phase %s not refused by name", phase)
		}
		if len(found[phase]) == 0 {
			t.Errorf("refused transition phase %s no longer appears in runtime sources", phase)
		}
	}
	for phase := range pinned {
		if !production[phase] {
			t.Errorf("pinned pending phase %s is not refused by name", phase)
		}
	}
	values := make([]string, 0, len(found))
	for value := range found {
		values = append(values, value)
	}
	sort.Strings(values)
	for _, value := range values {
		if !production[value] {
			t.Errorf("runtime string %q (%s) names or assembles a transition phase that is not refused by name", value, strings.Join(found[value], ", "))
		}
	}
}

// sourceStringValues returns every string literal of a Go source file,
// unquoted, and the value of every '+' expression whose operands are all
// string literals (or such expressions, parenthesised or not).
func sourceStringValues(t *testing.T, name string) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var fold func(ast.Expr) (string, bool)
	fold = func(x ast.Expr) (string, bool) {
		switch v := x.(type) {
		case *ast.BasicLit:
			if v.Kind != token.STRING {
				return "", false
			}
			s, err := strconv.Unquote(v.Value)
			if err != nil {
				t.Fatal(name, err)
			}
			return s, true
		case *ast.ParenExpr:
			return fold(v.X)
		case *ast.BinaryExpr:
			if v.Op != token.ADD {
				return "", false
			}
			a, ok := fold(v.X)
			if !ok {
				return "", false
			}
			b, ok := fold(v.Y)
			return a + b, ok
		}
		return "", false
	}
	var out []string
	ast.Inspect(file, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.BasicLit, *ast.BinaryExpr:
			if s, ok := fold(n.(ast.Expr)); ok {
				out = append(out, s)
			}
		}
		return true
	})
	return out
}

// TestRebootInventoryRefusesTransitionStoreMetadata covers transition history
// that leaves no transition family or phase behind: the checkpoint store's
// version 3 transition ownership and transition collection metadata. Each is
// refused with the typed cross-generation reason naming the file; the
// untouched version 1 records of the same fixture inventory cleanly.
func TestRebootInventoryRefusesTransitionStoreMetadata(t *testing.T) {
	for _, suffix := range []string{".ownership.json", ".collection-intent.json", ".collected.json"} {
		t.Run(strings.TrimSuffix(strings.TrimPrefix(suffix, "."), ".json"), func(t *testing.T) {
			q, suspended, _, _ := inventoryWarmFixture(t)
			if _, e := InspectRecoveryInventory(context.Background(), q); e != nil {
				t.Fatal("baseline fixture refused", e)
			}
			owner := q.Owners[0].OwnerOperationID
			relative := "fleet/" + owner + "/checkpoint-artifacts/" + suspended.Manifest.CheckpointID + suffix
			file := filepath.Join(q.FleetProfile.Workspace, relative)
			// The claimed version 1 ownership, rewritten with the transition
			// schema version (ownership), or placed as collection metadata.
			raw, e := os.ReadFile(filepath.Join(q.FleetProfile.Workspace, "fleet", owner, "checkpoint-artifacts", suspended.Manifest.CheckpointID+".ownership.json"))
			if e != nil {
				t.Fatal(e)
			}
			var value map[string]any
			if e = json.Unmarshal(raw, &value); e != nil {
				t.Fatal(e)
			}
			if value["version"] != float64(1) {
				t.Fatalf("fixture ownership version %v", value["version"])
			}
			value["version"] = 3
			if raw, e = json.Marshal(value); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(file, raw, 0600); e != nil {
				t.Fatal(e)
			}
			_, e = InspectRecoveryInventory(context.Background(), q)
			var refusal *RecoveryInventoryRefusal
			if !errors.As(e, &refusal) || refusal.Reason != RecoveryRefusalTransitionHistory || refusal.Path != relative || !errors.Is(e, ErrRecoveryRequired) {
				t.Fatalf("version 3 transition metadata not refused by name: %#v %v", refusal, e)
			}
		})
	}
}
