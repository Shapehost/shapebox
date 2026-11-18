//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// rebootInventoryPendingFamilies are the owner-workspace record families that
// integration added after the 15 November reboot inventory and that are not
// yet parsed or bound to the retained graph, so a root holding any of them is
// refused before registration. The never-launched resume retirement and
// disposal families (checkpoint-resume-*), ordinary launched-resume recovery
// and failed-copy disposal (ordinary-resume-{recovery,disposals,quarantine})
// and completed ordinary source cleanup (ordinary-resume-cleanups) are
// supported. Every transition family stays pending. Support must be added per
// family with full semantic binding (records, quarantined trees, ownership
// changes), never by accepting the directory name.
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
// supported persistent-checkpoints family. They are refused the same way. The
// resume retirement and disposal phases and the ordinary terminal and
// disposal phases are supported.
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
			if !errors.As(e, &refusal) || refusal.Reason != "unsupported_family" || refusal.Path != relative || !errors.Is(e, ErrRecoveryRequired) {
				t.Fatalf("pending family not refused by name: %#v %v", refusal, e)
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
			// Some new suffixes share a supported suffix (".transition-resumed.json"
			// ends in ".resumed.json") and fail that phase's identity check instead;
			// every one must be a typed refusal.
			if !errors.As(e, &refusal) || !errors.Is(e, ErrRecoveryRequired) {
				t.Fatalf("pending phase not refused: %#v %v", refusal, e)
			}
		})
	}
}
