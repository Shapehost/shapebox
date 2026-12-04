package nodeclient

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

const unknownDesiredState = "unknown desired machine state"

// CKP-111: suspend admission sets desired_state='suspended' before the node's
// suspend starts. A lifecycle pass in that window sees the runtime still
// running (or, for a refused resume or a cold recovery, absent). It must take
// no action and must not report the state as unknown.
func TestLifecycleDesiredSuspendedIsQuietAndTakesNoAction(t *testing.T) {
	command := testAssignedCommand()
	running := runtimeStatusFixture(command)
	for name, lookup := range map[string]RuntimeLookup{
		"running": func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
			s := running
			return &s, nil
		},
		// desired running with an absent runtime would request start authority.
		"absent": func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
			return nil, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			lifecycleErr, runtimeErr, paths, helper := lifecycleDesiredLookupCase(t, command, "suspended", lookup)
			if lifecycleErr != nil || runtimeErr != nil {
				t.Fatal("desired suspended counted as failure", lifecycleErr, runtimeErr)
			}
			if paths["/v1/nodes/commands/desired"] != 1 || len(helper) != 0 {
				t.Fatal(paths, helper)
			}
			for path := range paths {
				if strings.HasPrefix(path, "/v1/nodes/commands/authorize-") {
					t.Fatal("desired suspended requested authority", path)
				}
			}
		})
	}
}

// Any state outside the switch still fails closed: no helper action, and the
// pass reports it.
func TestLifecycleUnknownDesiredStateStillFails(t *testing.T) {
	command := testAssignedCommand()
	running := runtimeStatusFixture(command)
	for _, state := range []string{"", "suspending", "Suspended", "paused"} {
		t.Run(state, func(t *testing.T) {
			lifecycleErr, _, paths, helper := lifecycleDesiredLookupCase(t, command, state, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
				s := running
				return &s, nil
			})
			if lifecycleErr == nil || !strings.Contains(lifecycleErr.Error(), unknownDesiredState) {
				t.Fatal(lifecycleErr)
			}
			if len(helper) != 0 {
				t.Fatal(helper)
			}
			for path := range paths {
				if strings.HasPrefix(path, "/v1/nodes/commands/authorize-") {
					t.Fatal("unknown desired state requested authority", path)
				}
			}
		})
	}
}

// Every desired state the machines table admits, plus the CP's synthetic
// "superseded", has its own case in the node's switch.
func TestLifecycleHandlesEveryDesiredState(t *testing.T) {
	states := append(latestDesiredStates(t), "superseded")
	command := testAssignedCommand()
	running := runtimeStatusFixture(command)
	for _, state := range states {
		t.Run(state, func(t *testing.T) {
			lifecycleErr, _, _, _ := lifecycleDesiredLookupCase(t, command, state, func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
				s := running
				return &s, nil
			})
			// stopped and deleted fail here on the fixture's refused
			// authority; only the unknown-state answer is a gap.
			if lifecycleErr != nil && strings.Contains(lifecycleErr.Error(), unknownDesiredState) {
				t.Fatal(state, lifecycleErr)
			}
		})
	}
}

var desiredStateCheck = regexp.MustCompile(`machines_desired_state_check CHECK\(desired_state IN \(([^)]*)\)\)`)

// latestDesiredStates reads the newest machines_desired_state_check.
func latestDesiredStates(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("../../migrations/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatal("migrations unavailable", err)
	}
	sort.Strings(files)
	var last string
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range desiredStateCheck.FindAllStringSubmatch(string(raw), -1) {
			last = m[1]
		}
	}
	var states []string
	for _, s := range strings.Split(last, ",") {
		states = append(states, strings.Trim(strings.TrimSpace(s), "'"))
	}
	// The set this change was written against; a new state must be handled
	// in reconcileAssignmentMode and added here.
	if strings.Join(states, ",") != "running,stopped,deleted,suspended,reboot_fenced" {
		t.Fatal("machines desired states changed:", states)
	}
	return states
}
