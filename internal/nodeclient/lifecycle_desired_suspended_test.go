package nodeclient

import (
	"context"
	"errors"
	"fmt"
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

var (
	desiredStateCheck   = regexp.MustCompile(`(?is)\bmachines_desired_state_check\s+CHECK\s*\(\s*desired_state\s+IN\s*\(([^)]*)\)\s*\)`)
	desiredStateDrop    = regexp.MustCompile(`(?i)\bDROP\s+CONSTRAINT\s+(?:IF\s+EXISTS\s+)?machines_desired_state_check\b`)
	desiredStateMention = regexp.MustCompile(`(?i)\bmachines_desired_state_check\b`)
)

// desiredStatesFrom returns the states of the last machines_desired_state_check
// in migrations given in apply order. Every mention of the constraint must be
// a drop or a parsed check: a form the pattern misses fails instead of
// silently leaving an older set as the newest.
func desiredStatesFrom(migrations []string) ([]string, error) {
	var last string
	for i, sql := range migrations {
		checks := desiredStateCheck.FindAllStringSubmatch(sql, -1)
		if mentions, drops := len(desiredStateMention.FindAllString(sql, -1)), len(desiredStateDrop.FindAllString(sql, -1)); mentions != drops+len(checks) {
			return nil, fmt.Errorf("migration %d: unparsed machines_desired_state_check", i)
		}
		for _, m := range checks {
			last = m[1]
		}
	}
	if last == "" {
		return nil, errors.New("no machines_desired_state_check")
	}
	var states []string
	for _, s := range strings.Split(last, ",") {
		states = append(states, strings.Trim(strings.TrimSpace(s), "'"))
	}
	return states, nil
}

func TestDesiredStatesFromMigrationsParsesRobustly(t *testing.T) {
	base := "ALTER TABLE machines ADD CONSTRAINT machines_desired_state_check CHECK(desired_state IN ('running','stopped'));"
	for name, tc := range map[string]struct {
		later string
		want  string
	}{
		"spaced":     {"ALTER TABLE machines DROP CONSTRAINT IF EXISTS machines_desired_state_check;\nALTER TABLE machines ADD CONSTRAINT machines_desired_state_check CHECK (desired_state IN ( 'running', 'stopped', 'paused' ));", "running,stopped,paused"},
		"multi-line": {"alter table machines drop constraint machines_desired_state_check;\nalter table machines add constraint machines_desired_state_check check (\n  desired_state in (\n    'running',\n    'paused'\n  )\n);", "running,paused"},
		"untouched":  {"CREATE TABLE other(id text);", "running,stopped"},
	} {
		t.Run(name, func(t *testing.T) {
			states, err := desiredStatesFrom([]string{base, tc.later})
			if err != nil || strings.Join(states, ",") != tc.want {
				t.Fatal(states, err)
			}
		})
	}
	for name, later := range map[string]string{
		"other form": "ALTER TABLE machines ADD CONSTRAINT machines_desired_state_check CHECK(desired_state = ANY (ARRAY['running','paused']));",
		"comment":    "-- machines_desired_state_check now also admits paused",
	} {
		t.Run(name, func(t *testing.T) {
			if states, err := desiredStatesFrom([]string{base, later}); err == nil {
				t.Fatal("unparsed constraint accepted", states)
			}
		})
	}
	if states, err := desiredStatesFrom([]string{"CREATE TABLE other(id text);"}); err == nil {
		t.Fatal("missing constraint accepted", states)
	}
}

// latestDesiredStates reads the newest machines_desired_state_check.
func latestDesiredStates(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("../../migrations/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatal("migrations unavailable", err)
	}
	sort.Strings(files)
	migrations := make([]string, 0, len(files))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		migrations = append(migrations, string(raw))
	}
	states, err := desiredStatesFrom(migrations)
	if err != nil {
		t.Fatal(err)
	}
	// The set this change was written against; a new state must be handled
	// in reconcileAssignmentMode and added here.
	if strings.Join(states, ",") != "running,stopped,deleted,suspended,reboot_fenced" {
		t.Fatal("machines desired states changed:", states)
	}
	return states
}
