//go:build linux

package hostruntime

// M5-05 process-death matrix for the ownership-transfer journals, extending
// #331's checkpoint-store matrix to hostruntime. The existing crash children
// run the real executor in a subprocess; armJournalDeath makes the child
// SIGKILL itself before its Nth journal operation (no deferred cleanup runs).
// The parent replays on the surviving tree exactly as the control plane
// would, and requires: payload is gone only when the deletion intent exists;
// the replay converges on a result that a lookup and a second replay return
// unchanged, or fails closed with ErrRecoveryRequired. N runs from 0 until
// the child completes without reaching it.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const journalDeathEnv = "SHAPEBOX_HOSTRUNTIME_JOURNAL_DEATH_AT"

// armJournalDeath is called by crash children right before the executor runs.
// It is inert unless the parent supplies an operation index.
func armJournalDeath(t *testing.T) {
	raw := os.Getenv(journalDeathEnv)
	if raw == "" {
		return
	}
	at, err := strconv.Atoi(raw)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	durableHook = func(op durableOp) error {
		if op.Done {
			return nil
		}
		if n == at {
			fmt.Printf("journal-death-reached %d %s %s\n", n, op.Kind, op.Label)
			_ = unix.Kill(os.Getpid(), unix.SIGKILL)
			time.Sleep(time.Minute)
		}
		n++
		return nil
	}
}

// hjLiveListing is a directory's sorted names on the live tree.
func hjLiveListing(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

type hjDeathCase struct {
	input   any
	env     string // variable naming the input file
	child   string // child test name
	inputAt string // directory for the input file
	fx      *hjFixture
}

type hjDeathKind struct {
	name  string
	setup func(t *testing.T) hjDeathCase
}

func hjReleaseLock(t *testing.T, m *PersistentManager) {
	if m.lock != nil {
		if err := m.lock.Close(); err != nil {
			t.Fatal(err)
		}
		m.lock = nil
	}
}

var hjDeathKinds = []hjDeathKind{
	{"transition-never", func(t *testing.T) hjDeathCase {
		f, c := transitionNeverFixture(t)
		m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
		hjReleaseLock(t, m)
		return hjDeathCase{transitionTerminalCrashInput{Directory: f.dir, Profile: m.p, Command: c}, "SHAPEBOX_TRANSITION_TERMINAL_CRASH", "TestTransitionTerminalCrashChild", t.TempDir(), hjTerminalFrom(f, c, "", false)}
	}},
	{"transition-repair", func(t *testing.T) hjDeathCase {
		f, c, public := transitionRepairFixture(t)
		m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
		hjReleaseLock(t, m)
		return hjDeathCase{transitionTerminalCrashInput{PublicKey: public, Directory: f.dir, Profile: m.p, Command: c}, "SHAPEBOX_TRANSITION_TERMINAL_CRASH", "TestTransitionTerminalCrashChild", t.TempDir(), hjTerminalFrom(f, c, public, true)}
	}},
	{"transition-disposal", func(t *testing.T) hjDeathCase {
		f, c := transitionDisposalFixture(t)
		m := f.managers[c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID]
		hjReleaseLock(t, m)
		return hjDeathCase{transitionTerminalCrashInput{Directory: f.dir, Profile: m.p, Command: c.Retirement.Command, Disposal: &c}, "SHAPEBOX_TRANSITION_TERMINAL_CRASH", "TestTransitionTerminalCrashChild", t.TempDir(), hjTransitionDisposalFrom(f, c)}
	}},
	{"resume-retirement", func(t *testing.T) hjDeathCase {
		f, c := claimedRetirementFleetFixture(t)
		m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
		hjReleaseLock(t, m)
		in := claimedRetirementChildInput{Directory: f.dir, Base: f.p, Manager: m.p, Command: c, Policy: *f.resumeRetirementPolicy}
		return hjDeathCase{in, "SHAPEBOX_CLAIMED_RETIREMENT_CHILD", "TestClaimedRetirementCrashChild", filepath.Dir(in.Policy.HistoricalHelperPath), hjResumeRetirementFrom(f, c)}
	}},
	{"resume-disposal", func(t *testing.T) hjDeathCase {
		f, c := resumeDisposalFleetFixture(t, false)
		m := f.managers[c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID]
		hjReleaseLock(t, m)
		in := resumeDisposalChildInput{Directory: f.dir, Base: f.p, Manager: m.p, Command: c, Policy: *f.resumeRetirementPolicy}
		return hjDeathCase{in, "SHAPEBOX_RESUME_DISPOSAL_CHILD", "TestResumeDisposalCrashChild", filepath.Dir(in.Policy.HistoricalHelperPath), hjResumeDisposalFrom(f, c)}
	}},
	{"ordinary-disposal", func(t *testing.T) hjDeathCase {
		f, c := ordinaryDisposalDiskFixture(t)
		m := f.managers[c.Recovery.Command.Resume.Manifest.Source.DiskOwnerOperationID]
		hjReleaseLock(t, m)
		return hjDeathCase{ordinaryDisposalCrashFixture{f.p, m.p, f.dir, c, ""}, "SHAPEBOX_ORDINARY_DISPOSAL_CRASH_FIXTURE", "TestOrdinaryDisposalCrashChild", t.TempDir(), hjOrdinaryDisposalFrom(f, c)}
	}},
	{"ordinary-cleanup", func(t *testing.T) hjDeathCase {
		f, c := ordinaryCleanupDiskFixture(t)
		m := f.managers[c.DiskOwnerOperationID]
		hjReleaseLock(t, m)
		return hjDeathCase{ordinaryCleanupCrashInput{f.p, m.p, f.dir, c, ""}, "SHAPEBOX_ORDINARY_CLEANUP_CRASH_FIXTURE", "TestOrdinaryCleanupCrashChild", t.TempDir(), hjOrdinaryCleanupFrom(f, c)}
	}},
	{"reboot-retirement", func(t *testing.T) hjDeathCase {
		if os.Geteuid() != 0 {
			t.Skip("root-owned recovery journal requires root")
		}
		in := rebootCrashFixture(t)
		return hjDeathCase{in, "SHAPEBOX_REBOOT_CRASH_INPUT", "TestRebootRetirementCrashChild", t.TempDir(), hjRebootFrom(in)}
	}},
	{"transition-collect", hjTransitionCollectDeath(false)},
	{"transition-cleanup", hjTransitionCollectDeath(true)},
	{"transition-ambiguous", func(t *testing.T) hjDeathCase {
		f, c, public := transitionAmbiguousFixture(t)
		m := f.managers[c.Execution.Request.Command.Manifest.Source.DiskOwnerOperationID]
		hjReleaseLock(t, m)
		in := transitionAmbiguousCrashInput{Directory: f.dir, Profile: m.p, Command: c, PublicKey: public}
		return hjDeathCase{in, "SHAPEBOX_TRANSITION_AMBIGUOUS_CRASH", "TestTransitionAmbiguousCrashChild", t.TempDir(), hjTransitionAmbiguousFrom(f, c, public)}
	}},
	{"reboot-collection-v2", func(t *testing.T) hjDeathCase {
		f := rebootCleanedCollectionV2Fixture(t)
		return hjDeathCase{f, "SHAPEBOX_REBOOT_COLLECTION_INPUT", "TestRebootCollectionCrashChild", t.TempDir(), hjRebootCollectionFrom(t, f)}
	}},
	{"chain2-collect-1", hjTwoLinkDeath("collect-1")},
	{"chain2-collect-2", hjTwoLinkDeath("collect-2")},
	{"chain2-cleanup", hjTwoLinkDeath("cleanup")},
	{"chain2-cleanup-direct", hjTwoLinkDeath("cleanup-direct")},
	{"qualification-prune", func(t *testing.T) hjDeathCase {
		fx, in := hjQualificationPrune(t)
		return hjDeathCase{in, "SHAPEBOX_QUALIFICATION_PRUNE_CRASH", "TestQualificationPruneCrashChild", t.TempDir(), fx}
	}},
	{"qualification-history-prune", func(t *testing.T) hjDeathCase {
		fx, in := hjQualificationHistoryPrune(t)
		return hjDeathCase{in, "SHAPEBOX_QUALIFICATION_HISTORY_PRUNE_CRASH", "TestQualificationHistoryPruneCrashChild", t.TempDir(), fx}
	}},
	{"tenant-network-prune", func(t *testing.T) hjDeathCase {
		fx, in := hjTenantNetworkPrune(t)
		return hjDeathCase{in, "SHAPEBOX_TENANT_NETWORK_PRUNE_CRASH", "TestTenantNetworkPruneCrashChild", t.TempDir(), fx}
	}},
	{"fleet-route-retire", func(t *testing.T) hjDeathCase {
		fx, in := hjFleetRouteRetire(t)
		return hjDeathCase{in, "SHAPEBOX_FLEET_ROUTE_RETIRE_CRASH", "TestFleetRouteRetireCrashChild", t.TempDir(), fx}
	}},
	// LNX-01 create family: the child is the helper, its stand-in VMM survives.
	{"create-isolated", hjCreateDeath(false)},
	{"create-restricted", hjCreateDeath(true)},
}

// hjInodes lists the inode of every non-directory node below dirs.
func hjInodes(t *testing.T, dirs []string) map[uint64]bool {
	out := map[uint64]bool{}
	for _, dir := range dirs {
		err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if !info.IsDir() {
				out[info.Sys().(*syscall.Stat_t).Ino] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// hjLiveInodes lists every non-directory inode reachable in roots.
func hjLiveInodes(roots, exclude []string) map[uint64]bool {
	skip := map[string]bool{}
	for _, e := range exclude {
		skip[filepath.Clean(e)] = true
	}
	out := map[uint64]bool{}
	for _, root := range roots {
		filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			if skip[filepath.Clean(path)] {
				return filepath.SkipDir
			}
			if !info.IsDir() {
				out[info.Sys().(*syscall.Stat_t).Ino] = true
			}
			return nil
		})
	}
	return out
}

// hjChildPrepare marks a child that refused in its own preparation, before
// any journal operation. The fixtures once recorded small historical PIDs
// (persistent_checkpoint_test.go: PID 100) that a live thread in a container
// PID namespace could hold, and preparation correctly refuses an occupied PID.
// Fixture PIDs are now above PID_MAX_LIMIT (fixture_pid_guard_test.go), so no
// process can hold one and a preparation refusal is a failure, never retried.
const hjChildPrepare = "child-prepare-refused"

func hjRunDeathChild(t *testing.T, c hjDeathCase, at int) (bool, string) {
	t.Helper()
	raw, err := json.Marshal(c.input)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(c.inputAt, fmt.Sprintf("journal-death-%d.json", at))
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	child := exec.CommandContext(ctx, binary, "-test.run=^"+c.child+"$", "-test.v", "-test.count=1")
	child.Env = append(os.Environ(), c.env+"="+path, journalDeathEnv+"="+strconv.Itoa(at))
	output, err := child.CombinedOutput()
	label := ""
	scanner := bufio.NewScanner(bytes.NewReader(output))
	for scanner.Scan() {
		if line := scanner.Text(); strings.HasPrefix(line, "journal-death-reached ") {
			label = strings.TrimPrefix(line, "journal-death-reached ")
		}
	}
	if label == "" {
		if strings.Contains(string(output), "prepare") && strings.Contains(string(output), "recovery required") {
			return false, hjChildPrepare
		}
		if !strings.Contains(string(output), "boundary") {
			t.Fatalf("child failed before operation %d: %v\n%s", at, err, output)
		}
		return false, ""
	}
	status, ok := child.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("child reached operation %d but was not SIGKILLed: %v\n%s", at, err, output)
	}
	return true, label
}

func TestHostruntimeTransferProcessDeathAtEveryDurableOperation(t *testing.T) {
	want := os.Getenv("SHAPEBOX_HJ_SEQUENCES")
	stride := 1
	if s, err := strconv.Atoi(os.Getenv("SHAPEBOX_HJ_STRIDE")); err == nil && s > 1 {
		stride = s
	}
	for _, kind := range hjDeathKinds {
		if want != "" && !strings.Contains(","+want+",", ","+kind.name+",") {
			continue
		}
		t.Run(kind.name, func(t *testing.T) {
			deaths, failClosed := 0, 0
			for at := 0; at < 400; at += stride {
				c := kind.setup(t)
				payload := hjInodes(t, c.fx.payload)
				reached, label := hjRunDeathChild(t, c, at)
				if label == hjChildPrepare {
					t.Fatalf("child preparation refused at operation %d", at)
				}
				if !reached {
					if at == 0 {
						t.Fatal("child performed no journal operation")
					}
					break
				}
				deaths++
				live := hjLiveInodes(c.fx.roots, c.fx.exclude)
				missing := 0
				for ino := range payload {
					if !live[ino] {
						missing++
					}
				}
				if missing > 0 {
					present := false
					for _, intent := range c.fx.intents {
						if st, err := os.Stat(intent); err == nil && st.Size() > 0 {
							present = true
						}
					}
					if !present {
						t.Errorf("death before %s: %d payload files gone without a deletion intent", label, missing)
					}
				}
				if c.fx.state != nil {
					if v := c.fx.state(hjLiveListing); v != "" {
						t.Errorf("death before %s: %s", label, v)
					}
				}
				digest, err := hjReplay(c.fx)
				if err != nil {
					if !c.fx.refused(err) {
						t.Errorf("death before %s: replay neither completed nor refused recovery-required: %v", label, err)
					}
					failClosed++
					continue
				}
				for i := 0; i < 2; i++ {
					got, found, err := c.fx.lookup()
					if err != nil || !found || got != digest {
						t.Errorf("death before %s: replayed result not durable (lookup %d): found=%v err=%v", label, i, found, err)
					}
				}
			}
			t.Logf("%s: %d deaths, %d replays failed closed", kind.name, deaths, failClosed)
		})
	}
}
