package serviceinstall

import (
	"context"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/localhelper"
	"golang.org/x/sys/unix"
)

func TestTargetResourceContinuity(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned fixture directories")
	}
	for _, name := range []string{
		"advance", "swapped", "rollback", "reopen", "pending", "wrong_link", "diagnostic",
		"source", "stamp", "changed_process", "invocation", "device", "original_group", "other_group",
		"advance_during_probe", "regress_during_probe", "late_limit", "late_invocation",
		"replaced_supervisor", "replaced_persistent",
		"transition_retained", "transition_created", "transition_stopped_drift", "transition_device", "transition_node_inode", "transition_helper_inode", "transition_supervisor_inode", "transition_root", "transition_slice", "transition_forwarding", "transition_persistent", "transition_smoke", "transition_supervisor", "transition_limit", "transition_extra_member", "transition_missing_node", "transition_frozen",
		"failed_advance", "failed_missing_target", "failed_missing_identity", "failed_zero_identity",
		"failed_verified", "failed_wrong_link", "failed_pending", "failed_reopen",
		"failed_replaced_supervisor", "failed_changed_invocation", "failed_intent_during_probe",
	} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			g := &f.e.Generation
			dir := t.TempDir()
			root, err := os.Open(dir)
			journalOK(t, err)
			defer root.Close()
			write := func(path, value string) { journalOK(t, os.WriteFile(path, []byte(value), 0644)) }
			for _, group := range g.ResourceEnvelope.Cgroups[1:] {
				path := dir + group.Path
				journalOK(t, os.Mkdir(path, 0755))
				write(path+"/memory.max", group.MemoryMax+"\n")
				write(path+"/memory.swap.max", group.MemorySwapMax+"\n")
				write(path+"/cgroup.type", "domain\n")
				write(path+"/cgroup.freeze", "0\n")
				populated, members := "0", ""
				switch group.Path {
				case "/system.slice", helperMemoryCgroup:
					populated = "1"
				case helperMemoryCgroup + "/supervisor":
					populated, members = "1", "8502\n"
				}
				write(path+"/cgroup.events", "populated "+populated+"\nfrozen 0\n")
				write(path+"/cgroup.procs", members)
			}
			var st unix.Stat_t
			journalOK(t, unix.Stat(dir+helperMemoryCgroup, &st))
			dev, ino := uint64(st.Dev), st.Ino
			g.CgroupDevice, g.CgroupInode = dev, ino+1
			f.b.GenerationSHA256 = g.SHA256()
			f.a.GenerationSHA256 = f.b.GenerationSHA256
			count := 9
			if name == "swapped" {
				count = 7
			}
			prior, tail := interruptedUpgradeFixture(t, f, count)
			verified := tail.Records["helper_verified.json"]
			delete(tail.Records, "helper_verified.json")
			var plan upgradeJournalPlan
			if !canonicalUpgradeRecord(tail.Records["plan.json"], &plan) {
				t.Fatal("invalid fixture plan")
			}
			source := upgradeHelperProcess{8501, 10, g.HelperSHA256, upgradeJournalStamp{Dev: 1, Ino: 100, Size: 3}}
			target := upgradeJournalStamp{Dev: 1, Ino: 101, Size: plan.Binding.TargetAgentSize}
			node, helper, _ := expectedStoppedUnits(f.e.Installed)
			helper.MainPID = 8502
			sample := stoppedUpgradeUnits{
				node:    upgradeUnitObservation{ServiceState: node, control: nodeMemoryCgroup, changed: 90},
				helper:  upgradeUnitObservation{ServiceState: helper, control: helperMemoryCgroup, started: 101, changed: 102, invocation: "0123456789abcdef0123456789abcdef"},
				process: upgradeHelperProcess{8502, 20, plan.Binding.TargetAgentSHA256, target},
				bootID:  g.BootID, meminfo: "MemTotal: 8388608 kB\n",
				nodeMemory: "MainPID=0\nControlGroup=" + nodeMemoryCgroup + "\nMemoryMax=268435456\nMemorySwapMax=0\n",
			}
			switch name {
			case "rollback":
				addRollbackIntent(t, tail, "helper_started")
			case "pending":
				tail.Pending = upgradeMarkerPresent
			case "reopen":
				tail.Reopen = upgradeMarkerPresent
			}
			var scans, probes, stacks, appends int
			var pinned stoppedResourceIdentity
			r := upgradeResourceReview{
				identity: &stoppedResourceIdentity{},
				original: source,
				clock:    func() time.Time { return f.now },
				observe: func(context.Context) (stoppedUpgradeUnits, error) {
					scans++
					o := sample
					o.meminfo += "MemFree: " + strconv.Itoa(scans) + " kB\n"
					if name == "late_invocation" && scans == 10 {
						o.helper.invocation = "1123456789abcdef0123456789abcdef"
					}
					return o, nil
				},
				probe: func(_ context.Context, pid int) (localhelper.ProbeResponse, error) {
					probes++
					if pid != sample.process.pid || scans != 2*probes-1 {
						t.Fatal("unbound target probe")
					}
					if name == "advance_during_probe" && probes == 1 {
						tail.Records["helper_verified.json"] = verified
					}
					if name == "failed_intent_during_probe" && probes == 2 {
						addRollbackIntent(t, tail, "helper_started")
					}
					if name == "regress_during_probe" && probes == 4 {
						delete(tail.Records, "helper_verified.json")
					}
					if name == "late_limit" && probes == 5 {
						write(dir+helperMemoryCgroup+"/memory.max", "1\n")
					}
					return localhelper.ProbeResponse{
						Version: localhelper.ProtocolVersion, Scope: localhelper.ProbeScope,
						Snapshot: installer.Snapshot{BootID: g.BootID, DataDir: f.e.Installed.Config.Installer.DataDir, ObservedAt: f.now, Status: "Blocked"},
					}, nil
				},
			}
			if strings.HasPrefix(name, "transition_") {
				nodePath := dir + nodeMemoryCgroup
				if name == "transition_created" {
					journalOK(t, os.Rename(nodePath, dir+"/saved"))
					sample.node.control = ""
					sample.nodeMemory = strings.Replace(sample.nodeMemory, nodeMemoryCgroup, "", 1)
				}
				r.target = &targetResourcePin{sample, dev, ino, target}
				journalOK(t, r.compare(t.Context(), root, prior, tail))
				pinned = *r.identity
				journalOK(t, pinned.checkTransition(root, tail.Proof, sample, nil))
				if name == "transition_stopped_drift" {
					replaceContinuityLeaf(t, dir, "replaced_persistent", pinned)
					if pinned.checkTransition(root, tail.Proof, sample, nil) != ErrRecoveryRequired {
						t.Fatal("replaced stopped group accepted")
					}
					return
				}
				if name == "transition_created" {
					journalOK(t, os.Rename(dir+"/saved", nodePath))
				}
				journalOK(t, unix.Stat(nodePath, &st))
				live := runningUpgradeUnits{helper: sample.helper, forwarding: sample.forwarding, process: sample.process, bootID: sample.bootID, cgroupDevice: dev, cgroupInode: ino, supervisorInode: pinned.groups[5], nodeInode: st.Ino}
				live.node.MainPID, live.nodeProcess.pid, live.node.control = 8503, 8503, nodeMemoryCgroup
				write(nodePath+"/cgroup.events", "populated 1\nfrozen 0\n")
				write(nodePath+"/cgroup.procs", "8503\n")
				want := error(ErrRecoveryRequired)
				switch name {
				case "transition_created", "transition_retained":
					want = nil
				case "transition_device":
					live.cgroupDevice++
				case "transition_node_inode":
					live.nodeInode++
				case "transition_helper_inode":
					live.cgroupInode++
				case "transition_supervisor_inode":
					live.supervisorInode++
				case "transition_root":
					pinned.groups[0]++
				case "transition_slice":
					pinned.groups[1]++
				case "transition_forwarding":
					pinned.forwarding++
				case "transition_persistent":
					replaceContinuityLeaf(t, dir, "replaced_persistent", pinned)
				case "transition_smoke":
					replaceContinuityLeaf(t, dir, "replaced_smoke", pinned)
				case "transition_supervisor":
					replaceContinuityLeaf(t, dir, "replaced_supervisor", pinned)
				case "transition_limit":
					write(nodePath+"/memory.max", "1\n")
				case "transition_extra_member":
					write(nodePath+"/cgroup.procs", "8503\n8504\n")
				case "transition_missing_node":
					journalOK(t, os.Rename(nodePath, dir+"/missing"))
				case "transition_frozen":
					write(dir+helperMemoryCgroup+"/smoke/cgroup.freeze", "1\n")
				}
				if got := pinned.checkTransition(root, tail.Proof, sample, &live); got != want {
					t.Fatal("unexpected hierarchy result", got)
				}
				return
			}
			if strings.HasPrefix(name, "failed_") {
				// Pin the target hierarchy under the ordinary forward review.
				// Failure handling must use the same sample on both sides of intent.
				r.target = &targetResourcePin{sample, dev, ino, target}
				journalOK(t, r.compare(t.Context(), root, prior, tail))
				pinned = *r.identity
				if pinned.groups[2] != ino || scans != 2 || probes != 1 {
					t.Fatal("missing initial target observation")
				}
				r.failedTarget = true
				switch name {
				case "failed_advance":
					journalOK(t, r.compare(t.Context(), root, prior, tail))
					addRollbackIntent(t, tail, "helper_started")
					journalOK(t, r.compare(t.Context(), root, prior, tail))
					if *r.identity != pinned || scans != 6 || probes != 3 {
						t.Fatal("incomplete failed target review", scans, probes)
					}
					return
				case "failed_missing_target":
					r.target = nil
				case "failed_missing_identity":
					r.identity = nil
				case "failed_zero_identity":
					r.identity = &stoppedResourceIdentity{}
					pinned = stoppedResourceIdentity{}
				case "failed_verified":
					tail.Records["helper_verified.json"] = verified
				case "failed_wrong_link":
					addRollbackIntent(t, tail, "swap_intent")
				case "failed_intent_during_probe":
					// The probe adds the otherwise valid intent between reads.
				default:
					addRollbackIntent(t, tail, "helper_started")
					switch name {
					case "failed_pending":
						tail.Pending = upgradeMarkerPresent
					case "failed_reopen":
						tail.Reopen = upgradeMarkerPresent
					case "failed_replaced_supervisor":
						replaceContinuityLeaf(t, dir, "replaced_supervisor", pinned)
					case "failed_changed_invocation":
						sample.helper.invocation = "1123456789abcdef0123456789abcdef"
					}
				}
				if err := r.compare(t.Context(), root, prior, tail); err != ErrRecoveryRequired {
					t.Fatal("accepted uncertain failed target", err)
				}
				wantScans, wantProbes := 2, 1
				switch name {
				case "failed_replaced_supervisor", "failed_changed_invocation":
					wantScans = 3
				case "failed_intent_during_probe":
					wantScans, wantProbes = 4, 2
				}
				if scans != wantScans || probes != wantProbes || r.identity != nil && *r.identity != pinned {
					t.Fatal("unexpected failed target refusal", scans, probes)
				}
				return
			}
			expected, err := expectedUpgradeGeneration(plan, tail.Proof, false, ino)
			journalOK(t, err)
			h := helperHealthReview{
				clock:   func() (uint64, error) { return 103, nil },
				observe: func(context.Context, string, Plan) (stoppedUpgradeUnits, error) { return sample, nil },
				cgroup:  func() (uint64, uint64, error) { return dev, ino, nil },
			}
			h.stack.incompatibleLimits = func(context.Context, int, upgradeJournalPlan, upgradeHistoricalProof, uint64, uint64) (bool, error) {
				return false, nil
			}
			h.stack.probe = func(context.Context, int) (hostruntime.StoppedStackObservation, error) {
				stacks++
				if name == "replaced_supervisor" || name == "replaced_persistent" {
					pinned = *r.identity
					replaceContinuityLeaf(t, dir, name, pinned)
				}
				return hostruntime.StoppedStackObservation{Version: 1, Scope: "stopped_stack_observation", SHA256: expected.StoppedStackSHA256()}, nil
			}
			h.stack.continuity = func(ctx context.Context, first stoppedUpgradeUnits, d, i uint64) error {
				pin := &targetResourcePin{first, d, i, target}
				switch name {
				case "source":
					pin.first.process.digest = source.digest
				case "stamp":
					pin.executable.Changed.Nsec++
				case "changed_process":
					pin.first.process.start++
				case "invocation":
					pin.first.helper.invocation = "1123456789abcdef0123456789abcdef"
				case "device":
					pin.dev++
				case "original_group":
					pin.ino = g.CgroupInode
				case "other_group":
					pin.ino += 2
				case "diagnostic":
					pin = nil
				}
				r.target = pin
				return r.compare(ctx, root, prior, tail)
			}
			record := func(ctx context.Context, stable func(context.Context) error) error {
				if stable(ctx) != nil {
					return ErrRecoveryRequired
				}
				appends++
				tail.Records["helper_verified.json"] = verified
				if name == "wrong_link" {
					tail.Records["helper_verified.json"] = tail.Records["helper_started.json"]
				}
				return stable(ctx)
			}
			got, expectation, err := h.verify(t.Context(), tail.Proof, plan, target, source, 100, func(context.Context) error { return nil }, record)
			switch name {
			case "advance":
				if targetResourceContinuity(root, prior, tail, source, target, r.identity)(t.Context(), sample, dev, ino) != ErrRecoveryRequired {
					t.Fatal("fixture directory passed the installed cgroup root check")
				}
				if err != nil || got != sample || expectation != expected.SHA256() || stacks != 1 || appends != 1 || probes != 5 || scans != 10 {
					t.Fatalf("target stage 1: %v, stacks %d appends %d probes %d scans %d", err, stacks, appends, probes, scans)
				}
			case "replaced_supervisor", "replaced_persistent":
				if err != ErrRecoveryRequired || got != (stoppedUpgradeUnits{}) || expectation != "" || *r.identity != pinned ||
					stacks != 1 || probes != 1 || scans != 3 || appends != 0 {
					t.Fatalf("replacement must stop before second probe: %v, stacks %d probes %d scans %d", err, stacks, probes, scans)
				}
			default:
				if err != ErrRecoveryRequired || got != (stoppedUpgradeUnits{}) || expectation != "" {
					t.Fatal("unverified target produced a generation", err)
				}
				want := 0
				switch name {
				case "advance_during_probe":
					want = 1
				case "wrong_link", "diagnostic":
					want = 3
				case "regress_during_probe":
					want = 4
				case "late_limit", "late_invocation":
					want = 5
				}
				wantScans := 2 * want
				if name == "invocation" || name == "changed_process" || name == "other_group" {
					wantScans = 1
				}
				wantWrite := 0
				if want >= 3 {
					wantWrite = 1
				}
				if probes != want || scans != wantScans || appends != wantWrite || stacks != wantWrite {
					t.Fatal("unexpected refusal point", probes, scans, appends, stacks)
				}
			}
		})
	}
}

// Replace the leaf between continuity checks. Move its controller files
// intact and retain the old directory until the new inode is allocated.
func replaceContinuityLeaf(t *testing.T, dir, name string, pinned stoppedResourceIdentity) {
	t.Helper()
	leaf := "supervisor"
	if name == "replaced_persistent" {
		leaf = "persistent"
	} else if name == "replaced_smoke" {
		leaf = "smoke"
	}
	path := dir + helperMemoryCgroup + "/" + leaf
	var before, after unix.Stat_t
	journalOK(t, unix.Stat(path, &before))
	if !slices.Contains(pinned.groups[:], before.Ino) {
		t.Fatal("first continuity check did not pin the original leaf")
	}
	files, err := os.ReadDir(path)
	journalOK(t, err)
	old := dir + "/previous"
	journalOK(t, os.Rename(path, old))
	journalOK(t, os.Mkdir(path, 0755))
	for _, file := range files {
		journalOK(t, os.Rename(old+"/"+file.Name(), path+"/"+file.Name()))
	}
	journalOK(t, os.Remove(old))
	journalOK(t, unix.Stat(path, &after))
	if before.Ino == after.Ino || before.Dev != after.Dev {
		t.Fatal("expected a new leaf inode on the original device")
	}
}
