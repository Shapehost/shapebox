package serviceinstall

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/localhelper"
	"golang.org/x/sys/unix"
)

func TestRestoredResourceContinuity(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned fixture directories")
	}
	for _, name := range []string{
		"swap_intent", "helper_started", "swapped", "helper_verified", "pending", "reopen", "broken_link",
		"missing_intent", "forward_reader", "old_group", "device", "other_group", "candidate", "old_process",
		"copied_source", "changed_stamp", "other_invocation", "other_process", "late_process", "late_limit", "late_journal",
		"replaced_supervisor", "replaced_persistent",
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
			count := 8
			switch name {
			case "swap_intent":
				count = 6
			case "swapped":
				count = 7
			case "helper_verified":
				count = 9
			}
			prior, tail := interruptedUpgradeFixture(t, f, count)
			addRollbackIntent(t, tail, upgradeRollbackPredecessor(count))
			var plan upgradeJournalPlan
			if !canonicalUpgradeRecord(tail.Records["plan.json"], &plan) {
				t.Fatal("invalid fixture plan")
			}
			source := upgradeHelperProcess{8501, 10, g.HelperSHA256, upgradeJournalStamp{Dev: 1, Ino: 100, Size: 3}}
			node, helper, _ := expectedStoppedUnits(f.e.Installed)
			helper.MainPID = 8502
			sample := stoppedUpgradeUnits{
				node:    upgradeUnitObservation{ServiceState: node, control: nodeMemoryCgroup, changed: 90},
				helper:  upgradeUnitObservation{ServiceState: helper, control: helperMemoryCgroup, started: 101, changed: 102, invocation: "0123456789abcdef0123456789abcdef"},
				process: upgradeHelperProcess{8502, 20, source.digest, source.executable},
				bootID:  g.BootID, meminfo: "MemTotal: 8388608 kB\n",
				nodeMemory: "MainPID=0\nControlGroup=" + nodeMemoryCgroup + "\nMemoryMax=268435456\nMemorySwapMax=0\n",
			}
			switch name {
			case "pending":
				tail.Pending = upgradeMarkerPresent
			case "reopen":
				tail.Reopen = upgradeMarkerPresent
			case "broken_link":
				addRollbackIntent(t, tail, "swap_intent")
			case "missing_intent":
				delete(tail.Records, "rollback_intent.json")
			}
			var scans, probes, stacks int
			var pinned stoppedResourceIdentity
			r := upgradeResourceReview{
				identity: &stoppedResourceIdentity{},
				original: source,
				clock:    func() time.Time { return f.now },
				observe: func(context.Context) (stoppedUpgradeUnits, error) {
					scans++
					o := sample
					o.meminfo += "MemFree: " + strconv.Itoa(scans) + " kB\n"
					if name == "late_process" && scans == 2 {
						o.process.start++
					}
					return o, nil
				},
				probe: func(_ context.Context, pid int) (localhelper.ProbeResponse, error) {
					probes++
					if pid != sample.process.pid || scans != 2*probes-1 {
						t.Fatal("unbound source probe")
					}
					switch name {
					case "late_limit":
						write(dir+helperMemoryCgroup+"/memory.max", "1\n")
					case "late_journal":
						delete(tail.Records, "rollback_intent.json")
					}
					return localhelper.ProbeResponse{
						Version: localhelper.ProtocolVersion, Scope: localhelper.ProbeScope,
						Snapshot: installer.Snapshot{BootID: g.BootID, DataDir: f.e.Installed.Config.Installer.DataDir, ObservedAt: f.now, Status: "Blocked"},
					}, nil
				},
			}
			expected := *g
			expected.CgroupInode = ino
			h := helperHealthReview{
				clock:   func() (uint64, error) { return 103, nil },
				observe: func(context.Context, string, Plan) (stoppedUpgradeUnits, error) { return sample, nil },
				cgroup:  func() (uint64, uint64, error) { return dev, ino, nil },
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
				pin := &restoredResourcePin{first, d, i}
				switch name {
				case "forward_reader":
					pin = nil
				case "old_group":
					pin.ino = g.CgroupInode
				case "device":
					pin.dev++
				case "other_group":
					pin.ino += 2
				case "candidate":
					pin.first.process.digest = f.b.TargetAgentSHA256
				case "old_process":
					pin.first.process.start = source.start
				case "copied_source":
					pin.first.process.executable.Ino++
				case "changed_stamp":
					pin.first.process.executable.Changed.Nsec++
				case "other_invocation":
					pin.first.helper.invocation = "1123456789abcdef0123456789abcdef"
				case "other_process":
					pin.first.process.start++
				}
				r.restored = pin
				return r.compare(ctx, root, prior, tail)
			}
			got, expectation, err := h.verifyRestored(t.Context(), tail.Proof, plan, source, 100, func(context.Context) error { return nil })
			switch name {
			case "swap_intent", "helper_started":
				if restoredResourceContinuity(root, prior, tail, source, r.identity)(t.Context(), sample, dev, ino) != ErrRecoveryRequired {
					t.Fatal("fixture directory passed the installed cgroup root check")
				}
				if err != nil || got != sample || expectation != expected.SHA256() || stacks != 1 || probes != 3 || scans != 6 {
					t.Fatalf("restored stage 1: %v, stacks %d probes %d scans %d", err, stacks, probes, scans)
				}
			case "replaced_supervisor", "replaced_persistent":
				if err != ErrRecoveryRequired || got != (stoppedUpgradeUnits{}) || expectation != "" || *r.identity != pinned ||
					stacks != 1 || probes != 1 || scans != 3 {
					t.Fatalf("replacement must stop before second probe: %v, stacks %d probes %d scans %d", err, stacks, probes, scans)
				}
			default:
				if err != ErrRecoveryRequired || got != (stoppedUpgradeUnits{}) || expectation != "" || stacks != 0 {
					t.Fatal("unverified restoration reached stack probe", err)
				}
				if (name == "late_process" || name == "late_limit" || name == "late_journal") && (probes != 1 || scans != 2) {
					t.Fatal("did not reach second observation")
				}
			}
		})
	}
}
