package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/localhelper"
	"golang.org/x/sys/unix"
)

func TestUpgradeStoppedResourceContinuity(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned fixture directories")
	}
	for _, prefix := range []int{3, 8} {
		for _, name := range []string{
			"absent", "empty", "recreated helper", "wrong helper", "wrong start", "wrong supervisor",
			"node pid", "active", "dropin", "node populated", "smoke populated", "persistent frozen",
			"node link", "missing limit", "node swap", "unit limit", "wrong path", "unproven absence",
			"threaded", "ancestor drift", "boot drift", "memory drift", "late replacement", "lost envelope",
			"foreign branch", "supervisor child", "persistent child", "smoke child", "node child", "unknown link",
			"ancestor freezing", "frozen helper", "supervisor freezing", "node freezing", "late branch", "excess entries",
			"other stage", "expired", "cancelled", "late expiry", "journal drift", "late process", "false hierarchy",
			"late supervisor replacement", "late certificate margin", "clock reversal", "ambiguous start",
			"forwarding present", "forwarding between reviews", "forwarding unexpected", "forwarding missing group", "forwarding late replacement",
			"forwarding static", "forwarding missing", "forwarding unloaded", "forwarding inactive",
			"forwarding running", "forwarding pid", "forwarding enabled", "forwarding override",
			"forwarding dropin", "forwarding late change", "unexpected forwarding",
			"missing intent stamp", "missing helper stamp", "late inode", "late change time", "intent mismatch",
			"probe missing", "probe failure", "probe cancellation", "probe expiry",
			"probe stale", "probe future", "probe boot", "probe data", "probe ready",
			"probe version", "probe scope", "probe status",
			"node control mismatch", "late node transition", "late helper transition", "forwarding late transition",
		} {
			t.Run("stage"+strconv.Itoa(prefix+2)+"/"+name, func(t *testing.T) {
				f := newUpgradeFixture(t)
				if strings.HasPrefix(name, "forwarding ") {
					p := f.e.Installed
					p.Config.ManagedIPv4Forwarding = true
					p.Forwarding = &ForwardingPlan{Before: forwardingFixture()}
					f.e.Installed = SealPlan(p)
					f.b.FromPlanSHA256 = f.e.Installed.Digest
				}
				dir := t.TempDir()
				root, err := os.Open(dir)
				journalOK(t, err)
				defer root.Close()
				original := upgradeHelperProcess{8501, 10, f.e.Generation.HelperSHA256, upgradeJournalStamp{Dev: 1, Ino: 100, Size: 3}}
				proc := original
				if prefix == 8 {
					proc = upgradeHelperProcess{8502, 20, f.b.TargetAgentSHA256, upgradeJournalStamp{Dev: 1, Ino: 101, Size: 3}}
				}
				node := dir + nodeMemoryCgroup
				helper := dir + helperMemoryCgroup
				write := func(path, value string) { journalOK(t, os.WriteFile(path, []byte(value), 0644)) }
				for _, group := range f.e.Generation.ResourceEnvelope.Cgroups[1:] {
					if group.Path == nodeMemoryCgroup && (name == "absent" || name == "unproven absence") {
						continue
					}
					path := dir + group.Path
					journalOK(t, os.Mkdir(path, 0755))
					write(path+"/memory.max", group.MemoryMax+"\n")
					write(path+"/memory.swap.max", group.MemorySwapMax+"\n")
					write(path+"/cgroup.type", "domain\n")
					write(path+"/cgroup.freeze", "0\n")
					populated := "0"
					if group.Path == "/system.slice" || group.Path == helperMemoryCgroup || group.Path == helperMemoryCgroup+"/supervisor" {
						populated = "1"
					}
					write(path+"/cgroup.events", "populated "+populated+"\nfrozen 0\n")
					write(path+"/cgroup.procs", "")
				}
				write(helper+"/supervisor/cgroup.procs", strconv.Itoa(proc.pid)+"\n")
				var st unix.Stat_t
				journalOK(t, unix.Stat(helper, &st))
				g := &f.e.Generation
				g.CgroupDevice, g.CgroupInode = uint64(st.Dev), st.Ino
				if name == "recreated helper" {
					g.CgroupInode++
				}
				f.b.GenerationSHA256 = g.SHA256()
				f.a.GenerationSHA256 = f.b.GenerationSHA256
				count := prefix
				if name == "other stage" {
					count++
				}
				if name == "late certificate margin" {
					f.e.CertificateExpires = f.now.Add(31 * time.Minute)
				}
				prior, tail := interruptedUpgradeFixture(t, f, count)
				state := "disabled"
				if f.e.Installed.Config.Installer.EnableService {
					state = "enabled"
				}
				control := nodeMemoryCgroup
				if name == "absent" || name == "wrong path" {
					control = ""
				}
				o := stoppedUpgradeUnits{
					node:   upgradeUnitObservation{ServiceState: ServiceState{LoadState: "loaded", ActiveState: "inactive", SubState: "dead", FragmentPath: unitPath(nodeUnitName), UnitFileState: state}, control: control, changed: 101},
					helper: upgradeUnitObservation{ServiceState: ServiceState{LoadState: "loaded", ActiveState: "active", SubState: "running", FragmentPath: unitPath(helperUnitName), UnitFileState: state, MainPID: proc.pid}, control: helperMemoryCgroup, changed: 102},
					bootID: g.BootID, process: proc, meminfo: "MemTotal: 8388608 kB\n",
					nodeMemory: "MainPID=0\nControlGroup=" + control + "\nMemoryMax=268435456\nMemorySwapMax=0\n",
				}
				now := f.now
				if f.e.Installed.Forwarding != nil || name == "unexpected forwarding" {
					o.forwarding = upgradeUnitObservation{ServiceState: ServiceState{LoadState: "loaded", ActiveState: "active", SubState: "exited", FragmentPath: unitPath(networkUnitName), UnitFileState: "static"}, changed: 103}
				}
				switch name {
				case "forwarding present", "forwarding between reviews", "forwarding late replacement":
					makeForwardingGroup(t, dir)
					o.forwarding.control = testForwardingControl
				case "forwarding unexpected":
					makeForwardingGroup(t, dir)
				case "forwarding missing group":
					o.forwarding.control = testForwardingControl
				case "forwarding missing":
					o.forwarding = upgradeUnitObservation{}
				case "forwarding unloaded":
					o.forwarding.LoadState = "not-found"
				case "forwarding inactive":
					o.forwarding.ActiveState = "inactive"
				case "forwarding running":
					o.forwarding.SubState = "running"
				case "forwarding pid":
					o.forwarding.MainPID = 9000
				case "forwarding enabled":
					o.forwarding.UnitFileState = "enabled"
				case "forwarding override":
					o.forwarding.FragmentPath = "/run/systemd/system/" + networkUnitName
				case "forwarding dropin":
					o.forwarding.DropInPaths = "/run/override"
				case "missing intent stamp":
					original.executable = upgradeJournalStamp{}
				case "missing helper stamp":
					o.process.executable = upgradeJournalStamp{}
				case "intent mismatch":
					if prefix == 3 {
						original.executable.Ino++
					} else {
						o.process.digest = original.digest
					}
				case "wrong helper":
					o.process.digest = hash([]byte("other"))
				case "ambiguous start":
					// Matching the PID and executable is insufficient for stage 5.
					// A new PID at the old tick cannot prove a later start at stage 10.
					if prefix == 3 {
						o.process.start++
					} else {
						o.process.start = original.start
					}
				case "wrong start":
					o.process.start = 9
				case "wrong supervisor":
					write(helper+"/supervisor/cgroup.procs", "8503\n")
				case "foreign branch", "supervisor child":
					path := helper
					if name == "supervisor child" {
						path += "/supervisor"
					}
					journalOK(t, os.Mkdir(path+"/foreign", 0755))
					write(path+"/foreign/cgroup.procs", "9999\n")
				case "persistent child", "smoke child":
					journalOK(t, os.Mkdir(helper+"/"+strings.TrimSuffix(name, " child")+"/empty", 0755))
				case "node child":
					journalOK(t, os.Mkdir(node+"/empty", 0755))
				case "unknown link":
					journalOK(t, os.Symlink("persistent", helper+"/unknown"))
				case "ancestor freezing":
					write(dir+"/system.slice/cgroup.freeze", "1\n")
				case "frozen helper":
					write(helper+"/cgroup.events", "populated 1\nfrozen 1\n")
				case "supervisor freezing":
					write(helper+"/supervisor/cgroup.freeze", "1\n")
				case "node freezing":
					write(node+"/cgroup.freeze", "1\n")
				case "excess entries":
					for i := range 257 {
						write(node+"/extra"+strconv.Itoa(i), "")
					}
				case "node control mismatch":
					o.node.control = ""
				case "node pid":
					o.node.MainPID = 9000
				case "active":
					o.node.ActiveState = "active"
				case "dropin":
					o.helper.DropInPaths = "/run/override"
				case "node populated":
					write(node+"/cgroup.events", "populated 1\nfrozen 0\n")
				case "smoke populated":
					write(helper+"/smoke/cgroup.events", "populated 1\nfrozen 0\n")
				case "persistent frozen":
					write(helper+"/persistent/cgroup.events", "populated 0\nfrozen 1\n")
				case "node link":
					journalOK(t, os.Rename(node, node+".old"))
					journalOK(t, os.Symlink(filepath.Base(node)+".old", node))
				case "missing limit":
					journalOK(t, os.Remove(node+"/memory.max"))
				case "node swap":
					write(node+"/memory.swap.max", "max\n")
				case "unit limit":
					o.nodeMemory = strings.Replace(o.nodeMemory, "268435456", "max", 1)
				case "threaded":
					write(helper+"/cgroup.type", "threaded\n")
				case "ancestor drift":
					write(dir+"/system.slice/memory.max", "8589934592\n")
				case "boot drift":
					o.bootID = "other"
				case "memory drift":
					o.meminfo = "MemTotal: 8388609 kB\n"
				case "lost envelope":
					tail.Proof.Generation.ResourceEnvelope = nil
				case "expired":
					now = f.a.ExpiresAt
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				calls, probes := 0, 0
				r := upgradeResourceReview{original: original, clock: func() time.Time { return now }, observe: func(context.Context) (stoppedUpgradeUnits, error) {
					calls++
					if calls == 2 {
						if probes != 1 {
							t.Fatal("second observation without a single intervening probe")
						}
						o.meminfo += "MemFree: 1 kB\n"
						switch name {
						case "late node transition":
							o.node.changed++
						case "late helper transition":
							o.helper.changed++
						case "forwarding late replacement":
							replaceForwardingGroup(t, dir)
						case "forwarding late transition":
							o.forwarding.changed++
						case "forwarding late change":
							o.forwarding.SubState = "dead"
						case "late supervisor replacement":
							// Same parent, limits, controller files and PID. Only the
							// supervisor directory's identity differs across scans.
							path := helper + "/supervisor"
							old := filepath.Join(dir, "retained-supervisor")
							journalOK(t, os.Rename(path, old))
							journalOK(t, os.Mkdir(path, 0755))
							entries, err := os.ReadDir(old)
							journalOK(t, err)
							for _, entry := range entries {
								journalOK(t, os.Rename(filepath.Join(old, entry.Name()), filepath.Join(path, entry.Name())))
							}
						case "late certificate margin":
							now = now.Add(2 * time.Minute) // Grant still valid, certificate has 29 minutes left.
						case "clock reversal":
							now = now.Add(-time.Second)
						case "late replacement":
							journalOK(t, os.Rename(node, node+".old"))
							journalOK(t, os.Mkdir(node, 0755))
							for _, file := range []string{"memory.max", "memory.swap.max", "cgroup.type", "cgroup.freeze", "cgroup.events", "cgroup.procs"} {
								journalOK(t, os.Rename(node+".old/"+file, node+"/"+file))
							}
						case "late branch":
							journalOK(t, os.Mkdir(helper+"/unexpected", 0755))
						case "late expiry":
							now = f.a.ExpiresAt
						case "journal drift":
							delete(tail.Records, "intent.json")
						case "late inode":
							o.process.executable.Ino++
						case "late change time":
							o.process.executable.Changed.Nsec++
						case "late process":
							o.process.start++
						case "cancelled":
							cancel()
						}
					}
					return o, nil
				}}
				if name != "probe missing" {
					r.probe = func(probeCtx context.Context, pid int) (localhelper.ProbeResponse, error) {
						probes++
						if _, bounded := probeCtx.Deadline(); !bounded || probeCtx.Err() != nil || calls != 1 || probes != 1 || pid != proc.pid {
							t.Fatal("unexpected helper probe", calls, probes, pid)
						}
						response := localhelper.ProbeResponse{
							Version: localhelper.ProtocolVersion, Scope: localhelper.ProbeScope,
							Snapshot: installer.Snapshot{
								BootID: g.BootID, DataDir: tail.Proof.Installed.Config.Installer.DataDir,
								ObservedAt: now, Status: "Blocked",
							},
						}
						switch name {
						case "probe failure":
							return response, os.ErrPermission
						case "probe cancellation":
							cancel()
						case "probe expiry":
							now = f.a.ExpiresAt
						case "probe stale":
							response.Snapshot.ObservedAt = now.Add(-time.Nanosecond)
						case "probe future":
							response.Snapshot.ObservedAt = now.Add(time.Nanosecond)
						case "probe boot":
							response.Snapshot.BootID = hiBootB
						case "probe data":
							response.Snapshot.DataDir += "/other"
						case "probe ready":
							response.Ready = true
						case "probe version":
							response.Version++
						case "probe scope":
							response.Scope = "generation"
						case "probe status":
							response.Snapshot.Status = "Unknown"
						}
						return response, nil
					}
				}
				if name == "false hierarchy" {
					if r.review(ctx, root, prior, tail) != ErrRecoveryRequired || calls != 0 {
						t.Fatal("accepted fixture as unified hierarchy")
					}
					return
				}
				if name == "forwarding between reviews" || name == "forwarding late replacement" {
					r.identity = &stoppedResourceIdentity{}
				}
				err = r.compare(ctx, root, prior, tail)
				if name == "forwarding late replacement" && *r.identity != (stoppedResourceIdentity{}) {
					t.Fatal("failed observation published resource identity")
				}
				if name == "forwarding between reviews" {
					if err != nil || calls != 2 || probes != 1 || r.identity.forwarding == 0 {
						t.Fatal("missing initial forwarding identity", err)
					}
					saved := *r.identity
					replaceForwardingGroup(t, dir)
					if r.compare(ctx, root, prior, tail) != ErrRecoveryRequired || calls != 3 || probes != 1 || *r.identity != saved {
						t.Fatal("forwarding replacement reached another probe or changed the baseline")
					}
					return
				}
				if strings.HasPrefix(name, "probe ") {
					want := 1
					if name == "probe missing" {
						want = 0
					}
					if err != ErrRecoveryRequired || calls != want || probes != want {
						t.Fatalf("unexpected probe refusal boundary: %d observations, %d probes, %v", calls, probes, err)
					}
					return
				}
				switch name {
				case "forwarding unexpected", "forwarding missing group", "node control mismatch", "wrong helper", "wrong start", "wrong supervisor", "intent mismatch", "missing helper stamp", "active", "boot drift":
					if probes != 0 {
						t.Fatal("unverified helper reached probe")
					}
				case "forwarding late replacement", "late node transition", "late helper transition", "forwarding late transition", "late supervisor replacement", "late certificate margin", "clock reversal", "forwarding late change", "late inode", "late change time":
					if calls != 2 {
						t.Fatalf("refused before the second observation: %d calls", calls)
					}
				}
				if name == "empty" || name == "absent" || name == "forwarding static" || name == "forwarding present" || (prefix == 8 && name == "recreated helper") {
					if err != nil || calls != 2 || probes != 1 {
						t.Fatalf("expected two checks and one probe, got %d and %d: %v", calls, probes, err)
					}
				} else if err != ErrRecoveryRequired {
					t.Fatal("unexpected success", err)
				}
			})
		}
	}
}
