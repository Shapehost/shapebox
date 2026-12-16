package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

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
			"other stage", "expired", "cancelled", "late expiry", "journal drift", "late process", "false hierarchy",
		} {
			t.Run("stage"+strconv.Itoa(prefix+2)+"/"+name, func(t *testing.T) {
				f := newUpgradeFixture(t)
				dir := t.TempDir()
				root, err := os.Open(dir)
				journalOK(t, err)
				defer root.Close()
				original := upgradeHelperProcess{8501, 10, f.e.Generation.HelperSHA256}
				proc := original
				if prefix == 8 {
					proc = upgradeHelperProcess{8502, 20, f.b.TargetAgentSHA256}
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
					write(path+"/cgroup.events", "populated 0\nfrozen 0\n")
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
					node:   ServiceState{LoadState: "loaded", ActiveState: "inactive", SubState: "dead", FragmentPath: unitPath(nodeUnitName), UnitFileState: state},
					helper: ServiceState{LoadState: "loaded", ActiveState: "active", SubState: "running", FragmentPath: unitPath(helperUnitName), UnitFileState: state, MainPID: proc.pid},
					bootID: g.BootID, process: proc, meminfo: "MemTotal: 8388608 kB\n",
					nodeMemory: "MainPID=0\nControlGroup=" + control + "\nMemoryMax=268435456\nMemorySwapMax=0\n",
				}
				now := f.now
				switch name {
				case "wrong helper":
					o.process.digest = hash([]byte("other"))
				case "wrong start":
					o.process.start = 9
				case "wrong supervisor":
					write(helper+"/supervisor/cgroup.procs", "8503\n")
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
				calls := 0
				r := upgradeResourceReview{original: original, clock: func() time.Time { return now }, observe: func(context.Context) (stoppedUpgradeUnits, error) {
					calls++
					if calls == 2 {
						o.meminfo += "MemFree: 1 kB\n"
						switch name {
						case "late replacement":
							journalOK(t, os.Rename(node, node+".old"))
							journalOK(t, os.Mkdir(node, 0755))
							for _, file := range []string{"memory.max", "memory.swap.max", "cgroup.type", "cgroup.events", "cgroup.procs"} {
								journalOK(t, os.Rename(node+".old/"+file, node+"/"+file))
							}
						case "late expiry":
							now = f.a.ExpiresAt
						case "journal drift":
							delete(tail.Records, "intent.json")
						case "late process":
							o.process.start++
						case "cancelled":
							cancel()
						}
					}
					return o, nil
				}}
				if name == "false hierarchy" {
					if r.review(ctx, root, prior, tail) != ErrRecoveryRequired || calls != 0 {
						t.Fatal("accepted fixture as unified hierarchy")
					}
					return
				}
				err = r.compare(ctx, root, prior, tail)
				if name == "empty" || name == "absent" || (prefix == 8 && name == "recreated helper") {
					if err != nil || calls != 2 {
						t.Fatalf("expected two checks, got %d: %v", calls, err)
					}
				} else if err != ErrRecoveryRequired {
					t.Fatal("unexpected success", err)
				}
			})
		}
	}
}
