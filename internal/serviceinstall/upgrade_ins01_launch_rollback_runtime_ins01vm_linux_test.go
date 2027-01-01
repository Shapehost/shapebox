//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package serviceinstall

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
)

func TestINS01RollbackRuntimeControls(t *testing.T) {
	f := newUpgradeFixture(t)
	e := f.e
	env := e.Generation.ResourceEnvelope
	e.Generation.ResourceEnvelope, e.Installed.Config.ResourceEnvelope = nil, false
	if !ins01RuntimeControls(e, env) || ins01RuntimeControls(e, nil) {
		t.Fatal("expected a separate valid observation of the original controls")
	}
	for name, change := range map[string]func(*hostruntime.ResourceEnvelope){
		"host":       func(x *hostruntime.ResourceEnvelope) { x.HostTotalBytes++ },
		"fleet":      func(x *hostruntime.ResourceEnvelope) { x.Fleet.DiskMiB++ },
		"reserve":    func(x *hostruntime.ResourceEnvelope) { x.QualificationReserve = nil },
		"policy":     func(x *hostruntime.ResourceEnvelope) { x.Policy.Host.SystemReserveBytes++ },
		"executable": func(x *hostruntime.ResourceEnvelope) { x.NodeExecutableSHA256 = hash(nil) },
		"missing":    func(x *hostruntime.ResourceEnvelope) { x.Cgroups = x.Cgroups[:6] },
		"reordered":  func(x *hostruntime.ResourceEnvelope) { x.Cgroups[3], x.Cgroups[4] = x.Cgroups[4], x.Cgroups[3] },
	} {
		t.Run(name, func(t *testing.T) {
			x := *env
			x.Cgroups = append([]hostruntime.ResourceCgroup(nil), env.Cgroups...)
			change(&x)
			if ins01RuntimeControls(e, &x) {
				t.Fatal("accepted controls outside the reviewed installation")
			}
		})
	}
}

func TestINS01RollbackRuntimePair(t *testing.T) {
	f := newUpgradeFixture(t)
	makeSample := func(n uint64, h, node string) (INS01RollbackRuntimeSample, runningUpgradeUnits) {
		u := runningUpgradeUnits{bootID: f.e.Generation.BootID, cgroupDevice: 9, cgroupInode: n + 2, supervisorInode: n + 5, nodeInode: n + 6}
		u.process.pid, u.nodeProcess.pid = int(n)+20, int(n)+21
		u.helper.MainPID, u.node.MainPID = u.process.pid, u.nodeProcess.pid
		u.helper.invocation, u.node.invocation = strings.Repeat(h, 32), strings.Repeat(node, 32)
		u.helper.started, u.node.started = n+1, n+2
		u.process.start, u.nodeProcess.start = n+3, n+4
		a := INS01RollbackRuntimeSample{
			ObservationSHA256: hash([]byte("review")), InstallationSHA256: f.e.Installed.Digest,
			GenerationSHA256: hash([]byte(h)), UnitsSHA256: u.stageUnitsDigest(),
			BootID: u.bootID, HelperInvocation: u.helper.invocation, NodeInvocation: u.node.invocation,
			HelperPID: u.process.pid, NodePID: u.nodeProcess.pid, HelperStartTicks: u.process.start, NodeStartTicks: u.nodeProcess.start,
			ObservedUsec: n + 10, CgroupDevice: u.cgroupDevice,
		}
		for i, g := range f.e.Generation.ResourceEnvelope.Cgroups {
			id := n + uint64(i)
			if i < 2 {
				id = 1 + uint64(i)
			}
			a.Groups[i] = ins01RuntimeGroup(i, g, id, u)
		}
		return a, u
	}
	before, first := makeSample(100, "a", "b")
	after, last := makeSample(200, "c", "d")
	if !before.followedBy(after, first, last) {
		t.Fatal("rejected fresh helper, node and workload cgroups")
	}
	for name, change := range map[string]func(*INS01RollbackRuntimeSample){
		"source":       func(x *INS01RollbackRuntimeSample) { *x = before },
		"observation":  func(x *INS01RollbackRuntimeSample) { x.ObservationSHA256 = hash(nil) },
		"generation":   func(x *INS01RollbackRuntimeSample) { x.GenerationSHA256 = before.GenerationSHA256 },
		"node":         func(x *INS01RollbackRuntimeSample) { x.NodeInvocation = before.NodeInvocation },
		"helper":       func(x *INS01RollbackRuntimeSample) { x.HelperInvocation = before.HelperInvocation },
		"swapped":      func(x *INS01RollbackRuntimeSample) { x.NodeInvocation = before.HelperInvocation },
		"pid":          func(x *INS01RollbackRuntimeSample) { x.NodePID++ },
		"ticks":        func(x *INS01RollbackRuntimeSample) { x.HelperStartTicks++ },
		"clock":        func(x *INS01RollbackRuntimeSample) { x.ObservedUsec = before.ObservedUsec },
		"root":         func(x *INS01RollbackRuntimeSample) { x.Groups[0].Inode++ },
		"supervisor":   func(x *INS01RollbackRuntimeSample) { x.Groups[5].Inode++ },
		"missing":      func(x *INS01RollbackRuntimeSample) { x.Groups[3].Inode = 0 },
		"extra member": func(x *INS01RollbackRuntimeSample) { x.Groups[4].DirectProcs++ },
		"extra child":  func(x *INS01RollbackRuntimeSample) { x.Groups[3].ChildGroups++ },
		"limit":        func(x *INS01RollbackRuntimeSample) { x.Groups[4].MemoryMax = "0" },
	} {
		t.Run(name, func(t *testing.T) {
			b := after
			change(&b)
			if before.followedBy(b, first, last) {
				t.Fatal("accepted mismatched runtime report")
			}
		})
	}
	out := INS01RollbackResult{Plan: "p", Receipt: "r", Generation: "g", Inventory: "i"}
	wire := upgradeJSON(t, out)
	out.Runtime = INS01RollbackRuntimeReport{Version: 1, Source: before, Restored: after}
	var got INS01RollbackRuntimeReport
	if !bytes.Equal(wire, upgradeJSON(t, out)) || json.Unmarshal(upgradeJSON(t, out.Runtime), &got) != nil || got != out.Runtime {
		t.Fatal("private evidence lost or leaked into the owner response")
	}
}

// Use a synthetic hierarchy only. No live service or real controller is
// needed to exercise all five exact membership and child checks.
func TestINS01RollbackRuntimeGroups(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned fixture directories")
	}
	env := newUpgradeFixture(t).e.Generation.ResourceEnvelope
	controls := [7]hostruntime.ResourceCgroup(env.Cgroups)
	for _, fault := range []string{"stable", "member", "child"} {
		for idx := 2; idx < len(controls); idx++ {
			if fault == "stable" && idx != 2 {
				continue
			}
			t.Run(fault+controls[idx].Path, func(t *testing.T) {
				root, device, ids := rollbackGroupTree(t, true, true, false)
				u := runningUpgradeUnits{cgroupDevice: device, cgroupInode: ids[3], nodeInode: ids[2]}
				u.process.pid, u.helper.MainPID, u.node.MainPID, u.node.control = 735, 735, 736, nodeMemoryCgroup
				for i, group := range controls {
					if i == 0 {
						continue
					}
					path := root.Name() + group.Path
					if i >= 3 && i <= 5 {
						journalOK(t, os.Mkdir(path, 0755))
					}
					populated, members := "1", ""
					switch i {
					case 3, 4:
						populated = "0"
					case 5:
						members = "735\n"
						var st unix.Stat_t
						journalOK(t, unix.Stat(path, &st))
						u.supervisorInode = st.Ino
					case 6:
						members = "736\n"
					}
					if i == idx && fault == "member" {
						members += "737\n"
					}
					if i == idx && fault == "child" {
						journalOK(t, os.Mkdir(path+"/extra", 0755))
					}
					for name, value := range map[string]string{
						"memory.max": group.MemoryMax + "\n", "memory.swap.max": group.MemorySwapMax + "\n",
						"cgroup.type": "domain\n", "cgroup.freeze": "0\n", "cgroup.procs": members,
						"cgroup.events": "populated " + populated + "\nfrozen 0\n",
					} {
						journalOK(t, os.WriteFile(path+"/"+name, []byte(value), 0644))
					}
				}
				g, err := ins01RuntimeGroups(root, controls, u)
				if fault != "stable" {
					if err != ErrRecoveryRequired || g != ([7]INS01RollbackRuntimeGroup{}) {
						t.Fatal("published partial or unexpected membership")
					}
					return
				}
				if err != nil || g[2].ChildGroups != 3 || g[3].DirectProcs != 0 || g[4].DirectProcs != 0 ||
					g[3].Inode == 0 || g[4].Inode == 0 || g[5].SolePID != 735 || g[6].SolePID != 736 {
					t.Fatal("did not preserve exact running membership", err)
				}
			})
		}
	}
}
