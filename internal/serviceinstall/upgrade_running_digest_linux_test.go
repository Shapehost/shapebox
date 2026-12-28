package serviceinstall

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func stageUnitsFixture() runningUpgradeUnits {
	var installed Plan
	installed.Config.Installer.EnableService = true
	installed.Forwarding = &ForwardingPlan{}
	node, helper, forwarding := expectedStoppedUnits(installed)
	node.ActiveState, node.SubState, node.MainPID = "active", "running", 123
	helper.MainPID = 234
	stamp := upgradeJournalStamp{Dev: 1, Ino: 3, Size: 4096, Changed: unix.Timespec{Sec: 30, Nsec: 70}}
	digest := hash([]byte("agent"))
	base := runningUpgradeUnits{
		node:         upgradeUnitObservation{ServiceState: node, control: nodeMemoryCgroup, changed: 100, invocation: strings.Repeat("a", 32), started: 90},
		helper:       upgradeUnitObservation{ServiceState: helper, control: helperMemoryCgroup, changed: 80, invocation: strings.Repeat("b", 32), started: 70},
		forwarding:   upgradeUnitObservation{ServiceState: forwarding, control: "/system.slice/" + networkUnitName, changed: 60},
		process:      upgradeHelperProcess{pid: helper.MainPID, start: 5, digest: digest, executable: stamp},
		nodeProcess:  upgradeHelperProcess{pid: node.MainPID, start: 9, digest: digest, executable: stamp},
		bootID:       "12345678-1234-1234-1234-123456789abc",
		cgroupDevice: 2, cgroupInode: 4, nodeInode: 6, supervisorInode: 8,
	}
	return base
}

func TestRunningStageDigest(t *testing.T) {
	base := stageUnitsFixture()
	want := base.stageUnitsDigest()
	if !validHash(want) || base.stageUnitsDigest() != want {
		t.Fatal("invalid or unstable running unit digest")
	}
	check := func(name string, mutate func(*runningUpgradeUnits)) {
		t.Run(name, func(t *testing.T) {
			u := base
			mutate(&u)
			if u.stageUnitsDigest() == want {
				t.Fatal("digest did not bind changed field")
			}
		})
	}
	for role, unit := range map[string]func(*runningUpgradeUnits) *upgradeUnitObservation{
		"node":       func(u *runningUpgradeUnits) *upgradeUnitObservation { return &u.node },
		"helper":     func(u *runningUpgradeUnits) *upgradeUnitObservation { return &u.helper },
		"forwarding": func(u *runningUpgradeUnits) *upgradeUnitObservation { return &u.forwarding },
	} {
		for field, change := range map[string]func(*upgradeUnitObservation){
			"load":       func(o *upgradeUnitObservation) { o.LoadState = "masked" },
			"active":     func(o *upgradeUnitObservation) { o.ActiveState = "inactive" },
			"sub":        func(o *upgradeUnitObservation) { o.SubState = "dead" },
			"fragment":   func(o *upgradeUnitObservation) { o.FragmentPath += ".new" },
			"dropins":    func(o *upgradeUnitObservation) { o.DropInPaths = "/etc/override.conf" },
			"pid":        func(o *upgradeUnitObservation) { o.MainPID++ },
			"file":       func(o *upgradeUnitObservation) { o.UnitFileState = "masked" },
			"control":    func(o *upgradeUnitObservation) { o.control += "/child" },
			"changed":    func(o *upgradeUnitObservation) { o.changed++ },
			"invocation": func(o *upgradeUnitObservation) { o.invocation = strings.Repeat("c", 32) },
			"started":    func(o *upgradeUnitObservation) { o.started++ },
		} {
			check(role+"/"+field, func(u *runningUpgradeUnits) { change(unit(u)) })
		}
	}
	for role, process := range map[string]func(*runningUpgradeUnits) *upgradeHelperProcess{
		"helper_process": func(u *runningUpgradeUnits) *upgradeHelperProcess { return &u.process },
		"node_process":   func(u *runningUpgradeUnits) *upgradeHelperProcess { return &u.nodeProcess },
	} {
		for field, change := range map[string]func(*upgradeHelperProcess){
			"pid":         func(p *upgradeHelperProcess) { p.pid++ },
			"start":       func(p *upgradeHelperProcess) { p.start++ },
			"digest":      func(p *upgradeHelperProcess) { p.digest = hash([]byte("replacement")) },
			"device":      func(p *upgradeHelperProcess) { p.executable.Dev++ },
			"inode":       func(p *upgradeHelperProcess) { p.executable.Ino++ },
			"size":        func(p *upgradeHelperProcess) { p.executable.Size++ },
			"seconds":     func(p *upgradeHelperProcess) { p.executable.Changed.Sec++ },
			"nanoseconds": func(p *upgradeHelperProcess) { p.executable.Changed.Nsec++ },
		} {
			check(role+"/"+field, func(u *runningUpgradeUnits) { change(process(u)) })
		}
	}
	check("boot", func(u *runningUpgradeUnits) { u.bootID = "22345678-1234-1234-1234-123456789abc" })
	check("cgroup_device", func(u *runningUpgradeUnits) { u.cgroupDevice++ })
	check("cgroup_inode", func(u *runningUpgradeUnits) { u.cgroupInode++ })
	check("node_inode", func(u *runningUpgradeUnits) { u.nodeInode++ })
	check("supervisor_inode", func(u *runningUpgradeUnits) { u.supervisorInode++ })
}
