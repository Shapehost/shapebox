package localhelper

import (
	"github.com/shapehost/shapebox/internal/installer"
	"testing"
	"time"
)

const policyTestHelper = "c0ec99dca9543d5db1d1d6f96e9e6c713aa417a1f5def5518ea27f59416de38f"

func policyFixture() (installer.Config, installer.Snapshot) {
	c := installer.Config{DataDir: "/var/lib/lab", MinMemoryBytes: 100, MinDiskBytes: 200}
	s := installer.Snapshot{Status: "PreflightPassed", ClockSynchronized: true, Systemd: true, KVMAccessible: true, CPUVirtualization: true, Filesystem: "xfs", MachineIDHash: "machine", MountID: "42", DataDevice: 1, DataInode: 2, DataDir: c.DataDir, MemoryAvailableBytes: 1000, DiskAvailableBytes: 2000, CgroupControllers: []string{"cpu", "memory", "pids"}, OSID: "ubuntu", OSVersion: "24.04", Architecture: "amd64", Kernel: "kernel"}
	return c, s
}
func TestPolicyIgnoresVolatileCapacityButBindsFloorsAndStorage(t *testing.T) {
	c, s := policyFixture()
	h, e := preflightPolicy(c, s, policyTestHelper)
	if e != nil {
		t.Fatal(e)
	}
	s.MemoryAvailableBytes++
	s.DiskAvailableBytes++
	s.ObservedAt = time.Now()
	s.CgroupControllers = []string{"pids", "cpu", "memory"}
	again, e := preflightPolicy(c, s, policyTestHelper)
	if e != nil || again != h {
		t.Fatal("volatile observation changed binding", e)
	}
	c.MinDiskBytes++
	changed, e := preflightPolicy(c, s, policyTestHelper)
	if e != nil || changed == h {
		t.Fatal("floor not bound", e)
	}
	c, s = policyFixture()
	s.DataInode++
	changed, e = preflightPolicy(c, s, policyTestHelper)
	if e != nil || changed == h {
		t.Fatal("storage not bound", e)
	}
}
func TestPolicyRejectsFailedMandatoryObservations(t *testing.T) {
	changes := map[string]func(*installer.Snapshot){"clock": func(s *installer.Snapshot) { s.ClockSynchronized = false }, "reboot": func(s *installer.Snapshot) { s.RebootRequired = true }, "kvm": func(s *installer.Snapshot) { s.KVMAccessible = false }, "memory": func(s *installer.Snapshot) { s.MemoryAvailableBytes = 1 }, "disk": func(s *installer.Snapshot) { s.DiskAvailableBytes = 1 }, "mount": func(s *installer.Snapshot) { s.MountID = "" }, "controller": func(s *installer.Snapshot) { s.CgroupControllers = []string{"cpu"} }, "status": func(s *installer.Snapshot) { s.Status = "Blocked" }, "finding": func(s *installer.Snapshot) { s.Findings = []installer.Finding{{Code: "test", Status: "Blocked"}} }}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			c, s := policyFixture()
			change(&s)
			if _, e := preflightPolicy(c, s, policyTestHelper); e == nil {
				t.Fatal("accepted failed observation")
			}
		})
	}
}
