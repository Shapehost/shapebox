package serviceinstall

import (
	"strings"
	"testing"
)

const (
	hiBootA = "01234567-89ab-cdef-0123-456789abcdef"
	hiBootB = "11111111-89ab-cdef-0123-456789abcdef"
	hiUUIDA = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
	hiUUIDB = "9f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
)

// hostNow is the fresh observation's host fields that sameHost compares.
type hostNow struct {
	boot, uuid, mount string
	device            uint64
}

// service-apply (fresh and replay) re-observes the host with sameHost. After
// a reboot the mount ID and the DATA device number can change; the XFS UUID
// and inode decide (R8 drill P3, the replay half; INS-43 S1 for the
// device). A plan written before the UUID was recorded still compares the
// mount ID and the device in every boot. A renumbered DATA still refuses a
// replay at its state-directory record until step S2 of the INS-43 design.
func TestSameHostAcrossReboot(t *testing.T) {
	p := fixturePlan()
	p.Snapshot.BootID, p.Snapshot.FilesystemUUID, p.Snapshot.MountID, p.Snapshot.DataDevice, p.Snapshot.DataInode = hiBootA, hiUUIDA, "59", 64784, 128
	p.Digest = planHash(p)
	if e := ValidatePlan(p); e != nil {
		t.Fatal(e)
	}
	fresh := p.Snapshot
	if !sameHost(p, fresh) {
		t.Fatal("same boot, same mount refused")
	}
	for name, c := range map[string]struct {
		edit func(*Plan, *hostNow)
		want bool
	}{
		"new boot, same filesystem, new mount ID": {func(_ *Plan, s *hostNow) { s.boot, s.mount = hiBootB, "48" }, true},
		"same boot, new mount ID":                 {func(_ *Plan, s *hostNow) { s.mount = "48" }, false},
		"new boot, other filesystem":              {func(_ *Plan, s *hostNow) { s.boot, s.mount, s.uuid = hiBootB, "48", hiUUIDB }, false},
		"UUID unreadable":                         {func(_ *Plan, s *hostNow) { s.boot, s.mount, s.uuid = hiBootB, "48", "" }, false},
		"legacy plan, new boot, new mount ID": {func(p *Plan, s *hostNow) {
			p.Snapshot.BootID, p.Snapshot.FilesystemUUID = "", ""
			s.boot, s.mount = hiBootB, "48"
		}, false},
		"legacy plan, same mount": {func(p *Plan, s *hostNow) {
			p.Snapshot.BootID, p.Snapshot.FilesystemUUID = "", ""
		}, true},
		"new boot, renumbered device":                 {func(_ *Plan, s *hostNow) { s.boot, s.mount, s.device = hiBootB, "48", 64784 ^ 0x10 }, true},
		"same boot, renumbered device":                {func(_ *Plan, s *hostNow) { s.device = 64784 ^ 0x10 }, false},
		"new boot, renumbered device, other UUID":     {func(_ *Plan, s *hostNow) { s.boot, s.mount, s.device, s.uuid = hiBootB, "48", 64784 ^ 0x10, hiUUIDB }, false},
		"new boot, renumbered device, UUID unreadable": {func(_ *Plan, s *hostNow) { s.boot, s.mount, s.device, s.uuid = hiBootB, "48", 64784 ^ 0x10, "" }, false},
		"legacy plan, new boot, renumbered device, same mount ID": {func(p *Plan, s *hostNow) {
			p.Snapshot.BootID, p.Snapshot.FilesystemUUID = "", ""
			s.boot, s.device = hiBootB, 64784^0x10
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			plan := p
			now := hostNow{hiBootA, hiUUIDA, "59", 64784}
			c.edit(&plan, &now)
			s := p.Snapshot
			s.BootID, s.FilesystemUUID, s.MountID, s.DataDevice = now.boot, now.uuid, now.mount, now.device
			if got := sameHost(plan, s); got != c.want {
				t.Fatalf("sameHost = %v, want %v", got, c.want)
			}
		})
	}
	other := fresh
	other.MachineIDHash = strings.Repeat("0", 64)
	if sameHost(p, other) {
		t.Fatal("other machine accepted")
	}
}
