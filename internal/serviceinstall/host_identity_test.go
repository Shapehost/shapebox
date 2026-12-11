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

// service-apply (fresh and replay) re-observes the host with sameHost. After
// a reboot the mount ID can change; the XFS UUID, device and inode decide
// (R8 drill P3, the replay half). A plan written before the UUID was
// recorded still compares the mount ID in every boot.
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
		edit func(*Plan, *struct{ boot, uuid, mount string })
		want bool
	}{
		"new boot, same filesystem, new mount ID": {func(_ *Plan, s *struct{ boot, uuid, mount string }) { s.boot, s.mount = hiBootB, "48" }, true},
		"same boot, new mount ID":                 {func(_ *Plan, s *struct{ boot, uuid, mount string }) { s.mount = "48" }, false},
		"new boot, other filesystem":              {func(_ *Plan, s *struct{ boot, uuid, mount string }) { s.boot, s.mount, s.uuid = hiBootB, "48", hiUUIDB }, false},
		"UUID unreadable":                         {func(_ *Plan, s *struct{ boot, uuid, mount string }) { s.boot, s.mount, s.uuid = hiBootB, "48", "" }, false},
		"legacy plan, new boot, new mount ID": {func(p *Plan, s *struct{ boot, uuid, mount string }) {
			p.Snapshot.BootID, p.Snapshot.FilesystemUUID = "", ""
			s.boot, s.mount = hiBootB, "48"
		}, false},
		"legacy plan, same mount": {func(p *Plan, s *struct{ boot, uuid, mount string }) {
			p.Snapshot.BootID, p.Snapshot.FilesystemUUID = "", ""
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			plan := p
			now := struct{ boot, uuid, mount string }{hiBootA, hiUUIDA, "59"}
			c.edit(&plan, &now)
			s := p.Snapshot
			s.BootID, s.FilesystemUUID, s.MountID = now.boot, now.uuid, now.mount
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
