package installer

import (
	"strings"
	"testing"
	"time"
)

const (
	idBootA = "01234567-89ab-cdef-0123-456789abcdef"
	idBootB = "11111111-89ab-cdef-0123-456789abcdef"
	idUUIDA = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
	idUUIDB = "9f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
)

// The drill's values (R8 P3): mount ID 59 at install, 48 after the reboot;
// device 64784 (253:16) and inode 128 unchanged.
func recordedIdentity() DataIdentity {
	return DataIdentity{MachineIDHash: strings.Repeat("a", 64), BootID: idBootA, FilesystemUUID: idUUIDA, MountID: "59", DataDevice: 64784, DataInode: 128}
}

func TestCompareDataIdentityMatrix(t *testing.T) {
	legacy := recordedIdentity()
	legacy.BootID, legacy.FilesystemUUID = "", ""
	for name, c := range map[string]struct {
		recorded DataIdentity
		edit     func(*DataIdentity)
		want     string
	}{
		"same boot, same mount":                {recordedIdentity(), func(*DataIdentity) {}, ""},
		"same boot, other mount ID":            {recordedIdentity(), func(d *DataIdentity) { d.MountID = "48" }, IdentityMount},
		"new boot, same filesystem, new mount": {recordedIdentity(), func(d *DataIdentity) { d.BootID, d.MountID = idBootB, "48" }, ""},
		"new boot, same mount ID":              {recordedIdentity(), func(d *DataIdentity) { d.BootID = idBootB }, ""},
		"new boot, other filesystem UUID":      {recordedIdentity(), func(d *DataIdentity) { d.BootID, d.MountID, d.FilesystemUUID = idBootB, "48", idUUIDB }, IdentityFilesystem},
		"same boot, other filesystem UUID":     {recordedIdentity(), func(d *DataIdentity) { d.FilesystemUUID = idUUIDB }, IdentityFilesystem},
		// A renumbered DATA device (INS-43 S1): st_dev binds only within the
		// recorded boot, like the mount ID; across boots the UUID and inode
		// decide. 64784^0x10 is another dm minor (253:0 instead of 253:16).
		"new boot, renumbered data device":           {recordedIdentity(), func(d *DataIdentity) { d.BootID, d.MountID, d.DataDevice = idBootB, "48", 64784^0x10 }, ""},
		"new boot, renumbered device, same mount ID": {recordedIdentity(), func(d *DataIdentity) { d.BootID, d.DataDevice = idBootB, 64784^0x10 }, ""},
		"same boot, renumbered data device":          {recordedIdentity(), func(d *DataIdentity) { d.DataDevice = 64784 ^ 0x10 }, IdentityDevice},
		"new boot, renumbered device, other UUID": {recordedIdentity(), func(d *DataIdentity) {
			d.BootID, d.MountID, d.DataDevice, d.FilesystemUUID = idBootB, "48", 64784^0x10, idUUIDB
		}, IdentityFilesystem},
		"new boot, renumbered device, other inode": {recordedIdentity(), func(d *DataIdentity) { d.BootID, d.MountID, d.DataDevice, d.DataInode = idBootB, "48", 64784^0x10, 131 }, IdentityInode},
		"new boot, renumbered device, UUID unread": {recordedIdentity(), func(d *DataIdentity) {
			d.BootID, d.MountID, d.DataDevice, d.FilesystemUUID = idBootB, "48", 64784^0x10, ""
		}, IdentityUnobserved},
		"new boot, other data inode":            {recordedIdentity(), func(d *DataIdentity) { d.BootID, d.MountID, d.DataInode = idBootB, "48", 131 }, IdentityInode},
		"other machine":                         {recordedIdentity(), func(d *DataIdentity) { d.MachineIDHash = strings.Repeat("b", 64) }, IdentityMachine},
		"UUID unreadable now":                   {recordedIdentity(), func(d *DataIdentity) { d.FilesystemUUID = "" }, IdentityUnobserved},
		"boot ID unreadable now":                {recordedIdentity(), func(d *DataIdentity) { d.BootID = "" }, IdentityUnobserved},
		"mount ID unreadable now":               {recordedIdentity(), func(d *DataIdentity) { d.MountID = "" }, IdentityUnobserved},
		"machine ID unreadable now":             {recordedIdentity(), func(d *DataIdentity) { d.MachineIDHash = "" }, IdentityUnobserved},
		"inode unreadable now":                  {recordedIdentity(), func(d *DataIdentity) { d.DataInode = 0 }, IdentityUnobserved},
		"uppercase UUID now":                    {recordedIdentity(), func(d *DataIdentity) { d.FilesystemUUID = strings.ToUpper(idUUIDA) }, IdentityUnobserved},
		"legacy record, same mount":             {legacy, func(*DataIdentity) {}, ""},
		"legacy record, new boot, new mount ID": {legacy, func(d *DataIdentity) { d.BootID, d.MountID = idBootB, "48" }, IdentityMount},
		"legacy record, other data device":      {legacy, func(d *DataIdentity) { d.DataDevice = 1 }, IdentityDevice},
		// A record without a UUID keeps binding st_dev in every boot.
		"legacy record, new boot, renumbered device, same mount ID": {legacy, func(d *DataIdentity) { d.BootID, d.DataDevice = idBootB, 64784^0x10 }, IdentityDevice},
		"record with UUID but no boot":                              {DataIdentity{MachineIDHash: strings.Repeat("a", 64), FilesystemUUID: idUUIDA, MountID: "59", DataDevice: 64784, DataInode: 128}, func(*DataIdentity) {}, IdentityBoot},
	} {
		t.Run(name, func(t *testing.T) {
			now := recordedIdentity()
			c.edit(&now)
			if got := CompareDataIdentity(c.recorded, now); got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

// A snapshot carries both the boot ID and the UUID, or neither (written
// before they were recorded): BuildPlan refuses any other shape.
func TestBuildPlanHostIdentityShape(t *testing.T) {
	c := Config{DataDir: "/var/lib/example", MinMemoryBytes: 1, MinDiskBytes: 1, Artifacts: []Artifact{{Kind: "node-agent", Path: "/opt/a", SHA256: strings.Repeat("a", 64)}}}
	base := Snapshot{DataDir: c.DataDir, MachineIDHash: strings.Repeat("b", 64), MountID: "42", DataInode: 15, ObservedAt: time.Now().UTC(), Status: "Blocked"}
	for name, c2 := range map[string]struct {
		boot, uuid string
		ok         bool
	}{
		"both":          {idBootA, idUUIDA, true},
		"neither":       {"", "", true},
		"boot only":     {idBootA, "", false},
		"uuid only":     {"", idUUIDA, false},
		"bad uuid text": {idBootA, "not-a-uuid", false},
		"bad boot text": {"boot", idUUIDA, false},
	} {
		s := base
		s.BootID, s.FilesystemUUID = c2.boot, c2.uuid
		if _, err := BuildPlan(c, s); (err == nil) != c2.ok {
			t.Errorf("%s: got %v, want ok=%v", name, err, c2.ok)
		}
	}
}

func TestFormatFSUUID(t *testing.T) {
	b := [16]byte{0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0}
	if s, err := formatFSUUID(b); err != nil || s != idUUIDA {
		t.Fatal(s, err)
	}
	if _, err := formatFSUUID([16]byte{}); err == nil {
		t.Fatal("all-zero UUID accepted")
	}
}
