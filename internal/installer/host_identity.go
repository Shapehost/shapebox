package installer

import (
	"encoding/hex"
	"errors"
	"regexp"
)

// DataIdentity is the host and data filesystem a plan or record is bound to.
//
// MountID (the mountinfo mount ID) and DataDevice (st_dev, the block device
// number) are numbered per boot: the same XFS filesystem can get another
// mount ID and, when its device-mapper, NVMe or SCSI device is renumbered at
// probe or activation time, another st_dev after a reboot. Two boots can
// also give one number to different filesystems. FilesystemUUID (the XFS
// superblock UUID) and the data directory's inode are stored on disk and
// survive a reboot (INS-43, docs/design/ins43-stdev-across-boots.md).
//
// Only this host check stops binding DataDevice across boots (step S1 of the
// design). The install and teardown object records and the reboot-recovery
// records still bind st_dev in every boot, so a renumbered DATA device is
// still refused, by those records instead of here, until they record the
// UUID too.
type DataIdentity struct {
	MachineIDHash  string
	BootID         string
	FilesystemUUID string
	MountID        string
	DataDevice     uint64
	DataInode      uint64
}

// DataIdentity returns the snapshot's host and data filesystem identity.
func (s Snapshot) DataIdentity() DataIdentity {
	return DataIdentity{MachineIDHash: s.MachineIDHash, BootID: s.BootID, FilesystemUUID: s.FilesystemUUID, MountID: s.MountID, DataDevice: s.DataDevice, DataInode: s.DataInode}
}

// The first field CompareDataIdentity finds different. IdentityUnobserved
// means the fresh observation itself is incomplete (for example the XFS UUID
// could not be read); every caller refuses it.
const (
	IdentityUnobserved = "unobserved"
	IdentityMachine    = "machine"
	IdentityBoot       = "boot"
	IdentityFilesystem = "filesystem"
	IdentityDevice     = "data_device"
	IdentityInode      = "data_inode"
	IdentityMount      = "mount"
)

// uuidPattern is the lowercase text form of a boot ID and of the UUID
// formatFSUUID writes (the all-zero filesystem UUID is refused when read).
var uuidPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

// CompareDataIdentity checks that now, a fresh observation, is the host and
// data filesystem recorded. It returns "" when they match, otherwise the
// first differing field (the Identity* constants).
//
//   - now must be complete: machine-ID hash, boot ID, XFS UUID, mount ID and
//     inode (IdentityUnobserved otherwise). now's UUID must be read with the
//     ioctl on the descriptor whose fstat gave its device and inode.
//   - Always compared: machine-ID hash, XFS UUID and inode.
//   - The data device and the mount ID are compared only in the recorded
//     boot. After a reboot both can be renumbered, and the UUID and inode
//     say whether it is still the same filesystem and directory.
//   - A record without a UUID was written before the UUID was bound. It has
//     no boot-independent filesystem identity, so it compares every field
//     including the data device and the mount ID, as before: after a reboot
//     it refuses (IdentityDevice or IdentityMount). Its install must be
//     planned again (a fresh reinstall).
//   - A record with a UUID but no valid boot ID is malformed: IdentityBoot.
func CompareDataIdentity(recorded, now DataIdentity) string {
	if !validDigest(now.MachineIDHash) || !uuidPattern.MatchString(now.BootID) || !uuidPattern.MatchString(now.FilesystemUUID) || now.MountID == "" || now.DataInode == 0 {
		return IdentityUnobserved
	}
	if recorded.MachineIDHash != now.MachineIDHash {
		return IdentityMachine
	}
	legacy := recorded.FilesystemUUID == ""
	if !legacy {
		if !uuidPattern.MatchString(recorded.BootID) {
			return IdentityBoot
		}
		if recorded.FilesystemUUID != now.FilesystemUUID {
			return IdentityFilesystem
		}
	}
	recordedBoot := legacy || recorded.BootID == now.BootID
	if recordedBoot && recorded.DataDevice != now.DataDevice {
		return IdentityDevice
	}
	if recorded.DataInode != now.DataInode {
		return IdentityInode
	}
	if recordedBoot && recorded.MountID != now.MountID {
		return IdentityMount
	}
	return ""
}

// validHostIdentity: a snapshot records both the boot ID and the XFS UUID,
// or neither (written before they were recorded).
func validHostIdentity(s Snapshot) bool {
	if s.BootID == "" && s.FilesystemUUID == "" {
		return true
	}
	return uuidPattern.MatchString(s.BootID) && uuidPattern.MatchString(s.FilesystemUUID)
}

// formatFSUUID formats a 16-byte superblock UUID in its lowercase text form.
func formatFSUUID(b [16]byte) (string, error) {
	if b == ([16]byte{}) {
		return "", errors.New("filesystem has no UUID")
	}
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}
