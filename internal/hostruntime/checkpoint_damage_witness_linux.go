//go:build linux

package hostruntime

import "os"

// One source reservation can produce at most one historical witness.
// Presence alone never proves that the sync succeeded or the child lives.
type damageSourceWitness struct {
	Version       int             `json:"version"`
	Fleet         ObjectIdentity  `json:"fleet"`
	Source        ObjectIdentity  `json:"source"`
	Journal       ObjectIdentity  `json:"journal"`
	Target        ObjectIdentity  `json:"target"`
	Claim         damageRecordPin `json:"claim"`
	Binding       damageRecordPin `json:"binding"`
	CommandSHA256 string          `json:"command_sha256"`
	ResultSHA256  string          `json:"result_sha256"`
}

func checkDamageWitness(ws *os.File, want damageRecordPin) error {
	if want == (damageRecordPin{}) {
		if _, err := lstatJournalAt(ws, damageWitnessName); os.IsNotExist(err) {
			return nil
		}
		return ErrRecoveryRequired
	}
	if _, got, err := readDamageRecord(ws, damageWitnessName); err != nil || !want.valid() || got != want {
		return ErrRecoveryRequired
	}
	return nil
}

// Guest writes can change timestamps and contents. Require the same
// directory chain and disk inodes, ownership, permissions and size.
func (l *damageLaunch) checkStartedDisks() error {
	walk, err := coldOpenDirectories(l.p, l.claim.Target.OperationID)
	if err != nil {
		return err
	}
	defer coldCloseDirectories(walk)
	if len(walk) == 0 || len(walk) != len(l.dirs) {
		return ErrRecoveryRequired
	}
	for i, fd := range walk {
		_, st, e := ownershipObjectFD(fd)
		if e != nil || !journalPrivateDirectory(st) || st.Mode&07777 != 0700 || !sameColdDirectory(fd, l.dirs[i]) {
			return ErrRecoveryRequired
		}
	}
	if damageStageNames(walk[0], persistentJournalName, damageAllocationJournal, "persistent-ownership", "persistent-disks") != nil {
		return ErrRecoveryRequired
	}
	for _, pin := range l.pins {
		disk, seal, e := openRetainedDisk(walk[len(walk)-1], pin.file.Name(), pin.stat.Uid, pin.seal.Bytes)
		if e != nil {
			return ErrRecoveryRequired
		}
		st, e := journalStat(disk)
		disk.Close()
		if e != nil || seal.Device != pin.seal.Device || seal.Inode != pin.seal.Inode || st.Size != pin.stat.Size || st.Mode != pin.stat.Mode || st.Nlink != 1 || st.Gid != pin.stat.Gid || st.Uid != pin.stat.Uid {
			return ErrRecoveryRequired
		}
	}
	return nil
}
