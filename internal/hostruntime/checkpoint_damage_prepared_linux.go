//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

type damageRecordPin struct {
	ModifiedNS int64          `json:"modified_ns"`
	ChangedNS  int64          `json:"changed_ns"`
	Object     ObjectIdentity `json:"object"`
	SHA256     string         `json:"sha256"`
}

func (p damageRecordPin) valid() bool {
	return p.Object.Valid() && digestPattern.MatchString(p.SHA256)
}

type damagePrepared struct {
	Claim         damageRecordPin            `json:"claim"`
	Version       int                        `json:"version"`
	CommandSHA256 string                     `json:"command_sha256"`
	ProfileSHA256 string                     `json:"profile_sha256"`
	BootID        string                     `json:"boot_id"`
	Disks         checkpointColdDisks        `json:"disks"`
	Records       map[string]damageRecordPin `json:"records"`
}

func damagePin(st unix.Stat_t, raw []byte) damageRecordPin {
	h := sha256.Sum256(raw)
	return damageRecordPin{ModifiedNS: st.Mtim.Nano(), ChangedNS: st.Ctim.Nano(), Object: ObjectIdentity{Device: uint64(st.Dev), Inode: st.Ino}, SHA256: hex.EncodeToString(h[:])}
}

func readDamageRecord(j *os.File, name string) ([]byte, damageRecordPin, error) {
	var zero damageRecordPin
	before, err := lstatJournalAt(j, name)
	if err != nil || before.Nlink != 1 || !journalRecordStat(before) {
		return nil, zero, ErrRecoveryRequired
	}
	raw, err := readJournalAt(j, name, true)
	if err != nil {
		return nil, zero, err
	}
	if err = syncJournalDir(j); err != nil {
		return nil, zero, err
	}
	after, err := lstatJournalAt(j, name)
	if err != nil || after.Nlink != 1 || before.Dev != after.Dev || before.Ino != after.Ino || before.Ctim != after.Ctim || before.Mtim != after.Mtim || !journalRecordStat(after) {
		return nil, zero, ErrRecoveryRequired
	}
	return raw, damagePin(after, raw), nil
}

// Reopen all names after a helper restart. An incomplete target never
// acquires a prepared marker here. No returned value authorizes launch.
func verifyPreparedDamageTarget(ctx context.Context, p Profile, cmd CheckpointDamageRecoveryCommand, current checkpoint.Compatibility, claim damageRecordPin) error {
	return withPinnedPreparedDamageTarget(ctx, p, cmd, current, claim, nil)
}

// Only the private handoff takes the target lifecycle lock. All pins
// remain borrowed for the duration of the callback.
type preparedDamageConsumer func(*damageLaunch, func(*damageSpawnCheck) error, func(time.Time, time.Time) error) error

// This is evidence of a possible launch, never proof that a process
// started or permission to try again. Store no reusable credential.
type damageLaunchIntent struct {
	Version       int             `json:"version"`
	OperationID   string          `json:"operation_id"`
	CommandSHA256 string          `json:"command_sha256"`
	ProfileSHA256 string          `json:"profile_sha256"`
	HostBootID    string          `json:"host_boot_id"`
	Prepared      damageRecordPin `json:"prepared"`
	IssuedAt      time.Time       `json:"issued_at"`
	ExpiresAt     time.Time       `json:"expires_at"`
}

func withPinnedPreparedDamageTarget(ctx context.Context, p Profile, cmd CheckpointDamageRecoveryCommand, current checkpoint.Compatibility, claim damageRecordPin, use preparedDamageConsumer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	hash, id := cmd.SHA256(), cmd.Candidate.Identity.OperationID
	if hash == "" || filepath.Base(p.Workspace) != id || p.UID == 0 || p.GID == 0 {
		return ErrInvalid
	}
	m := cmd.Candidate.Fence.Command.Resume().Manifest
	if !ColdCompatibilityMatches(m.Compatibility, current) || !validRuntimeProfile(p.RuntimeProfile, p.RuntimeProfileSHA256) || p.RuntimeShape() != m.Resources {
		return ErrRecoveryRequired
	}
	fds, err := coldOpenDirectories(p, id)
	if err != nil {
		return err
	}
	defer coldCloseDirectories(fds)
	ws, err := openOwnershipPath(p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	root := os.NewFile(uintptr(ws), p.Workspace)
	defer root.Close()
	if !sameColdDirectory(ws, fds[0]) {
		return ErrRecoveryRequired
	}
	var lock *os.File
	if use != nil {
		var e error
		lock, e = persistentProfileLockAt(root, p)
		if e != nil {
			return e
		}
		defer lock.Close()
	}
	journal, err := openPrivateJournalBeneath(root, damageAllocationJournal)
	if err != nil {
		return err
	}
	defer journal.Close()
	raw, marker, err := readDamageRecord(journal, "prepared.json")
	var prepared damagePrepared
	if err != nil || decode(raw, &prepared) != nil || prepared.Version != 2 || !claim.valid() || prepared.Claim != claim || prepared.CommandSHA256 != hash || prepared.ProfileSHA256 != profileHash(p) || prepared.BootID != current.HostBootID || len(prepared.Records) != 6 {
		return ErrRecoveryRequired
	}
	canonical, err := json.Marshal(prepared)
	if err != nil || !bytes.Equal(raw, canonical) {
		return ErrRecoveryRequired
	}
	workspaceID, _, err := ownershipObjectFD(ws)
	if err != nil {
		return err
	}
	journalID, _, err := ownershipObjectFD(int(journal.Fd()))
	if err != nil || workspaceID.Device != journalID.Device {
		return ErrRecoveryRequired
	}
	allocation := checkpointColdDirectoryAllocation{Version: 1, CommandSHA256: hash, ProfileSHA256: prepared.ProfileSHA256}
	for _, fd := range fds[1:] {
		obj, _, e := ownershipObjectFD(fd)
		if e != nil {
			return e
		}
		allocation.Directories = append(allocation.Directories, obj)
	}
	expected := map[string]any{
		"intent.json":      damageAllocationIntent{Version: 1, OperationID: id, CommandSHA256: hash, ProfileSHA256: prepared.ProfileSHA256, Workspace: workspaceID, Journal: journalID},
		"directories.json": allocation,
	}
	seals := [2]retainedDiskSeal{prepared.Disks.Root, prepared.Disks.Data}
	artifacts := [2]checkpoint.Artifact{m.Artifacts.Root, m.Artifacts.Data}
	for i, s := range seals {
		a := artifacts[i]
		obj := ObjectIdentity{Device: s.Device, Inode: s.Inode}
		if !obj.Valid() || s.Device != workspaceID.Device || s.Bytes != a.Bytes || s.SHA256 != a.SHA256 || a.Bytes > m.Resources.DiskMiB<<20 || seals[0].Inode == seals[1].Inode {
			return ErrRecoveryRequired
		}
		name := checkpoint.DamageObjectNames[i]
		receipt := checkpointColdFileAllocation{Version: 1, CommandSHA256: hash, ProfileSHA256: prepared.ProfileSHA256, UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Name: name, Artifact: a}
		expected[name+".create.json"] = receipt
		receipt.Object = obj
		expected[name+".created.json"] = receipt
	}
	// Only this call can acquire the eighth record. Never populate its
	// pin from a record left by an interrupted predecessor.
	var launch damageRecordPin
	check := func(spawn *damageSpawnCheck) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		count := 7
		if launch.valid() {
			count++
			if _, pin, e := readDamageRecord(journal, "launch.json"); e != nil || pin != launch {
				return ErrRecoveryRequired
			}
		}
		if names, e := listJournalAt(journal, count+1); e != nil || len(names) != count {
			return ErrRecoveryRequired
		}
		for name, want := range expected {
			raw, pin, e := readDamageRecord(journal, name)
			if e != nil || pin != prepared.Records[name] {
				return ErrRecoveryRequired
			}
			data, e := json.Marshal(want)
			if e != nil || !bytes.Equal(raw, data) {
				return ErrRecoveryRequired
			}
		}
		if _, pin, e := readDamageRecord(journal, "prepared.json"); e != nil || pin != marker {
			return ErrRecoveryRequired
		}
		if e := syncJournalDir(journal); e != nil {
			return e
		}
		live, e := openOwnershipPath(p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY)
		if e != nil {
			return e
		}
		defer unix.Close(live)
		if !sameColdDirectory(live, ws) || sameJournalEntry(root, damageAllocationJournal, journal) != nil {
			return ErrRecoveryRequired
		}
		st, e := journalStat(journal)
		if e != nil || !journalPrivateDirectory(st) {
			return ErrRecoveryRequired
		}
		walk, e := coldOpenDirectories(p, id)
		if e != nil {
			return e
		}
		defer coldCloseDirectories(walk)
		for i, fd := range walk {
			_, st, e := ownershipObjectFD(fd)
			if e != nil || !journalPrivateDirectory(st) || !sameColdDirectory(fd, fds[i]) {
				return ErrRecoveryRequired
			}
			if spawn != nil {
				continue
			}
			count := 1
			if i == 0 || i == len(walk)-1 {
				count = 2
			}
			if names, e := coldNames(fd); e != nil || len(names) != count {
				return ErrRecoveryRequired
			}
		}
		if spawn != nil {
			o := spawn.owner
			if !launch.valid() || spawn.lifetime == nil || spawn.lifetime.Err() != nil || spawn.files == nil || o.OperationID != id || o.CommandSHA256 != hash || o.ProfileSHA256 != prepared.ProfileSHA256 || o.BootID != prepared.BootID || !spawn.files.ownedBy(o) || !sameColdDirectory(ws, spawn.files.dirs[0]) {
				return ErrRecoveryRequired
			}
			if err := spawn.files.current(spawn.lifetime); err != nil {
				return err
			}
		}
		return ctx.Err()
	}
	if err = check(nil); err != nil {
		return err
	}
	jail := fds[len(fds)-1]
	var pins [2]coldDiskPin
	for i, s := range seals {
		pins[i], err = pinColdDisk(ctx, jail, checkpoint.DamageObjectNames[i], artifacts[i], p.UID, &p.GID, ObjectIdentity{Device: s.Device, Inode: s.Inode})
		if err != nil {
			return err
		}
		defer pins[i].file.Close()
		if pins[i].seal != s {
			return ErrRecoveryRequired
		}
	}
	recheck := func(spawn *damageSpawnCheck) error {
		if err := check(spawn); err != nil {
			return err
		}
		if !pins[0].current(jail) || !pins[1].current(jail) {
			return ErrRecoveryRequired
		}
		return ctx.Err()
	}
	if err := recheck(nil); err != nil || use == nil {
		return err
	}
	publish := func(issued, expires time.Time) error {
		if launch.valid() {
			return ErrRecoveryRequired
		}
		intent := damageLaunchIntent{Version: 1, OperationID: id, CommandSHA256: hash, ProfileSHA256: prepared.ProfileSHA256, HostBootID: current.HostBootID, Prepared: marker, IssuedAt: issued, ExpiresAt: expires}
		raw, e := json.Marshal(intent)
		if e != nil {
			return e
		}
		var stamp unix.Stat_t
		if e = writeExclusivePinnedAt(journal, "launch.json", intent, &stamp); e != nil {
			return e
		}
		launch = damagePin(stamp, raw)
		if !launch.valid() {
			return ErrRecoveryRequired
		}
		return recheck(nil)
	}
	attempt := &damageLaunch{dirs: fds, root: root, lock: lock, journal: journal, prepared: marker, records: prepared.Records, p: p, jail: jail, pins: pins, compatibility: current}
	return use(attempt, recheck, func(issued, expires time.Time) error {
		if err := publish(issued, expires); err != nil {
			return err
		}
		attempt.marker = launch
		attempt.expires = expires
		return nil
	})
}
