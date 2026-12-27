//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

const damageAllocationJournal = "checkpoint-damage-recovery"

type damageAllocationIntent struct {
	Version       int            `json:"version"`
	OperationID   string         `json:"operation_id"`
	CommandSHA256 string         `json:"command_sha256"`
	ProfileSHA256 string         `json:"profile_sha256"`
	Workspace     ObjectIdentity `json:"workspace"`
	Journal       ObjectIdentity `json:"journal"`
}

// allocateDamageDisks runs inside the pinned source callback with an
// independently allocated, empty successor workspace. Never adopt an
// interrupted target, remove a record, or use the abort recovery namespace.
func allocateDamageDisks(ctx context.Context, p Profile, ws *os.File, cmd CheckpointDamageRecoveryCommand, dir int, sources [2]coldDiskPin, authorized func() error) (checkpointColdDisks, error) {
	var zero checkpointColdDisks
	hash := cmd.SHA256()
	id := cmd.Candidate.Identity.OperationID
	if hash == "" || ws == nil || authorized == nil || filepath.Base(p.Workspace) != id || p.UID == 0 || p.GID == 0 {
		return zero, ErrInvalid
	}
	m := cmd.Candidate.Fence.Command.Resume().Manifest
	if !validRuntimeProfile(p.RuntimeProfile, p.RuntimeProfileSHA256) || p.RuntimeShape() != m.Resources {
		return zero, ErrProfileConflict
	}
	artifacts := [2]checkpoint.Artifact{m.Artifacts.Root, m.Artifacts.Data}
	for i, a := range artifacts {
		if sources[i].file == nil || sources[i].file.Name() != checkpoint.DamageObjectNames[i] || sources[i].seal.Bytes != a.Bytes || sources[i].seal.SHA256 != a.SHA256 || a.Bytes > m.Resources.DiskMiB<<20 {
			return zero, ErrRecoveryRequired
		}
	}
	names, err := listJournalAt(ws, 1)
	if err != nil || len(names) != 0 {
		return zero, ErrRecoveryRequired
	}
	var journal *os.File
	type evidence struct {
		stamp unix.Stat_t
		raw   []byte
	}
	records := make(map[string]evidence, 7)
	chain := []*os.File{ws}
	components := coldDiskComponents(id)
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		live, err := openOwnershipPath(p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			return err
		}
		defer unix.Close(live)
		if !sameColdDirectory(live, int(ws.Fd())) || !sources[0].current(dir) || !sources[1].current(dir) {
			return ErrRecoveryRequired
		}
		for i, held := range chain {
			st, e := journalStat(held)
			if e != nil || !journalPrivateDirectory(st) || i > 0 && sameJournalEntry(chain[i-1], components[i-1], held) != nil {
				return ErrRecoveryRequired
			}
		}
		if journal != nil {
			st, e := journalStat(journal)
			if e != nil || !journalPrivateDirectory(st) || sameJournalEntry(ws, damageAllocationJournal, journal) != nil {
				return ErrRecoveryRequired
			}
			names, e := listJournalAt(journal, len(records)+1)
			if e != nil || len(names) != len(records) {
				return ErrRecoveryRequired
			}
			for name, want := range records {
				raw, e := readJournalAt(journal, name, true)
				if e != nil || !bytes.Equal(raw, want.raw) {
					return ErrRecoveryRequired
				}
				named, e := lstatJournalAt(journal, name)
				if e != nil || named.Ino != want.stamp.Ino || named.Dev != want.stamp.Dev || named.Nlink != 1 || named.Ctim != want.stamp.Ctim || named.Mtim != want.stamp.Mtim {
					return ErrRecoveryRequired
				}
			}
			// Commit the scanned names before relying on the pinned records.
			if e := syncJournalDir(journal); e != nil {
				return e
			}
		}
		return ctx.Err()
	}
	create := func(parent *os.File, name string) (*os.File, error) {
		if e := check(); e != nil {
			return nil, e
		}
		if e := mkdirJournalAt(parent, name); e != nil {
			return nil, e
		}
		if e := syncJournalDir(parent); e != nil {
			return nil, e
		}
		child, e := openPrivateJournalBeneath(parent, name)
		if e != nil {
			return nil, e
		}
		if entries, e := listJournalAt(child, 1); e != nil || len(entries) != 0 {
			child.Close()
			return nil, ErrRecoveryRequired
		}
		return child, nil
	}
	if err = authorized(); err != nil {
		return zero, err
	}
	journal, err = create(ws, damageAllocationJournal)
	if err != nil {
		return zero, err
	}
	defer journal.Close()
	record := func(name string, v any) error {
		if e := check(); e != nil {
			return e
		}
		var stamp unix.Stat_t
		if e := writeExclusivePinnedAt(journal, name, v, &stamp); e != nil {
			return e
		}
		want, e := json.Marshal(v)
		if e != nil {
			return e
		}
		records[name] = evidence{stamp, want}
		return check()
	}
	workspaceID, _, err := ownershipObjectFD(int(ws.Fd()))
	if err != nil {
		return zero, err
	}
	journalID, _, err := ownershipObjectFD(int(journal.Fd()))
	if err != nil {
		return zero, err
	}
	intent := damageAllocationIntent{Version: 1, OperationID: id, CommandSHA256: hash, ProfileSHA256: profileHash(p), Workspace: workspaceID, Journal: journalID}
	if err = record("intent.json", intent); err != nil {
		return zero, err
	}
	allocation := checkpointColdDirectoryAllocation{Version: 1, CommandSHA256: hash, ProfileSHA256: profileHash(p)}
	for _, name := range components {
		child, e := create(chain[len(chain)-1], name)
		if e != nil {
			return zero, e
		}
		defer child.Close()
		chain = append(chain, child)
		ident, _, e := ownershipObjectFD(int(child.Fd()))
		if e != nil {
			return zero, e
		}
		allocation.Directories = append(allocation.Directories, ident)
	}
	if err = record("directories.json", allocation); err != nil {
		return zero, err
	}
	dest := chain[len(chain)-1]
	var targets [2]coldDiskPin
	for i, a := range artifacts {
		name := checkpoint.DamageObjectNames[i]
		receipt := checkpointColdFileAllocation{Version: 1, CommandSHA256: hash, ProfileSHA256: allocation.ProfileSHA256, Name: name, Artifact: a, UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}
		if err = record(name+".create.json", receipt); err != nil {
			return zero, err
		}
		if err = check(); err != nil {
			return zero, err
		}
		file, e := createJournalAt(dest, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL, 0600)
		if e != nil {
			return zero, e
		}
		defer file.Close()
		receipt.Object, _, e = ownershipObjectFD(int(file.Fd()))
		if e != nil {
			return zero, e
		}
		if e = file.Sync(); e != nil {
			return zero, e
		}
		if e = syncJournalDir(dest); e != nil {
			return zero, e
		}
		if e = record(name+".created.json", receipt); e != nil {
			return zero, e
		}
		if e = authorized(); e != nil {
			return zero, e
		}
		if e = check(); e != nil {
			return zero, e
		}
		targets[i], e = clonePinnedColdDisk(ctx, p, dir, sources[i], int(dest.Fd()), file, receipt)
		if e != nil {
			return zero, e
		}
		defer targets[i].file.Close()
	}
	if err = syncJournalDir(dest); err != nil {
		return zero, err
	}
	if err = authorized(); err != nil {
		return zero, err
	}
	if err = check(); err != nil {
		return zero, err
	}
	if !targets[0].current(int(dest.Fd())) || !targets[1].current(int(dest.Fd())) {
		return zero, ErrRecoveryRequired
	}
	prepared := damagePrepared{Version: 1, CommandSHA256: hash, ProfileSHA256: profileHash(p), BootID: m.Compatibility.HostBootID, Disks: checkpointColdDisks{Root: targets[0].seal, Data: targets[1].seal}, Records: make(map[string]damageRecordPin, 6)}
	for name, r := range records {
		prepared.Records[name] = damagePin(r.stamp, r.raw)
	}
	if len(prepared.Records) != 6 {
		return zero, ErrRecoveryRequired
	}
	if err = record("prepared.json", prepared); err != nil {
		return zero, err
	}
	if err = authorized(); err != nil {
		return zero, err
	}
	if err = check(); err != nil {
		return zero, err
	}
	if !targets[0].current(int(dest.Fd())) || !targets[1].current(int(dest.Fd())) {
		return zero, ErrRecoveryRequired
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	return prepared.Disks, nil
}
