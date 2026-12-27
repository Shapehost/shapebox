//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

const damageAllocationJournal = "checkpoint-damage-recovery"

// allocateDamageDisks runs inside the pinned source callback with an
// independently allocated, empty successor workspace. Never adopt an
// interrupted target, remove a record, or use the abort recovery namespace.
func allocateDamageDisks(ctx context.Context, p Profile, ws *os.File, cmd CheckpointDamageRecoveryCommand, dir int, sources [2]coldDiskPin) (checkpointColdDisks, error) {
	var zero checkpointColdDisks
	hash := cmd.SHA256()
	id := cmd.Candidate.Identity.OperationID
	if hash == "" || ws == nil || filepath.Base(p.Workspace) != id || p.UID == 0 || p.GID == 0 {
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
		if journal != nil && sameJournalEntry(ws, damageAllocationJournal, journal) != nil {
			return ErrRecoveryRequired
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
	journal, err = create(ws, damageAllocationJournal)
	if err != nil {
		return zero, err
	}
	defer journal.Close()
	record := func(name string, v any) error {
		if e := check(); e != nil {
			return e
		}
		return writeExclusiveAt(journal, name, v)
	}
	if err = record("intent.json", cmd); err != nil {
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
	if err = check(); err != nil {
		return zero, err
	}
	if !targets[0].current(int(dest.Fd())) || !targets[1].current(int(dest.Fd())) {
		return zero, ErrRecoveryRequired
	}
	return checkpointColdDisks{Root: targets[0].seal, Data: targets[1].seal}, nil
}
