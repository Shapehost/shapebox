//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"golang.org/x/sys/unix"
)

type ordinaryDisposalExecutor struct {
	file     *os.File
	stat     unix.Stat_t
	observed OrdinaryResumeRecoveryExecutor
}

func pinOrdinaryDisposalExecutor(ctx context.Context, c OrdinaryResumeDisposalCommand) (out *ordinaryDisposalExecutor, err error) {
	file, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, err
	}
	out = &ordinaryDisposalExecutor{file: file}
	defer func() {
		if err != nil {
			file.Close()
		}
	}()
	if unix.Fstat(int(file.Fd()), &out.stat) != nil || out.stat.Mode&unix.S_IFMT != unix.S_IFREG || out.stat.Uid != 0 || out.stat.Mode&0022 != 0 || out.stat.Nlink != 1 || out.stat.Size < 1 || out.stat.Size > 128<<20 {
		return nil, ErrRecoveryRequired
	}
	hash, err := hashRetained(ctx, file, retainedDiskSeal{Bytes: out.stat.Size})
	if err != nil || hash.SHA256 != c.HelperSHA256 {
		return nil, ErrRecoveryRequired
	}
	process, err := ownershipProcess(os.Getpid())
	if err != nil {
		return nil, err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil, err
	}
	out.observed = OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: strings.TrimSpace(string(boot)), Process: process, Executable: ObjectIdentity{uint64(out.stat.Dev), out.stat.Ino}, HelperSHA256: hash.SHA256, ObservedAt: time.Now().UTC()}
	if out.observed.HostBootID != c.Recovery.Command.Prepared.BootID || process.PID == c.Recovery.Command.Prepared.Helper.PID || process.PID == c.Recovery.Command.Launched.Process.PID || out.observed.ObservedAt.Before(c.IssuedAt) {
		return nil, ErrRecoveryRequired
	}
	return out, nil
}
func (p *ordinaryDisposalExecutor) revalidate(ctx context.Context) error {
	var st unix.Stat_t
	if p == nil || p.file == nil || unix.Fstat(int(p.file.Fd()), &st) != nil || retirementStat(".", st) != retirementStat(".", p.stat) {
		return ErrRecoveryRequired
	}
	process, err := ownershipProcess(os.Getpid())
	if err != nil || process != p.observed.Process {
		return ErrRecoveryRequired
	}
	return ctx.Err()
}

type ordinaryPreservedPins struct {
	objects []resumeRetirementObject
	files   []*os.File
}

func (p *ordinaryPreservedPins) close() {
	for _, file := range p.files {
		file.Close()
	}
}
func (p *ordinaryPreservedPins) add(root int, name string, expected *ObjectIdentity, uid uint32) error {
	fd, err := ordinaryDisposalOpen(root, name)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	p.files = append(p.files, file)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&0022 != 0 || st.Uid != 0 && st.Uid != uid || st.Mode&unix.S_IFMT != unix.S_IFREG && st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&unix.S_IFMT == unix.S_IFREG && st.Nlink != 1 {
		return ErrRecoveryRequired
	}
	if expected != nil && *expected != (ObjectIdentity{uint64(st.Dev), st.Ino}) {
		return ErrRecoveryRequired
	}
	p.objects = append(p.objects, retirementStat(name, st))
	return nil
}
func pinOrdinaryPreserved(root int, m *PersistentManager, c OrdinaryResumeDisposalCommand) (out *ordinaryPreservedPins, err error) {
	out = &ordinaryPreservedPins{}
	pins := out
	defer func() {
		if err != nil {
			pins.close()
		}
	}()
	resume := c.Recovery.Command.Resume
	seen := map[string]bool{}
	for _, id := range []string{resume.Manifest.Source.StartOperationID, resume.Manifest.Source.DiskOwnerOperationID} {
		if seen[id] {
			continue
		}
		seen[id] = true
		prepared, e := readPersistentPrepared(m.p.Workspace, id)
		if e != nil {
			return nil, e
		}
		if prepared.OperationID != id || prepared.RuntimeUID != m.p.UID || prepared.RuntimeGID != m.p.GID || prepared.BootID != c.Recovery.Command.Prepared.BootID {
			return nil, ErrRecoveryRequired
		}
		work := filepath.Join("persistent-disks", id)
		jail := filepath.Join(work, "jails", "firecracker", id, "root")
		for _, item := range []struct {
			name   string
			object ObjectIdentity
		}{{work, prepared.Work}, {jail, prepared.Jail}, {filepath.Join(jail, "root.ext4"), prepared.RootDisk}, {filepath.Join(jail, "data.ext4"), prepared.DataDisk}} {
			if err = out.add(root, item.name, &item.object, m.p.UID); err != nil {
				return nil, err
			}
		}
	}
	base := filepath.Join("checkpoint-artifacts", resume.Manifest.CheckpointID)
	for _, name := range []string{base, filepath.Join(base, "manifest.json"), filepath.Join(base, checkpoint.RootFileName), filepath.Join(base, checkpoint.DataFileName), filepath.Join(base, checkpoint.MemoryFileName), filepath.Join(base, checkpoint.StateFileName)} {
		if err = out.add(root, name, nil, 0); err != nil {
			return nil, err
		}
	}
	return out, nil
}
func (p *ordinaryPreservedPins) revalidate(root int) error {
	if p == nil || len(p.objects) != len(p.files) {
		return ErrRecoveryRequired
	}
	for i, expected := range p.objects {
		var held, named unix.Stat_t
		fd, err := ordinaryDisposalOpen(root, expected.Name)
		if err != nil {
			return err
		}
		statErr := unix.Fstat(fd, &named)
		unix.Close(fd)
		if unix.Fstat(int(p.files[i].Fd()), &held) != nil || statErr != nil || retirementStat(expected.Name, held) != expected || retirementStat(expected.Name, named) != expected {
			return ErrRecoveryRequired
		}
	}
	return nil
}
func ordinaryDisposalTerminal(ctx context.Context, root int, m *PersistentManager, c OrdinaryResumeDisposalCommand) (ordinaryRecoveryInventory, error) {
	var inventory ordinaryRecoveryInventory
	// SEC-90 slice 3: the journal is opened once below the pinned
	// workspace; the metadata and both records are read below it.
	journal, err := openCheckpointJournalIn(root, m.p.Workspace)
	if err != nil {
		return inventory, err
	}
	defer journal.Close()
	s := ordinaryResumeRecoverySession{root: root, manager: m, command: c.Recovery.Command, journal: journal}
	if err := s.metadata(ctx); err != nil {
		return inventory, err
	}
	id := c.Recovery.Command.Resume.Identity.OperationID
	var receipt OrdinaryResumeRecoveryResult
	var fence OrdinaryResumeRecoveryCommand
	if ordinaryReadIn(journal.fd(), id+".ordinary-terminal.json", &receipt) != nil || receipt.SHA256() != c.Recovery.SHA256() || ordinaryReadIn(journal.fd(), id+".ordinary-terminal-intent.json", &fence) != nil || fence.SHA256() != c.Recovery.Command.SHA256() {
		return inventory, ErrRecoveryRequired
	}
	if ordinaryReadAt(root, "ordinary-resume-recovery", id+".inventory.json", &inventory) != nil || snapshotHash(inventory) != c.Recovery.Preparation.InventorySHA256 || inventory.CommandSHA256 != c.Recovery.Command.SHA256() || inventory.SourceEvidenceSHA256 != c.Recovery.Preparation.SourceEvidenceSHA256 || len(inventory.Objects) != 6 {
		return inventory, ErrRecoveryRequired
	}
	return inventory, nil
}
func ordinaryDisposalPlanPins(plan ordinaryDisposalPlan, inventory ordinaryRecoveryInventory) bool {
	id := plan.Command.Recovery.Command.Resume.Identity.OperationID
	jail := filepath.Join("jails", "firecracker", id, "root")
	names := []string{".", jail, filepath.Join(jail, "root.ext4"), filepath.Join(jail, "data.ext4"), filepath.Join(jail, "checkpoint-memory.bin"), filepath.Join(jail, "checkpoint-state.bin")}
	if len(inventory.Objects) != len(names) {
		return false
	}
	byName := map[string]resumeRetirementObject{}
	total := int64(0)
	for i, o := range plan.Objects {
		kind := o.Mode & unix.S_IFMT
		if i == 0 && (o.Name != "." || kind != unix.S_IFDIR) || i > 0 && !ordinaryDisposalAllowed(o.Name, id, kind) || o.Device == 0 || o.Inode == 0 || o.Bytes < 0 {
			return false
		}
		if kind == unix.S_IFREG {
			if !digestPattern.MatchString(o.SHA256) || o.NodeDevice != 0 || o.Bytes > 32<<30-total {
				return false
			}
			total += o.Bytes
		} else if o.SHA256 != "" || kind != unix.S_IFCHR && o.NodeDevice != 0 {
			return false
		}
	}
	if total > plan.Command.CopyBudgetMiB()<<20 {
		return false
	}
	for _, o := range plan.Objects {
		if _, ok := byName[o.Name]; ok {
			return false
		}
		byName[o.Name] = o
	}
	for i, name := range names {
		expected := inventory.Objects[i]
		actual, ok := byName[name]
		if !ok {
			return false
		}
		actual.Name = expected.Name
		if expected.SHA256 == "" {
			actual.SHA256 = ""
		}
		if actual != expected {
			return false
		}
	}
	return true
}
func ordinaryDisposalAbsent(ctx context.Context, p Profile, c OrdinaryResumeDisposalCommand) error {
	if err := ordinaryStrictExecutorsAbsent(c.Recovery.Command); err != nil {
		return err
	}
	if _, err := transitionOwnedProcessesAbsent(ctx, "/proc", c.Recovery.Command.Prepared.RuntimeUID); err != nil {
		return err
	}
	if err := persistentDeleteResourcesAbsent(c.Recovery.Command.Resume.Identity.OperationID); err != nil {
		return err
	}
	return retirementNetworkAbsent(ctx, p, c.Recovery.Command.Resume)
}
