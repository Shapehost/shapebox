//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// A dead executor may have modified its disks. This plan authenticates their
// allocation identity, not their original contents. Every other retained entry
// is drawn from the finite ordinary-runtime layout and pinned before deletion.
type coldLaunchRemovalEntry struct {
	SHA256 string         `json:"sha256,omitempty"`
	Path   string         `json:"path"`
	Object ObjectIdentity `json:"object"`
	Mode   uint32         `json:"mode"`
	UID    uint32         `json:"uid"`
	GID    uint32         `json:"gid"`
	Size   int64          `json:"size"`
}
type coldLaunchRemovalPlan struct {
	Version        int                      `json:"version"`
	CommandSHA256  string                   `json:"command_sha256"`
	PreparedSHA256 string                   `json:"prepared_sha256"`
	Entries        []coldLaunchRemovalEntry `json:"entries"`
}

func coldLaunchEntry(path string, st unix.Stat_t) coldLaunchRemovalEntry {
	size := int64(0)
	if st.Mode&unix.S_IFMT == unix.S_IFREG {
		size = st.Size
	}
	return coldLaunchRemovalEntry{Path: path, Object: ObjectIdentity{uint64(st.Dev), st.Ino}, Mode: st.Mode, UID: st.Uid, GID: st.Gid, Size: size}
}
func coldLaunchInventory(fd int, prefix, id string, out *[]coldLaunchRemovalEntry) error {
	var st unix.Stat_t
	if e := unix.Fstat(fd, &st); e != nil {
		return e
	}
	if prefix == "" {
		*out = append(*out, coldLaunchEntry("", st))
	}
	dup, e := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(dup), "cold retained inventory")
	names, e := f.Readdirnames(129)
	f.Close()
	if e != nil && e != io.EOF {
		return e
	}
	if len(names) > 128 {
		return ErrRecoveryRequired
	}
	sort.Strings(names)
	for _, name := range names {
		path := name
		if prefix != "" {
			path = prefix + "/" + name
		}
		if len(*out) >= 128 || prefix == "jails/firecracker" && name != id {
			return ErrRecoveryRequired
		}
		if e = unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); e != nil {
			return e
		}
		kind := st.Mode & unix.S_IFMT
		if !deleteAllowed(path, kind) || kind == unix.S_IFREG && (st.Nlink != 1 || st.Size < 0) {
			return ErrRecoveryRequired
		}
		entry := coldLaunchEntry(path, st)
		if prefix == "" && (name == "firecracker" || name == "jailer") {
			entry.SHA256, e = coldLaunchBinaryDigest(fd, name, entry)
			if e != nil {
				return e
			}
		}
		*out = append(*out, entry)
		if kind == unix.S_IFDIR {
			child, err := deleteOpen(fd, name)
			if err != nil {
				return err
			}
			err = coldLaunchInventory(child, path, id, out)
			unix.Close(child)
			if err != nil {
				return err
			}
		}
	}
	return nil
}
func coldLaunchPlanValid(plan coldLaunchRemovalPlan, c CheckpointColdLaunchRecoveryCommand, p PersistentOwnership, l LaunchedOwnership, creatorGID uint32) bool {
	return coldOwnedPlanValid(plan, c.Cold, c.SHA256(), p, &l, creatorGID)
}
func coldOwnedPlanValid(plan coldLaunchRemovalPlan, cold CheckpointColdRecoveryCommand, commandSHA string, p PersistentOwnership, l *LaunchedOwnership, creatorGID uint32) bool {
	hash, e := p.SHA256()
	if e != nil || (l != nil && l.Validate(p) != nil) || plan.Version != 1 || plan.CommandSHA256 != commandSHA || plan.PreparedSHA256 != hash || len(plan.Entries) < 1 || len(plan.Entries) > 128 {
		return false
	}
	seen := map[string]bool{}
	jail := "jails/firecracker/" + p.OperationID + "/root"
	for i, x := range plan.Entries {
		kind := x.Mode & unix.S_IFMT
		if seen[x.Path] || !x.Object.Valid() || x.Size < 0 || (kind != unix.S_IFREG && x.Size != 0) {
			return false
		}
		seen[x.Path] = true
		if i == 0 {
			if x.SHA256 != "" || x.Path != "" || x.Object != p.Work || kind != unix.S_IFDIR || x.UID != 0 || x.GID != creatorGID || x.Mode&0777 != 0700 {
				return false
			}
			continue
		}
		if x.Path == "" || filepath.Clean(x.Path) != x.Path || strings.HasPrefix(x.Path, "/") || strings.Contains(x.Path, "..") || !deleteAllowed(x.Path, kind) {
			return false
		}
		if strings.HasPrefix(x.Path, "jails/firecracker/") && !strings.HasPrefix(x.Path, "jails/firecracker/"+p.OperationID+"/") && x.Path != "jails/firecracker/"+p.OperationID {
			return false
		}
		fixedBinary := x.Path == "firecracker" || x.Path == "jailer"
		if fixedBinary {
			expected := cold.Abort.Command.Resume.Manifest.Source.FirecrackerSHA256
			if x.Path == "jailer" {
				expected = cold.Abort.Command.Resume.Manifest.Source.JailerSHA256
			}
			if x.UID != 0 || x.GID != 0 || x.Mode != unix.S_IFREG|0555 || x.SHA256 != expected {
				return false
			}
		} else if l == nil && x.Path == jail+"/firecracker" {
			if (x.Mode != unix.S_IFREG|0500 && x.Mode != unix.S_IFREG|0555) || x.SHA256 != cold.Abort.Command.Resume.Manifest.Source.FirecrackerSHA256 {
				return false
			}
		} else if x.SHA256 != "" {
			return false
		}
		if !fixedBinary && !((x.UID == 0 && x.GID == creatorGID) || (x.UID == p.RuntimeUID && x.GID == p.RuntimeGID)) {
			return false
		}
		if x.Mode&07000 != 0 || (kind == unix.S_IFDIR || kind == unix.S_IFREG) && x.Mode&0022 != 0 {
			return false
		}
		if x.Path == jail+"/firecracker" && (kind != unix.S_IFREG || (l != nil && x.Object != l.Executable)) {
			return false
		}
		if x.Path == jail && x.Object != p.Jail {
			return false
		}
		if x.Path == jail+"/root.ext4" && (x.Object != p.RootDisk || x.Size != p.RootSize || x.UID != p.RuntimeUID || x.GID != p.RuntimeGID || x.Mode&0777 != 0600) {
			return false
		}
		if x.Path == jail+"/data.ext4" && (x.Object != p.DataDisk || x.Size != p.DataSize || x.UID != p.RuntimeUID || x.GID != p.RuntimeGID || x.Mode&0777 != 0600) {
			return false
		}
	}
	return seen[jail] && seen[jail+"/firecracker"] && seen[jail+"/root.ext4"] && seen[jail+"/data.ext4"]
}

// A durable, fully validated plan permits only disappearance on replay. Every
// surviving inode and every directory prefix is checked again before unlink.
func removeColdLaunchFiles(ctx context.Context, p Profile, c CheckpointColdLaunchRecoveryCommand, prepared PersistentOwnership) error {
	launched, e := readPersistentLaunched(p.Workspace, c.Cold.Identity.OperationID)
	if e != nil {
		return e
	}
	return removeColdOwnedFiles(ctx, p, c.Cold, c.SHA256(), "checkpoint-cold-launch-recovery", prepared, &launched)
}
func removeColdOwnedFiles(ctx context.Context, p Profile, cold CheckpointColdRecoveryCommand, commandSHA, family string, prepared PersistentOwnership, launched *LaunchedOwnership) error {
	creatorGID, e := coldLaunchCreatorGID(p.Workspace, cold, prepared.ProfileSHA256)
	if e != nil {
		return e
	}

	dir := filepath.Join(p.Workspace, family)
	raw, e := readCheckpointCleanupFile(filepath.Join(dir, "plan.json"))
	replay := e == nil
	var plan coldLaunchRemovalPlan
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if replay && (decode(raw, &plan) != nil || !coldOwnedPlanValid(plan, cold, commandSHA, prepared, launched, creatorGID)) {
		return ErrRecoveryRequired
	}
	parent, e := openOwnershipPath(filepath.Join(p.Workspace, "persistent-disks"), unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		return e
	}
	defer unix.Close(parent)
	id := cold.Identity.OperationID
	work, e := deleteOpen(parent, id)
	if e == unix.ENOENT && replay {
		return durableSyncDir(parent, "payload-parent:"+id)
	}
	if e != nil {
		return e
	}
	defer unix.Close(work)
	var actual []coldLaunchRemovalEntry
	if e = coldLaunchInventory(work, "", id, &actual); e != nil {
		return e
	}
	if launched == nil {
		if e = hashContainedExecutable(work, id, actual, !replay); e != nil {
			return e
		}
	}
	if !replay {
		hash, _ := prepared.SHA256()
		plan = coldLaunchRemovalPlan{1, commandSHA, hash, actual}
		if !coldOwnedPlanValid(plan, cold, commandSHA, prepared, launched, creatorGID) {
			return ErrRecoveryRequired
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		if e = writeExclusive(dir, "plan.json", plan); e != nil {
			return e
		}
	}
	expected := map[string]coldLaunchRemovalEntry{}
	for _, x := range plan.Entries {
		expected[x.Path] = x
	}
	for _, x := range actual {
		if want, ok := expected[x.Path]; !ok || x != want {
			return ErrRecoveryRequired
		}
	}
	// Lexically reverse paths place every child before its parent.
	sort.Slice(actual, func(i, j int) bool { return actual[i].Path > actual[j].Path })
	for _, x := range actual {
		if x.Path == "" {
			continue
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		parentPath := filepath.Dir(x.Path)
		fd := work
		owned := false
		if parentPath != "." {
			fd, e = deleteOpen(work, parentPath)
			if e != nil {
				return e
			}
			owned = true
		}
		name := filepath.Base(x.Path)
		var st unix.Stat_t
		e = unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		current := coldLaunchEntry(x.Path, st)
		if e == nil && x.SHA256 != "" {
			current.SHA256, e = coldLaunchPinnedDigest(fd, name, current)
		}
		if e == nil && current != x {
			e = ErrRecoveryRequired
		}
		if e == nil {
			flags := 0
			if x.Mode&unix.S_IFMT == unix.S_IFDIR {
				flags = unix.AT_REMOVEDIR
			}
			e = durableNamespace(unlinkKind(flags), "payload:"+name, func() error { return unix.Unlinkat(fd, name, flags) })
		}
		if e == nil {
			e = durableSyncDir(fd, "payload-dir:"+name)
		}
		if owned {
			unix.Close(fd)
		}
		if e != nil {
			return e
		}
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	var st unix.Stat_t
	if e = unix.Fstatat(parent, id, &st, unix.AT_SYMLINK_NOFOLLOW); e != nil {
		return e
	}
	if coldLaunchEntry("", st) != expected[""] {
		return ErrRecoveryRequired
	}
	if e = durableNamespace("rmdir", "payload:"+id, func() error { return unix.Unlinkat(parent, id, unix.AT_REMOVEDIR) }); e != nil {
		return e
	}
	return durableSyncDir(parent, "payload-parent:"+id)
}

func verifyColdLaunchDead(p PersistentOwnership, l LaunchedOwnership) error {
	raw, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || strings.TrimSpace(string(raw)) != p.BootID {
		return ErrRecoveryRequired
	}
	if e = recoveryDead(p.Helper); e != nil {
		return e
	}
	return recoveryDead(l.Process)
}

func verifyColdLaunchRemovalMetadata(workspace string, c CheckpointColdLaunchRecoveryCommand, p PersistentOwnership) error {
	creatorGID, groupErr := coldLaunchCreatorGID(workspace, c.Cold, p.ProfileSHA256)
	if groupErr != nil {
		return groupErr
	}
	launched, err := readPersistentLaunched(workspace, c.Cold.Identity.OperationID)
	if err != nil {
		return err
	}
	raw, e := readCheckpointCleanupFile(filepath.Join(workspace, "checkpoint-cold-launch-recovery", "plan.json"))
	var plan coldLaunchRemovalPlan
	if e != nil || decode(raw, &plan) != nil || !coldLaunchPlanValid(plan, c, p, launched, creatorGID) {
		return ErrRecoveryRequired
	}
	return nil
}

func inspectColdLaunchFiles(p Profile, c CheckpointColdLaunchRecoveryCommand, prepared PersistentOwnership) error {
	creatorGID, groupErr := coldLaunchCreatorGID(p.Workspace, c.Cold, prepared.ProfileSHA256)
	if groupErr != nil {
		return groupErr
	}
	launched, err := readPersistentLaunched(p.Workspace, c.Cold.Identity.OperationID)
	if err != nil {
		return err
	}
	fd, e := openOwnershipPath(filepath.Join(p.Workspace, "persistent-disks", c.Cold.Identity.OperationID), unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	var entries []coldLaunchRemovalEntry
	if e = coldLaunchInventory(fd, "", c.Cold.Identity.OperationID, &entries); e != nil {
		return e
	}
	hash, _ := prepared.SHA256()
	if !coldLaunchPlanValid(coldLaunchRemovalPlan{1, c.SHA256(), hash, entries}, c, prepared, launched, creatorGID) {
		return ErrRecoveryRequired
	}
	return nil
}

// Fixed top-level binaries are installed root:root 0555, independently of the
// helper service group. No other root:root exception is inferred from this.
func coldLaunchBinaryDigest(parent int, name string, expected coldLaunchRemovalEntry) (string, error) {
	if (name != "firecracker" && name != "jailer") || expected.Size < 1 || expected.Size > 128<<20 || expected.Mode != unix.S_IFREG|0555 || expected.UID != 0 || expected.GID != 0 {
		return "", ErrRecoveryRequired
	}
	return coldLaunchPinnedDigest(parent, name, expected)
}

// Hash the exact inventoried inode. Ownership and mode admission belongs to the
// finite-layout validator; the jailer executable is not a top-level artifact.
func coldLaunchPinnedDigest(parent int, name string, expected coldLaunchRemovalEntry) (string, error) {
	if expected.Size < 1 || expected.Size > 128<<20 || expected.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", ErrRecoveryRequired
	}
	fd, e := unix.Openat2(parent, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if e != nil {
		return "", e
	}
	f := os.NewFile(uintptr(fd), "retained binary")
	defer f.Close()
	var st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil || st.Nlink != 1 || coldLaunchEntry(expected.Path, st) != expected {
		return "", ErrRecoveryRequired
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, expected.Size+1))
	if e != nil || n != expected.Size {
		return "", ErrRecoveryRequired
	}
	if e = unix.Fstat(fd, &st); e != nil || st.Nlink != 1 || coldLaunchEntry(expected.Path, st) != expected {
		return "", ErrRecoveryRequired
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Allocation records describe the creating helper, not the caller performing
// later verification. Both disk receipts must agree on the exact root group.
func coldLaunchCreatorGID(workspace string, c CheckpointColdRecoveryCommand, profile string) (uint32, error) {
	allocation, e := readColdAllocationMetadata(workspace, c, profile)
	if e != nil {
		return 0, e
	}
	if len(allocation.Files) != 2 || allocation.Files[0].UID != 0 || allocation.Files[1].UID != 0 || allocation.Files[0].GID != allocation.Files[1].GID {
		return 0, ErrRecoveryRequired
	}
	return allocation.Files[0].GID, nil
}

func hashContainedExecutable(work int, id string, entries []coldLaunchRemovalEntry, required bool) error {
	path := "jails/firecracker/" + id + "/root/firecracker"
	for i := range entries {
		if entries[i].Path == path {
			parent, e := unix.Openat2(work, filepath.Dir(path), &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
			if e != nil {
				return e
			}
			digest, e := coldLaunchPinnedDigest(parent, "firecracker", entries[i])
			unix.Close(parent)
			if e != nil {
				return e
			}
			entries[i].SHA256 = digest
			return nil
		}
	}
	if required {
		return ErrRecoveryRequired
	}
	return nil
}
func inspectColdContainedFiles(p Profile, c CheckpointColdContainedRecoveryCommand, prepared PersistentOwnership) error {
	gid, e := coldLaunchCreatorGID(p.Workspace, c.Cold, prepared.ProfileSHA256)
	if e != nil {
		return e
	}
	fd, e := openOwnershipPath(filepath.Join(p.Workspace, "persistent-disks", c.Cold.Identity.OperationID), unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	var entries []coldLaunchRemovalEntry
	if e = coldLaunchInventory(fd, "", prepared.OperationID, &entries); e != nil {
		return e
	}
	if e = hashContainedExecutable(fd, prepared.OperationID, entries, true); e != nil {
		return e
	}
	hash, _ := prepared.SHA256()
	if !coldOwnedPlanValid(coldLaunchRemovalPlan{1, c.SHA256(), hash, entries}, c.Cold, c.SHA256(), prepared, nil, gid) {
		return ErrRecoveryRequired
	}
	return nil
}
func removeColdContainedFiles(ctx context.Context, p Profile, c CheckpointColdContainedRecoveryCommand, prepared PersistentOwnership) error {
	return removeColdOwnedFiles(ctx, p, c.Cold, c.SHA256(), "checkpoint-cold-contained-recovery", prepared, nil)
}
func verifyColdContainedRemovalMetadata(workspace string, c CheckpointColdContainedRecoveryCommand, p PersistentOwnership) error {
	gid, e := coldLaunchCreatorGID(workspace, c.Cold, p.ProfileSHA256)
	if e != nil {
		return e
	}
	raw, e := readCheckpointCleanupFile(filepath.Join(workspace, "checkpoint-cold-contained-recovery", "plan.json"))
	var plan coldLaunchRemovalPlan
	if e != nil || decode(raw, &plan) != nil || !coldOwnedPlanValid(plan, c.Cold, c.SHA256(), p, nil, gid) {
		return ErrRecoveryRequired
	}
	return nil
}
