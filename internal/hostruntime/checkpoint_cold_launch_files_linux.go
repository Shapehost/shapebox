//go:build linux

package hostruntime

import (
	"context"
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
	return coldLaunchRemovalEntry{path, ObjectIdentity{uint64(st.Dev), st.Ino}, st.Mode, st.Uid, st.Gid, size}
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
		*out = append(*out, coldLaunchEntry(path, st))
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
func coldLaunchPlanValid(plan coldLaunchRemovalPlan, c CheckpointColdLaunchRecoveryCommand, p PersistentOwnership, l LaunchedOwnership) bool {
	hash, e := p.SHA256()
	if e != nil || l.Validate(p) != nil || plan.Version != 1 || plan.CommandSHA256 != c.SHA256() || plan.PreparedSHA256 != hash || len(plan.Entries) < 1 || len(plan.Entries) > 128 {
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
			if x.Path != "" || x.Object != p.Work || kind != unix.S_IFDIR || x.UID != 0 || x.GID != uint32(os.Getegid()) || x.Mode&0777 != 0700 {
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
		if !((x.UID == 0 && x.GID == uint32(os.Getegid())) || (x.UID == p.RuntimeUID && x.GID == p.RuntimeGID)) {
			return false
		}
		if x.Mode&07000 != 0 || (kind == unix.S_IFDIR || kind == unix.S_IFREG) && x.Mode&0022 != 0 {
			return false
		}
		if x.Path == jail+"/firecracker" && (x.Object != l.Executable || kind != unix.S_IFREG) {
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
	launched, err := readPersistentLaunched(p.Workspace, c.Cold.Identity.OperationID)
	if err != nil {
		return err
	}
	dir := filepath.Join(p.Workspace, "checkpoint-cold-launch-recovery")
	raw, e := readCheckpointCleanupFile(filepath.Join(dir, "plan.json"))
	replay := e == nil
	var plan coldLaunchRemovalPlan
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if replay && (decode(raw, &plan) != nil || !coldLaunchPlanValid(plan, c, prepared, launched)) {
		return ErrRecoveryRequired
	}
	parent, e := openOwnershipPath(filepath.Join(p.Workspace, "persistent-disks"), unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		return e
	}
	defer unix.Close(parent)
	id := c.Cold.Identity.OperationID
	work, e := deleteOpen(parent, id)
	if e == unix.ENOENT && replay {
		return unix.Fsync(parent)
	}
	if e != nil {
		return e
	}
	defer unix.Close(work)
	var actual []coldLaunchRemovalEntry
	if e = coldLaunchInventory(work, "", id, &actual); e != nil {
		return e
	}
	if !replay {
		hash, _ := prepared.SHA256()
		plan = coldLaunchRemovalPlan{1, c.SHA256(), hash, actual}
		if !coldLaunchPlanValid(plan, c, prepared, launched) {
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
		if e == nil && coldLaunchEntry(x.Path, st) != x {
			e = ErrRecoveryRequired
		}
		if e == nil {
			flags := 0
			if x.Mode&unix.S_IFMT == unix.S_IFDIR {
				flags = unix.AT_REMOVEDIR
			}
			e = unix.Unlinkat(fd, name, flags)
		}
		if e == nil {
			e = unix.Fsync(fd)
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
	if e = unix.Unlinkat(parent, id, unix.AT_REMOVEDIR); e != nil {
		return e
	}
	return unix.Fsync(parent)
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
	launched, err := readPersistentLaunched(workspace, c.Cold.Identity.OperationID)
	if err != nil {
		return err
	}
	raw, e := readCheckpointCleanupFile(filepath.Join(workspace, "checkpoint-cold-launch-recovery", "plan.json"))
	var plan coldLaunchRemovalPlan
	if e != nil || decode(raw, &plan) != nil || !coldLaunchPlanValid(plan, c, p, launched) {
		return ErrRecoveryRequired
	}
	return nil
}

func inspectColdLaunchFiles(p Profile, c CheckpointColdLaunchRecoveryCommand, prepared PersistentOwnership) error {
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
	if !coldLaunchPlanValid(coldLaunchRemovalPlan{1, c.SHA256(), hash, entries}, c, prepared, launched) {
		return ErrRecoveryRequired
	}
	return nil
}
