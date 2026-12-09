package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
)

// Creation intent precedes O_EXCL. The created receipt pins the inode before
// reflink writes; a file without that receipt is an ambiguous orphan, not adopted.
type checkpointColdFileAllocation struct {
	UID           uint32              `json:"uid"`
	GID           uint32              `json:"gid"`
	Version       int                 `json:"version"`
	CommandSHA256 string              `json:"command_sha256"`
	ProfileSHA256 string              `json:"profile_sha256"`
	Name          string              `json:"name"`
	Artifact      checkpoint.Artifact `json:"artifact"`
	Object        ObjectIdentity      `json:"object"`
}
type checkpointColdDirectoryAllocation struct {
	Version       int              `json:"version"`
	CommandSHA256 string           `json:"command_sha256"`
	ProfileSHA256 string           `json:"profile_sha256"`
	Directories   []ObjectIdentity `json:"directories"`
}

func coldAllocationNames() map[string]bool {
	return map[string]bool{"intent.json": true, "prepared.json": true, "launch.json": true, "completed.json": true, "directories.json": true, "root.ext4.create.json": true, "root.ext4.created.json": true, "data.ext4.create.json": true, "data.ext4.created.json": true}
}

type coldDisposalPlan struct {
	Version       int                               `json:"version"`
	CommandSHA256 string                            `json:"command_sha256"`
	Allocation    checkpointColdDirectoryAllocation `json:"allocation"`
	Files         []checkpointColdFileAllocation    `json:"files"`
}

func readColdAllocationMetadata(workspace string, c CheckpointColdRecoveryCommand, profile string) (coldDisposalPlan, error) {
	var plan coldDisposalPlan
	dir := filepath.Join(workspace, "checkpoint-cold-recovery")
	raw, e := readCheckpointCleanupFile(filepath.Join(dir, "directories.json"))
	if e != nil {
		return plan, e
	}
	var allocation checkpointColdDirectoryAllocation
	if decode(raw, &allocation) != nil || allocation.Version != 1 || allocation.CommandSHA256 != c.SHA256() || allocation.ProfileSHA256 != profile || len(allocation.Directories) != 6 {
		return plan, ErrRecoveryRequired
	}
	for _, o := range allocation.Directories {
		if !o.Valid() {
			return plan, ErrRecoveryRequired
		}
	}
	plan = coldDisposalPlan{Version: 1, CommandSHA256: c.SHA256(), Allocation: allocation}
	for _, item := range []struct {
		name     string
		artifact checkpoint.Artifact
	}{{checkpoint.RootFileName, c.Abort.Command.Resume.Manifest.Artifacts.Root}, {checkpoint.DataFileName, c.Abort.Command.Resume.Manifest.Artifacts.Data}} {
		var intent, created checkpointColdFileAllocation
		raw, e = readCheckpointCleanupFile(filepath.Join(dir, item.name+".create.json"))
		if os.IsNotExist(e) {
			if _, e = os.Lstat(filepath.Join(dir, item.name+".created.json")); !os.IsNotExist(e) {
				return plan, ErrRecoveryRequired
			}
			continue
		}
		if e != nil || decode(raw, &intent) != nil || intent.Version != 1 || intent.UID != 0 || intent.CommandSHA256 != c.SHA256() || intent.ProfileSHA256 != profile || intent.Name != item.name || intent.Artifact != item.artifact || intent.Object != (ObjectIdentity{}) {
			return plan, ErrRecoveryRequired
		}
		raw, e = readCheckpointCleanupFile(filepath.Join(dir, item.name+".created.json"))
		if os.IsNotExist(e) {
			continue
		}
		if e != nil || decode(raw, &created) != nil || !created.Object.Valid() {
			return plan, ErrRecoveryRequired
		}
		normalized := created
		normalized.Object = ObjectIdentity{}
		if normalized != intent {
			return plan, ErrRecoveryRequired
		}
		plan.Files = append(plan.Files, created)
	}
	return plan, nil
}
