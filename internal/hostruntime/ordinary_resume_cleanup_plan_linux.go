//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

type ordinaryCleanupShard struct {
	Version int                      `json:"version"`
	Kind    string                   `json:"kind"`
	ID      string                   `json:"id"`
	Objects []resumeRetirementObject `json:"objects"`
}
type ordinaryCleanupShardRef struct {
	Kind   string `json:"kind"`
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
}
type ordinaryCleanupPlan struct {
	Version       int                          `json:"version"`
	CommandSHA256 string                       `json:"command_sha256"`
	ChainSHA256   string                       `json:"chain_sha256"`
	Shards        []ordinaryCleanupShardRef    `json:"shards"`
	Amounts       OrdinaryResumeCleanupAmounts `json:"amounts"`
}

func ordinaryCleanupShardName(c OrdinaryResumeCleanupCommand, kind, id string) string {
	return c.OperationID + "." + kind + "." + id + ".json"
}
func (s ordinaryCleanupShard) valid() bool {
	if s.Version != 1 || !operationPattern.MatchString(s.ID) || len(s.Objects) > 128 || !ordinaryCleanupBounded(s) {
		return false
	}
	switch s.Kind {
	case "checkpoint", "capture", "source", "original":
	default:
		return false
	}
	return true
}
func (p ordinaryCleanupPlan) validFor(c OrdinaryResumeCleanupCommand) bool {
	if p.Version != 1 || p.CommandSHA256 != c.SHA256() || p.ChainSHA256 != c.ChainSHA256 || !p.Amounts.ValidFor(c) || len(p.Shards) != 3*len(c.Checkpoints) || !ordinaryCleanupBounded(p) {
		return false
	}
	seen := map[string]bool{}
	for _, ref := range p.Shards {
		key := ref.Kind + "/" + ref.ID
		if seen[key] || !operationPattern.MatchString(ref.ID) || !digestPattern.MatchString(ref.SHA256) {
			return false
		}
		seen[key] = true
	}
	if !seen["original/"+c.DiskOwnerOperationID] {
		return false
	}
	return true
}
func ordinaryCleanupShardTree(ctx context.Context, root int, s ordinaryCleanupShard, uid uint32) (*resumeRetirementTree, error) {
	family := "persistent-disks"
	if s.Kind == "checkpoint" {
		family = "checkpoint-artifacts"
	}
	if s.Kind == "capture" {
		family = "checkpoint-captures"
	}
	parent, err := ordinaryDisposalDirectory(root, family)
	if os.IsNotExist(err) {
		return &resumeRetirementTree{root: -1}, nil
	}
	if err != nil {
		return nil, err
	}
	defer unix.Close(parent)
	var tree *resumeRetirementTree
	if s.Kind == "checkpoint" || s.Kind == "capture" {
		tree, err = ordinaryCleanupArtifactTree(ctx, parent, s.ID)
	} else {
		tree, err = ordinaryDisposalTree(ctx, parent, s.ID, uid)
	}
	if os.IsNotExist(err) {
		return &resumeRetirementTree{root: -1}, nil
	}
	return tree, err
}
func buildOrdinaryCleanupPlan(ctx context.Context, root int, p Profile, c OrdinaryResumeCleanupCommand, chain ordinaryCleanupChain) (ordinaryCleanupPlan, []ordinaryCleanupShard, error) {
	plan := ordinaryCleanupPlan{Version: 1, CommandSHA256: c.SHA256(), ChainSHA256: c.ChainSHA256, Amounts: OrdinaryResumeCleanupAmounts{CheckpointCount: len(c.Checkpoints), SourceCopyCount: len(c.Checkpoints) - 1}}
	var shards []ordinaryCleanupShard
	fail := func() (ordinaryCleanupPlan, []ordinaryCleanupShard, error) {
		return ordinaryCleanupPlan{}, nil, ErrRecoveryRequired
	}
	uid := c.Disposal.Command.Recovery.Command.Prepared.RuntimeUID
	add := func(kind, id string, absent bool, prepared *PersistentOwnership) error {
		shard := ordinaryCleanupShard{Version: 1, Kind: kind, ID: id}
		tree, err := ordinaryCleanupShardTree(ctx, root, shard, uid)
		if err != nil {
			return err
		}
		defer tree.Close()
		shard.Objects = tree.Inventory()
		if absent && len(shard.Objects) != 0 {
			return ErrRecoveryRequired
		}
		if prepared != nil {
			if prepared.RuntimeUID != uid || prepared.RuntimeGID != c.Disposal.Command.Recovery.Command.Prepared.RuntimeGID || prepared.ProfileSHA256 != c.ProfileSHA256 || prepared.BootID != c.Disposal.Command.Recovery.Command.Prepared.BootID {
				return ErrRecoveryRequired
			}
			if len(shard.Objects) == 0 && !absent {
				return ErrRecoveryRequired
			}
			if len(shard.Objects) > 0 {
				jail := filepath.Join("jails", "firecracker", id, "root")
				expected := map[string]ObjectIdentity{".": prepared.Work, jail: prepared.Jail, filepath.Join(jail, "root.ext4"): prepared.RootDisk, filepath.Join(jail, "data.ext4"): prepared.DataDisk}
				for _, obj := range shard.Objects {
					if pin, ok := expected[obj.Name]; ok {
						if pin != (ObjectIdentity{obj.Device, obj.Inode}) {
							return ErrRecoveryRequired
						}
						delete(expected, obj.Name)
					}
				}
				if len(expected) != 0 {
					return ErrRecoveryRequired
				}
			}
		}
		if !shard.valid() {
			return ErrRecoveryRequired
		}
		shards = append(shards, shard)
		return nil
	}
	for i, s := range chain.Suspended {
		r := chain.Resumes[i]
		_, collected := chain.Collected[s.Manifest.CheckpointID]
		for _, a := range []checkpoint.Artifact{s.Manifest.Artifacts.Root, s.Manifest.Artifacts.Data, s.Manifest.Artifacts.Memory, s.Manifest.Artifacts.State} {
			plan.Amounts.CheckpointBytes += a.Bytes
		}
		if err := add("checkpoint", s.Manifest.CheckpointID, collected, nil); err != nil {
			return plan, nil, fmt.Errorf("checkpoint shard: %w", err)
		}
		if err := add("capture", s.Manifest.CheckpointID, collected, nil); err != nil {
			return plan, nil, fmt.Errorf("capture shard: %w", err)
		}
		for _, shard := range shards[len(shards)-2:] {
			if len(shard.Objects) == 0 {
				if shard.Kind == "checkpoint" && !collected {
					return fail()
				}
				continue
			}
			expected := map[string]checkpoint.Artifact{"root.ext4": s.Manifest.Artifacts.Root, "data.ext4": s.Manifest.Artifacts.Data, "memory.bin": s.Manifest.Artifacts.Memory, "state.bin": s.Manifest.Artifacts.State}
			if shard.Kind == "checkpoint" {
				raw, _ := json.Marshal(s.Manifest.Canonical())
				expected["manifest.json"] = checkpoint.Artifact{Bytes: int64(len(raw)), SHA256: generationDigest(raw)}
			}
			for _, object := range shard.Objects {
				if object.Name == "." {
					continue
				}
				a, ok := expected[object.Name]
				if !ok || object.Bytes != a.Bytes || object.SHA256 != a.SHA256 {
					return fail()
				}
				delete(expected, object.Name)
			}
			if len(expected) != 0 {
				return fail()
			}
		}
		if r.Identity.OperationID != c.Disposal.Command.Recovery.Command.Resume.Identity.OperationID {
			owned, err := readPersistentPrepared(p.Workspace, r.Identity.OperationID)
			if err != nil {
				return fail()
			}
			if owned.CommandSHA256 != r.SHA256() || owned.RootSize != r.Manifest.Artifacts.Root.Bytes || owned.DataSize != r.Manifest.Artifacts.Data.Bytes {
				return fail()
			}
			plan.Amounts.SourceCopyBytes += owned.RootSize + owned.DataSize
			if err = add("source", r.Identity.OperationID, collected, &owned); err != nil {
				return fail()
			}
		}
	}
	original, err := readPersistentPrepared(p.Workspace, c.DiskOwnerOperationID)
	if err != nil {
		return fail()
	}
	plan.Amounts.OriginalRootBytes = original.RootSize
	plan.Amounts.OriginalDataBytes = original.DataSize
	if err = add("original", c.DiskOwnerOperationID, false, &original); err != nil {
		return plan, nil, fmt.Errorf("original shard: %w", err)
	}
	sort.Slice(shards, func(i, j int) bool { return shards[i].Kind+shards[i].ID < shards[j].Kind+shards[j].ID })
	for _, shard := range shards {
		plan.Shards = append(plan.Shards, ordinaryCleanupShardRef{Kind: shard.Kind, ID: shard.ID, SHA256: ordinaryCleanupHash("agents-cloud/ordinary-cleanup-shard/v1", shard)})
	}
	if !plan.validFor(c) {
		return plan, nil, fmt.Errorf("plan totals: %w", ErrRecoveryRequired)
	}
	return plan, shards, nil
}

func ordinaryCleanupPlanChain(workspace string, c OrdinaryResumeCleanupCommand, chain ordinaryCleanupChain, plan ordinaryCleanupPlan) error {
	return ordinaryCleanupPlanChainFrom(c, chain, plan, func(id string) (PersistentOwnership, error) { return readPersistentPrepared(workspace, id) })
}

// ordinaryCleanupPlanChainFrom is the plan rule over supplied preparation
// records; the reboot inventory applies it to its pinned snapshot.
func ordinaryCleanupPlanChainFrom(c OrdinaryResumeCleanupCommand, chain ordinaryCleanupChain, plan ordinaryCleanupPlan, readPrepared func(string) (PersistentOwnership, error)) error {
	if !plan.validFor(c) {
		return ErrRecoveryRequired
	}
	expected := map[string]bool{"original/" + c.DiskOwnerOperationID: true}
	amounts := OrdinaryResumeCleanupAmounts{CheckpointCount: len(c.Checkpoints), SourceCopyCount: len(chain.Accepted)}
	for _, s := range chain.Suspended {
		expected["checkpoint/"+s.Manifest.CheckpointID] = true
		expected["capture/"+s.Manifest.CheckpointID] = true
		for _, a := range []checkpoint.Artifact{s.Manifest.Artifacts.Root, s.Manifest.Artifacts.Data, s.Manifest.Artifacts.Memory, s.Manifest.Artifacts.State} {
			amounts.CheckpointBytes += a.Bytes
		}
	}
	for id, r := range chain.Accepted {
		expected["source/"+id] = true
		p, err := readPrepared(id)
		if err != nil || p.CommandSHA256 != r.Command.SHA256() || p.RootSize != r.Command.Manifest.Artifacts.Root.Bytes || p.DataSize != r.Command.Manifest.Artifacts.Data.Bytes {
			return ErrRecoveryRequired
		}
		amounts.SourceCopyBytes += p.RootSize + p.DataSize
	}
	original, err := readPrepared(c.DiskOwnerOperationID)
	if err != nil {
		return err
	}
	amounts.OriginalRootBytes = original.RootSize
	amounts.OriginalDataBytes = original.DataSize
	if amounts != plan.Amounts || len(expected) != len(plan.Shards) {
		return ErrRecoveryRequired
	}
	for _, ref := range plan.Shards {
		key := ref.Kind + "/" + ref.ID
		if !expected[key] {
			return ErrRecoveryRequired
		}
		delete(expected, key)
	}
	return nil
}
