//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func ordinaryCleanupAuthority(ctx context.Context, root int, m *PersistentManager, c OrdinaryResumeCleanupCommand) (ordinaryCleanupChain, error) {
	// SEC-90 slice 3: the projection is read below the pinned workspace the
	// cleanup acts below.
	j, err := openCheckpointJournalIn(root, m.p.Workspace)
	if err != nil {
		return ordinaryCleanupChain{}, err
	}
	defer j.Close()
	g, err := readCheckpointProjectionIn(ctx, j, m.p)
	if err != nil {
		return ordinaryCleanupChain{}, err
	}
	if err = verifyOrdinaryDisposalHistory(m.p.Workspace, c.Disposal); err != nil {
		return ordinaryCleanupChain{}, err
	}
	return readOrdinaryCleanupChain(ctx, m.p, c, g)
}
func ordinaryCleanupAbsent(ctx context.Context, p Profile, c OrdinaryResumeCleanupCommand, chain ordinaryCleanupChain) error {
	if err := ordinaryDisposalAbsent(ctx, p, c.Disposal.Command); err != nil {
		return err
	}
	for _, s := range chain.Suspended {
		if _, err := ownershipProcess(s.SourceExit.Runtime.PID); !os.IsNotExist(err) {
			return ErrRecoveryRequired
		}
		if err := persistentDeleteResourcesAbsent(s.Manifest.Source.StartOperationID); err != nil {
			return err
		}
	}
	return ctx.Err()
}
func ordinaryCleanupLoadPlan(root int, c OrdinaryResumeCleanupCommand) (ordinaryCleanupPlan, []ordinaryCleanupShard, error) {
	var plan ordinaryCleanupPlan
	if err := ordinaryCleanupRead(root, c.OperationID+".plan.json", &plan); err != nil {
		return plan, nil, err
	}
	if !plan.validFor(c) {
		return plan, nil, ErrRecoveryRequired
	}
	shards := make([]ordinaryCleanupShard, 0, len(plan.Shards))
	for _, ref := range plan.Shards {
		var shard ordinaryCleanupShard
		if err := ordinaryCleanupRead(root, ordinaryCleanupShardName(c, ref.Kind, ref.ID), &shard); err != nil {
			return plan, nil, err
		}
		if !shard.valid() || shard.Kind != ref.Kind || shard.ID != ref.ID || ordinaryCleanupHash("agents-cloud/ordinary-cleanup-shard/v1", shard) != ref.SHA256 {
			return plan, nil, ErrRecoveryRequired
		}
		shards = append(shards, shard)
	}
	return plan, shards, nil
}
func ordinaryCleanupRemaining(ctx context.Context, root int, c OrdinaryResumeCleanupCommand, shards []ordinaryCleanupShard, replay bool) (string, error) {
	type remaining struct {
		Kind   string `json:"kind"`
		ID     string `json:"id"`
		SHA256 string `json:"sha256"`
	}
	var all []remaining
	for _, shard := range shards {
		tree, err := ordinaryCleanupShardTree(ctx, root, shard, c.Disposal.Command.Recovery.Command.Prepared.RuntimeUID)
		if err != nil {
			return "", err
		}
		inventory := tree.Inventory()
		tree.Close()
		if !disposalMetadataMatches(shard.Objects, inventory, replay) {
			return "", ErrRecoveryRequired
		}
		all = append(all, remaining{shard.Kind, shard.ID, ordinaryCleanupHash("agents-cloud/ordinary-cleanup-remaining-shard/v1", inventory)})
	}
	hash := ordinaryCleanupHash("agents-cloud/ordinary-cleanup-remaining/v1", all)
	if hash == "" {
		return "", ErrRecoveryRequired
	}
	return hash, nil
}
func ordinaryCleanupRemoveTree(ctx context.Context, root int, c OrdinaryResumeCleanupCommand, shard ordinaryCleanupShard, hook func(string) error) error {
	family := "persistent-disks"
	if shard.Kind == "capture" {
		family = "checkpoint-captures"
	}
	if shard.Kind == "checkpoint" {
		return ErrInvalid
	}
	parent, err := ordinaryDisposalDirectory(root, family)
	if os.IsNotExist(err) && len(shard.Objects) == 0 {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	tree, err := ordinaryCleanupShardTree(ctx, root, shard, c.Disposal.Command.Recovery.Command.Prepared.RuntimeUID)
	if err != nil {
		return err
	}
	defer tree.Close()
	if !disposalMetadataMatches(shard.Objects, tree.Inventory(), true) {
		return ErrRecoveryRequired
	}
	byName := map[string]resumeRetirementPinned{}
	for _, object := range tree.objects {
		byName[object.object.Name] = object
	}
	for i := len(tree.objects) - 1; i >= 0; i-- {
		if err = ctx.Err(); err != nil {
			return err
		}
		object := tree.objects[i]
		name := object.object.Name
		dir, leaf := parent, shard.ID
		if name != "." {
			entry, ok := byName[filepath.Dir(name)]
			if !ok {
				return ErrRecoveryRequired
			}
			dir, leaf = entry.fd, filepath.Base(name)
		}
		var actual, held unix.Stat_t
		if unix.Fstatat(dir, leaf, &actual, unix.AT_SYMLINK_NOFOLLOW) != nil || unix.Fstat(object.fd, &held) != nil || actual.Dev != held.Dev || actual.Ino != held.Ino {
			return ErrRecoveryRequired
		}
		want := object.object
		got := retirementStat(name, actual)
		got.SHA256 = want.SHA256
		flags := 0
		if want.Mode&unix.S_IFMT == unix.S_IFDIR {
			got.Bytes = want.Bytes
			got.MtimeNS = want.MtimeNS
			got.CtimeNS = want.CtimeNS
			flags = unix.AT_REMOVEDIR
		} else if actual.Nlink != 1 {
			return ErrRecoveryRequired
		}
		if got != want {
			return ErrRecoveryRequired
		}
		if err = durableNamespace(unlinkKind(flags), "payload:"+name, func() error { return unix.Unlinkat(dir, leaf, flags) }); err != nil {
			return err
		}
		if err = durableSyncDir(dir, "payload-dir:"+name); err != nil {
			return err
		}
		if hook != nil {
			if err = hook("after_unlink_" + shard.Kind + "_" + shard.ID + "_" + name); err != nil {
				return err
			}
		}
	}
	return durableSyncDir(parent, "cleanup-parent")
}
