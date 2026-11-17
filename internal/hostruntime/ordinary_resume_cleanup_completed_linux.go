//go:build linux

package hostruntime

import (
	"context"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

func ordinaryCleanupCompleted(ctx context.Context, p Profile, g checkpointProjection) (out OrdinaryResumeCleanupResult, found bool, err error) {
	return ordinaryCleanupCompletedBound(ctx, p, profileHash(p), g)
}
func ordinaryCleanupCompletedBound(ctx context.Context, p Profile, profile string, g checkpointProjection) (out OrdinaryResumeCleanupResult, found bool, err error) {
	root, err := unix.Open(p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return out, false, err
	}
	defer unix.Close(root)
	dir, err := ordinaryCleanupDirectory(root, false)
	if os.IsNotExist(err) {
		return out, false, nil
	}
	if err != nil {
		return out, false, err
	}
	file := os.NewFile(uintptr(dir), "ordinary-cleanup-history")
	defer file.Close()
	names, err := file.Readdirnames(4097)
	if err != nil && err != io.EOF {
		return out, false, err
	}
	if len(names) > 4096 {
		return out, false, ErrRecoveryRequired
	}
	for _, name := range names {
		if !strings.HasSuffix(name, ".completed.json") {
			continue
		}
		if found {
			return OrdinaryResumeCleanupResult{}, false, ErrRecoveryRequired
		}
		if err = ordinaryCleanupRead(root, name, &out); err != nil {
			return out, false, err
		}
		if !out.ValidFor(out.Command) || name != out.Command.OperationID+".completed.json" {
			return OrdinaryResumeCleanupResult{}, false, ErrRecoveryRequired
		}
		found = true
	}
	if !found {
		return out, false, nil
	}
	c := out.Command
	if err = verifyOrdinaryDisposalHistory(p.Workspace, c.Disposal); err != nil {
		return out, false, err
	}
	chain, err := readOrdinaryCleanupChainBound(ctx, p.Workspace, profile, c, g)
	if err != nil {
		return out, false, err
	}
	plan, shards, err := ordinaryCleanupLoadPlan(root, c)
	if err != nil || ordinaryCleanupHash("agents-cloud/ordinary-cleanup-plan/v1", plan) != out.PlanSHA256 || plan.Amounts != out.Removed {
		return out, false, ErrRecoveryRequired
	}
	if err = ordinaryCleanupPlanChain(p.Workspace, c, chain, plan); err != nil {
		return out, false, err
	}
	if err = ordinaryCleanupJournalInventory(root, c, plan); err != nil {
		return out, false, err
	}
	progress, err := ordinaryCleanupProgressAt(root, c)
	if err != nil || !progress.ExecutionPresent {
		return out, false, ErrRecoveryRequired
	}
	var execution ordinaryCleanupExecutionIntent
	if err = ordinaryCleanupRead(root, ordinaryCleanupExecutionName(c.OperationID, out.Preparation.Repair.Generation), &execution); err != nil || execution.Version != 1 || !execution.Execution.AcceptsResult(out) {
		return out, false, ErrRecoveryRequired
	}
	if err = verifyOrdinaryCleanupAbsent(ctx, root, c, plan, shards); err != nil {
		return out, false, err
	}
	if err = ordinaryCleanupParentInventory(ctx, p.Workspace, c, chain, true); err != nil {
		return out, false, err
	}
	if err = verifyOrdinaryCleanupCollections(ctx, p, c, chain); err != nil {
		return out, false, err
	}
	if err = ordinaryCleanupAbsent(ctx, p, c, chain); err != nil {
		return out, false, err
	}
	return out, true, nil
}

func ordinaryCleanupJournalInventory(root int, c OrdinaryResumeCleanupCommand, plan ordinaryCleanupPlan) error {
	dir, err := ordinaryCleanupDirectory(root, false)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(dir), "ordinary-cleanup-inventory")
	defer file.Close()
	names, err := file.Readdirnames(4097)
	if err != nil && err != io.EOF {
		return err
	}
	if len(names) > 4096 {
		return ErrRecoveryRequired
	}
	allowed := map[string]bool{c.OperationID + ".plan.json": true, c.OperationID + ".completed.json": true}
	for _, ref := range plan.Shards {
		allowed[ordinaryCleanupShardName(c, ref.Kind, ref.ID)] = true
	}
	for gen := 0; gen <= 16; gen++ {
		allowed[ordinaryCleanupExecutionName(c.OperationID, gen)] = true
	}
	for _, name := range names {
		base := name
		if strings.HasPrefix(name, ".publish-") && strings.HasSuffix(name, ".tmp") {
			base = strings.TrimSuffix(strings.TrimPrefix(name, ".publish-"), ".tmp")
		}
		if !allowed[base] {
			return ErrRecoveryRequired
		}
		var st unix.Stat_t
		if unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != 0 || st.Nlink != 1 || st.Size < 0 || st.Size > ordinaryCleanupJournalMaxBytes {
			return ErrRecoveryRequired
		}
	}
	return nil
}
