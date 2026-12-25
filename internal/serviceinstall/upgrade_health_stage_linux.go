package serviceinstall

import (
	"context"
	"encoding/json"
)

// Called with the node still stopped and the approved plan already pinned.
// Hold DATA and exclude unit changes other than the planned start until
// the final observation returns. A baseline is local to this attempt.
func captureNodeHealth(ctx context.Context, planSHA256 string) (nodeHealthBaseline, error) {
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nodeHealthBaseline{}, ErrRecoveryRequired
	}
	return (nodeHealthReader{readNodeHealthJournal, nodeHealthUsec}).capture(ctx, boot, planSHA256)
}

// This comparison covers the journal and observed processes only. It
// cannot replace the first accepted heartbeat or authorize node_verified.
func (b nodeHealthBaseline) reviewRunningNode(ctx context.Context, proof upgradeHistoricalProof, plan upgradeJournalPlan, target upgradeJournalStamp) (string, error) {
	return b.review(ctx, proof, plan, target, nodeHealthReader{readNodeHealthJournal, nodeHealthUsec}, runningReportReview{observeRunningUpgrade, runningHelperGeneration})
}

func (b nodeHealthBaseline) review(ctx context.Context, proof upgradeHistoricalProof, plan upgradeJournalPlan, target upgradeJournalStamp, reader nodeHealthReader, live runningReportReview) (string, error) {
	raw, err := json.Marshal(plan)
	if err != nil || upgradeReviewExpired(ctx) || reader.clock == nil || reader.read == nil || hash(raw) != b.plan || proof.Generation.BootID != b.bootID || !validHash(b.digest) || !validNodeJournalCursor(b.cursor) {
		return "", ErrRecoveryRequired
	}
	start, err := reader.clock()
	remaining := b.remaining(start)
	if err != nil || remaining == 0 {
		return "", ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	var checked uint64
	generation, err := live.compareDuring(ctx, proof, plan, target, func(o runningUpgradeUnits) error {
		now, err := reader.clock()
		if err != nil || now < start || o.node.changed > start {
			return ErrRecoveryRequired
		}
		window := nodeJournalWindow{bootID: o.bootID, invocation: o.node.invocation, cursor: b.cursor, pid: o.node.MainPID, from: b.from, started: o.node.started, until: now}
		checked, err = reader.check(ctx, b, window)
		return err
	})
	if err != nil || checked == 0 {
		return "", ErrRecoveryRequired
	}
	end, err := reader.clock()
	if err != nil || end < checked || b.remaining(end) == 0 || upgradeReviewExpired(ctx) {
		return "", ErrRecoveryRequired
	}
	return generation, nil
}
