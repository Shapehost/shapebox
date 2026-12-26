package serviceinstall

import (
	"context"
	"encoding/json"
	"os"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

type nodeHealthAttempt struct {
	nodeHealthBaseline
	beforeSequence int64
	origin         upgradeStartOrigin
}

// Called with the node still stopped and the approved plan already pinned.
// Hold DATA and exclude unit changes other than the planned start until
// the final observation returns. A baseline is local to this attempt.
func startHealthPins(ctx context.Context, data *os.File, proof upgradeHistoricalProof, plan upgradeJournalPlan, nodeConfig, nodeCA []byte, certificate [32]byte) (upgradeStartPins, error) {
	installed := proof.Installed
	var cfg nodeclient.Config
	if upgradeReviewExpired(ctx) || data == nil || data.Name() != proof.Host.DataDir || len(nodeConfig) > maxJSON || hash(nodeConfig) != installed.NodeConfig.SHA256 ||
		decode(nodeConfig, &cfg) != nil || cfg.ExpectedNodeID != proof.NodeID ||
		installed.Config.Installer.DataDir != data.Name() || cfg.ServerCAFile != installed.ServerCA.Path || cfg.NodeCAFile != installed.NodeCA.Path ||
		installed.Digest != plan.Binding.FromPlanSHA256 || ValidatePlan(installed) != nil {
		return upgradeStartPins{}, ErrRecoveryRequired
	}
	root, err := lockedUpgradeDataStamp(data)
	if err != nil || root.Dev != proof.Host.DataDevice || root.Ino != proof.Host.DataInode ||
		root.Dev != installed.Snapshot.DataDevice || root.Ino != installed.Snapshot.DataInode {
		return upgradeStartPins{}, ErrRecoveryRequired
	}
	auth, err := json.Marshal(plan.Authorization)
	if err != nil || plan.Version != 1 || hash(auth) != plan.Binding.AuthorizationSHA256 || plan.Authorization.Payload.NodeID != proof.NodeID {
		return upgradeStartPins{}, ErrRecoveryRequired
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return upgradeStartPins{}, ErrRecoveryRequired
	}
	pins := upgradeStartPins{node: proof.NodeID, serverURL: cfg.ServerURL, serverCAHash: installed.ServerCA.SHA256, nodeCAHash: installed.NodeCA.SHA256, nodeCA: nodeCA, certificate: certificate, expires: proof.CertificateExpires,
		pending: upgradegrant.Pending{Authorization: plan.Binding.AuthorizationSHA256, Plan: hash(raw)}}
	return pins, nil
}

func captureNodeHealth(ctx context.Context, data *os.File, proof upgradeHistoricalProof, plan upgradeJournalPlan, nodeConfig, nodeCA []byte, certificate [32]byte, lock *upgradeAgentLock) (nodeHealthAttempt, error) {
	pins, err := startHealthPins(ctx, data, proof, plan, nodeConfig, nodeCA, certificate)
	if err != nil {
		return nodeHealthAttempt{}, ErrRecoveryRequired
	}
	return captureLockedUpgradeStart(ctx, data, pins, lock, func(step context.Context) (nodeHealthBaseline, error) {
		boot, err := smallText("/proc/sys/kernel/random/boot_id")
		if err != nil || boot != proof.Generation.BootID {
			return nodeHealthBaseline{}, ErrRecoveryRequired
		}
		return (nodeHealthReader{readNodeHealthJournal, nodeHealthUsec}).capture(step, boot, pins.pending.Plan)
	})
}

// The local acknowledgement corroborates the observed invocation. It does
// not authorize node_verified or replace independent control-plane evidence.
func (a nodeHealthAttempt) reviewRunningNode(ctx context.Context, data *os.File, expected upgradegrant.HeartbeatAck, proof upgradeHistoricalProof, plan upgradeJournalPlan, target upgradeJournalStamp) (string, error) {
	return a.reviewAcknowledged(ctx, data, expected, proof, plan, target, nodeHealthReader{readNodeHealthJournal, nodeHealthUsec}, runningReportReview{observeRunningUpgrade, runningHelperGeneration})
}

func (a nodeHealthAttempt) reviewAcknowledged(ctx context.Context, data *os.File, expected upgradegrant.HeartbeatAck, proof upgradeHistoricalProof, plan upgradeJournalPlan, target upgradeJournalStamp, reader nodeHealthReader, live runningReportReview) (string, error) {
	if upgradeReviewExpired(ctx) || reader.clock == nil || live.observe == nil || !expected.Valid() || expected.Sequence-1 != a.beforeSequence || expected.Node != proof.NodeID || expected.Pending.Plan != a.plan || expected.Pending.Authorization != plan.Binding.AuthorizationSHA256 {
		return "", ErrRecoveryRequired
	}
	// Keep a single high-water mark across the nested process and journal
	// samples, including the final clock read after directory sync.
	clock, last := reader.clock, a.from
	reader.clock = func() (uint64, error) {
		now, err := clock()
		if err != nil || now < last {
			return 0, ErrRecoveryRequired
		}
		last = now
		return now, nil
	}
	start, err := reader.clock()
	if err != nil || a.remaining(start) == 0 {
		return "", ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, a.remaining(start))
	defer cancel()
	observe := live.observe
	live.observe = func(step context.Context, p Plan, id string) (runningUpgradeUnits, error) {
		units, err := observe(step, p, id)
		if err != nil || units.node.invocation != expected.Invocation {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		return units, nil
	}
	err = verifyNodeHealthAck(ctx, data, expected, a.origin, (*os.File).Sync, func(step context.Context) error {
		generation, err := a.review(step, proof, plan, target, reader, live)
		if err != nil || generation != expected.Generation {
			return ErrRecoveryRequired
		}
		return nil
	})
	if err != nil {
		return "", ErrRecoveryRequired
	}
	end, err := reader.clock()
	if err != nil || end < start || a.remaining(end) == 0 || upgradeReviewExpired(ctx) {
		return "", ErrRecoveryRequired
	}
	return expected.Generation, nil
}

func (b nodeHealthBaseline) review(ctx context.Context, proof upgradeHistoricalProof, plan upgradeJournalPlan, target upgradeJournalStamp, reader nodeHealthReader, live runningReportReview) (string, error) {
	return b.reviewWindow(ctx, proof, plan, reader, reader.check, func(step context.Context, inspect func(runningUpgradeUnits) error) (string, error) {
		return live.compareDuring(step, proof, plan, target, inspect)
	})
}

func (b nodeHealthBaseline) reviewWindow(ctx context.Context, proof upgradeHistoricalProof, plan upgradeJournalPlan, reader nodeHealthReader, check func(context.Context, nodeHealthBaseline, nodeJournalWindow) (uint64, error), compare func(context.Context, func(runningUpgradeUnits) error) (string, error)) (string, error) {
	raw, err := json.Marshal(plan)
	if err != nil || check == nil || compare == nil || upgradeReviewExpired(ctx) || reader.clock == nil || reader.read == nil || hash(raw) != b.plan || proof.Generation.BootID != b.bootID || !validHash(b.digest) || !validNodeJournalCursor(b.cursor) {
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
	generation, err := compare(ctx, func(o runningUpgradeUnits) error {
		now, err := reader.clock()
		if err != nil || now < start || o.node.changed > start {
			return ErrRecoveryRequired
		}
		window := nodeJournalWindow{bootID: o.bootID, invocation: o.node.invocation, cursor: b.cursor, pid: o.node.MainPID, from: b.from, started: o.node.started, until: now}
		checked, err = check(ctx, b, window)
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
