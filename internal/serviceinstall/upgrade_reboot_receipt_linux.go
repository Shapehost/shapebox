package serviceinstall

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func (r *rebootReview) restart(ctx context.Context) ([]byte, string) {
	in := rebootStartInput{Proof: r.proof, Plan: r.plan, BootID: r.order.BootID, Source: r.checkpoint.Files.Source[1],
		Preflight: r.forms.files[1][configRoot+"/preflight.json"].body,
		Cgroups:   r.dirs.root, Fleet: r.fleet, Refs: r.refs, Stopped: r.stopped, Check: r.held}
	if r.idle(ctx) != nil || r.unchanged(ctx) != nil || r.drained(ctx) != nil {
		return nil, "reboot-start-guard"
	}
	helper, err := startRebootHelper(ctx, &in)
	if err != nil {
		return nil, in.Why
	}
	c := r.checkpoint
	fresh := func(id string) bool {
		return upgradegrant.ValidServiceInvocation(id) && id != c.PreviousHelper && id != c.PreviousNode
	}
	if !fresh(helper.invocation) {
		return nil, "reboot-helper-invocation"
	}
	before := func(step context.Context, h *rebootHelper) error {
		if h != helper || r.unchanged(step) != nil || r.drained(step) != nil ||
			r.held(step) != nil || r.agent.held == nil || r.agent.close() != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	generation := helper.generation.Generation.SHA256()
	var health rebootHealth
	var accepted rebootHealthRow
	awaitStartup := func(step context.Context, invocation string, check func(context.Context) error) error {
		if !fresh(invocation) || invocation == helper.invocation || r.agent.held != nil {
			return ErrRecoveryRequired
		}
		r.pins.Generation, r.pins.BootID, r.pins.NodeInvocation, r.pins.RecoveredAt = generation, r.order.BootID, invocation, r.recovered
		observed, err := waitRebootHealth(step, r.pins, c.Baseline, check, func(sample context.Context) (rebootHealthRow, error) {
			row, err := r.read(sample)
			accepted = row
			return row, err
		})
		if err != nil {
			return ErrRecoveryRequired
		}
		health = observed
		return nil
	}
	units, err := startRebootNode(ctx, helper, before, awaitStartup)
	if err != nil {
		return nil, helper.Why
	}
	if !fresh(units.node.invocation) {
		return nil, "reboot-node-fresh-invocation"
	}
	if units.helper.invocation != helper.invocation || units.node.invocation == helper.invocation {
		return nil, "reboot-node-paired-invocation"
	}
	if r.agent.held != nil {
		return nil, "reboot-node-exclusion"
	}
	check := func(step context.Context) error {
		if r.held(step) != nil || helper.reobserve(step, units) != nil || r.held(step) != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	if health.Generation != generation || health.NodeInvocation != units.node.invocation || health.Sequence != c.Baseline.Sequence+1 ||
		health.Epoch != c.Baseline.Epoch+1 || health.HeartbeatAt.Before(r.intent) || health.AcceptedAt.Before(health.HeartbeatAt) ||
		health.CheckedAt.Before(health.AcceptedAt) {
		return nil, "reboot-qualification"
	}
	if check(ctx) != nil || r.unchanged(ctx) != nil || !r.releases(ctx, true) || check(ctx) != nil {
		return nil, "reboot-qualified-readback"
	}
	raw, ok := r.buildReceipt(health, units, time.Now().UTC())
	if !ok {
		return nil, "reboot-receipt-evidence"
	}
	return r.publish(ctx, raw, check, accepted)
}

func (r *rebootReview) buildReceipt(health rebootHealth, units runningUpgradeUnits, at time.Time) ([]byte, bool) {
	if !r.order.valid() || len(r.journal.attempts) != 1 || at.Before(health.CheckedAt) || !at.Before(r.proof.CertificateExpires) ||
		!r.pins.fresh() || units.bootID != r.order.BootID || !units.helper.validInvocation() || !units.node.validInvocation() ||
		units.node.invocation != health.NodeInvocation || units.cgroupInode == 0 || health.Generation != r.pins.Generation {
		return nil, false
	}
	records := r.journal.records[r.journal.attempts[0]]
	if len(records) != 9 || records["rollback_intent.json"] == "" || hash([]byte(records["swapped.json"])) != r.checkpoint.Stop.LastStage {
		return nil, false
	}
	e := upgradeCompletionEvidence{proof: r.proof, pins: upgradeHistoryPins{manifestSHA256: r.sourceManifest}, initial: r.initial,
		target: r.checkpoint.Files.Target[1], forms: r.forms, generation: health.Generation, observed: at, times: append(slices.Clone(r.checkpoint.Times[:]), r.intent)}
	evidence, err := e.replacementEvidence(records, r.plan.Binding, true)
	if err != nil {
		return nil, false
	}
	b := upgradegrant.ReplayBinding{FromReceiptSHA256: r.proof.HeadReceiptSHA256, PlanSHA256: r.order.Plan, AuthorizationSHA256: r.plan.Binding.AuthorizationSHA256}
	base := upgradegrant.UnverifiedReceipt{Binding: b, Stages: append(upgradegrant.CompletedStages()[:7], "rollback_intent"),
		LastStageSHA256: hash([]byte(records["rollback_intent.json"])), Outcome: "rolled_back", Evidence: *evidence}
	receipt := upgradegrant.RebootRollbackReceipt{
		RollbackReceipt: upgradegrant.RollbackReceipt{UnverifiedReceipt: base, RestoredCgroupInode: units.cgroupInode, VerifiedAt: at},
		RebootVersion:   1, PreviousBootID: r.order.PreviousBootID, BootID: r.order.BootID, CheckpointSHA256: r.order.Checkpoint, DecisionSHA256: r.order.Decision,
		HelperInvocation: units.helper.invocation, NodeInvocation: units.node.invocation, HeartbeatSequence: health.Sequence,
		QualificationSHA256: health.QualificationSHA256, RecoveredAt: r.recovered}
	raw, err := json.Marshal(receipt)
	parsed, ok := upgradegrant.ParseRebootRollbackReceipt(raw)
	return raw, err == nil && ok && reflect.DeepEqual(parsed, receipt)
}

// A live observer alone cannot prove that the node stayed cordoned and
// drained. Require a later database snapshot of the same accepted startup
// on each side of the append. Do not retry a refused or missing sample.
func (r *rebootReview) confirmAcceptance(ctx context.Context, accepted *rebootHealthRow) error {
	if upgradeReviewExpired(ctx) || accepted == nil || r.read == nil {
		return ErrRecoveryRequired
	}
	fresh, err := r.read(ctx)
	if err != nil || upgradeReviewExpired(ctx) || !fresh.at.After(accepted.at) {
		return ErrRecoveryRequired
	}
	done, err := fresh.check(r.pins, r.checkpoint.Baseline, accepted)
	want := *accepted
	want.at = fresh.at
	if err != nil || !done || !reflect.DeepEqual(fresh, want) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	*accepted = fresh
	return nil
}

func (r *rebootReview) publish(ctx context.Context, raw []byte, check func(context.Context) error, accepted rebootHealthRow) ([]byte, string) {
	data, dir := r.roots.data, r.journal.attempts[0]
	expected, err := scanUpgradeRecords(data)
	if err != nil || !reflect.DeepEqual(expected, r.journal) || check(ctx) != nil {
		return nil, "reboot-receipt-guard"
	}
	if r.confirmAcceptance(ctx, &accepted) != nil {
		return nil, "reboot-receipt-before"
	}
	written, marker, err := appendClosedRecord(ctx, r.stage, expected, dir, "receipt.json", raw, true, nil, check, (*os.File).Sync)
	if err != nil || marker != nil || written != expected || !recoveryJournalExtends(data.Name(), r.journal, written) || check(ctx) != nil {
		return nil, "reboot-receipt-append"
	}
	actual, err := scanUpgradeJournal(data, nil)
	if err != nil || actual.stamps[r.stage.dir.Name()].Ino != r.stage.inode {
		return nil, "reboot-receipt-scan"
	}
	agent := actual.stamps[data.Name()+"/service-agent"]
	saved := actual.records[dir]["receipt.json"]
	parsed, ok := upgradegrant.ParseRebootRollbackReceipt([]byte(saved))
	if !ok || saved != string(raw) || parsed.Binding.PlanSHA256 != r.order.Plan || parsed.DecisionSHA256 != r.order.Decision ||
		agent.Ino != r.checkpoint.Agent.Ino || agent.Dev != r.checkpoint.Agent.Dev ||
		!sameRecoveryJournal(actual, expected, data.Name(), agent) || check(ctx) != nil {
		return nil, "reboot-receipt-readback"
	}
	if r.confirmAcceptance(ctx, &accepted) != nil || check(ctx) != nil {
		return nil, "reboot-receipt-after"
	}
	return raw, ""
}
