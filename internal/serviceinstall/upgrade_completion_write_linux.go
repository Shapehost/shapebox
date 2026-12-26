package serviceinstall

import (
	"context"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The apply owner supplies authenticated history, protected original files
// and actual stage observations through helper_quiescent. Never infer
// a missing observation from a journal file's timestamps.
type upgradeCompletionInput struct {
	stageClock upgradeStageClock
	support    envelopeSupport
	target     upgradeJournalStamp
	stage      *terminalStage
	pins       upgradeHistoryPins
	settled    upgradeReplayHistory
	reviewed   string
	initial    upgradeInitialInstall
	backups    *os.File
	prior      []time.Time
	forms      upgradeFormScan
}

func (in upgradeCompletionInput) valid(proof upgradeHistoricalProof) bool {
	return len(in.prior) == len(upgradegrant.CompletedStages())-9 && in.validObservations(proof)
}

func (in upgradeCompletionInput) validObservations(proof upgradeHistoricalProof) bool {
	if in.backups == nil || len(in.prior) == 0 || !in.prior[0].Equal(proof.IntentTime) || !in.pins.matches(proof.upgradePlanEvidence) {
		return false
	}
	for i, at := range in.prior {
		if at.IsZero() || at.Location() != time.UTC || i > 0 && at.Before(in.prior[i-1]) {
			return false
		}
	}
	_, _, ok := in.pins.target(proof.upgradePlanEvidence, in.initial)
	return ok && validHash(in.pins.manifestSHA256) && !in.prior[len(in.prior)-1].After(time.Now())
}

// The installer has already released qualification. Directory timestamps
// can advance, but the original marker, acknowledgement and service
// identities must survive both durable appends.
func (r *nodeStartRecord) complete(ctx context.Context, e upgradeCompletionEvidence, p upgradegrant.Publication, check func(context.Context) error, syncFile func(*os.File) error) (upgradegrant.Terminal, error) {
	var zero upgradegrant.Terminal
	if r == nil || r.verified == nil || r.completed != nil || r.receipt != nil || r.verify(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	fail := func() (upgradegrant.Terminal, error) { r.failed = true; return zero, ErrRecoveryRequired }
	if check == nil || syncFile == nil || !p.Valid() || p.Ack.Node != e.proof.NodeID || p.Ack.Generation != e.generation {
		return fail()
	}
	held, err := openNodeHealthFiles(r.data, p.Ack)
	if err != nil {
		return fail()
	}
	defer held.close()
	st := held.ack.fileStamp
	if st.Dev != p.Device || st.Ino != p.Inode || int64(st.Changed.Sec) != p.ChangedSec || int64(st.Changed.Nsec) != p.ChangedNsec || st.Size != p.Size {
		return fail()
	}
	valid := func() bool {
		if upgradeReviewExpired(ctx) || check(ctx) != nil || r.verify(ctx) != nil {
			return false
		}
		current, err := openNodeHealthFiles(r.data, p.Ack)
		if err != nil {
			return false
		}
		defer current.close()
		return current.ack.fileStamp == st && current.marker.fileStamp == r.marker.fileStamp && !upgradeReviewExpired(ctx)
	}
	completed, receipt, err := e.build(r.journal.records[r.attempt])
	if err != nil || int64(len(completed)+len(receipt)) > r.journal.remaining || !valid() {
		return fail()
	}
	if r.appendRecord(ctx, "completed.json", completed, &r.completed, syncFile) != nil || !valid() {
		return fail()
	}
	if r.appendRecord(ctx, "receipt.json", receipt, &r.receipt, syncFile) != nil || !valid() {
		return fail()
	}
	r.publication = p
	r.terminal = upgradegrant.Terminal{Authorization: p.Ack.Pending.Authorization, Plan: p.Ack.Pending.Plan, Receipt: hash(receipt), Outcome: "completed"}
	return r.terminal, nil
}

// Retain the same service identities and file observations after release.
// The returned digest identifies local bytes only, never CP settlement.
func (in upgradeCompletionInput) finish(ctx context.Context, r *nodeStartRecord, roots *upgradeServiceRoots, w upgradeStartWindow, proof upgradeHistoricalProof, plan upgradeJournalPlan, target upgradeJournalStamp, selected runningUpgradeUnits, generation string, p upgradegrant.Publication, times []time.Time) (upgradegrant.Terminal, error) {
	var zero upgradegrant.Terminal
	if upgradeReviewExpired(ctx) || !roots.intact() || selected.node.invocation != p.Ack.Invocation || generation != p.Ack.Generation {
		return zero, ErrRecoveryRequired
	}
	files := upgradeFormFiles{backups: in.backups, units: roots.units.pin, config: roots.config.pin, forwarding: proof.Installed.Forwarding != nil}
	first := in.forms
	check := func(step context.Context) error {
		if !roots.intact() || w.exclusive(step) != nil {
			return ErrRecoveryRequired
		}
		got, err := w.live.compareDuring(step, proof, plan, target, func(sample runningUpgradeUnits) error {
			if sample != selected {
				return ErrRecoveryRequired
			}
			_, _, err := files.confirm(step, first)
			return err
		})
		if err != nil || got != generation || w.exclusive(step) != nil || !roots.intact() {
			return ErrRecoveryRequired
		}
		return nil
	}
	now := time.Now().UTC()
	evidence := upgradeCompletionEvidence{proof: proof, pins: in.pins, initial: in.initial, target: target, forms: first, generation: generation, times: append(times, now), observed: now}
	terminal, err := r.complete(ctx, evidence, p, check, (*os.File).Sync)
	if err != nil || r.publishTerminal(ctx, in.stage, p, terminal, check, (*os.File).Sync) != nil {
		return zero, ErrRecoveryRequired
	}
	return terminal, nil
}
