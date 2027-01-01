//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"context"
	"maps"
	"os"
	"reflect"
	"slices"
	"time"
)

// The live stack reader deliberately accepts a different pair of rollback
// boundaries. This crash-only reader requires the exact seven forward records
// and the one durable rollback intent. It remains usable during controlled
// startup with a selector, until the terminal receipt changes the journal.
func (r *ins01CrashRestore) tail(ctx context.Context) (upgradeInterruptedTail, error) {
	var zero upgradeInterruptedTail
	if r == nil || r.roots == nil || r.roots.data == nil || r.in.stage == nil || r.in.stage.data != r.roots.data ||
		len(r.in.prior) != 7 || r.restored == nil || r.restored.journal == nil || r.held == nil ||
		upgradeReviewExpired(ctx) || r.held(ctx) != nil || !r.in.stage.intact() {
		return zero, ErrRecoveryRequired
	}
	expected := r.restored.journal
	if len(expected.attempts) != 1 || len(expected.records) != 1 {
		return zero, ErrRecoveryRequired
	}
	dir := expected.attempts[0]
	records := expected.records[dir]
	if !r.in.matchesSettledPlan(r.proof, dir) || len(records) != 9 || records["swapped.json"] == "" ||
		activeRollbackPredecessor(r.proof, 7) != "swapped" {
		return zero, ErrRecoveryRequired
	}
	name, _, err := checkStartPrefix(r.roots.data, expected, r.proof, r.plan, 7, true)
	if err != nil || name != dir {
		return zero, ErrRecoveryRequired
	}
	full, err := scanUpgradeJournal(r.roots.data, nil)
	if err != nil || full.stamps[r.in.stage.dir.Name()].Ino != r.in.stage.inode {
		return zero, ErrRecoveryRequired
	}
	delete(full.stamps, r.roots.data.Name()+"/service-agent")
	delete(full.stamps, r.in.stage.dir.Name())
	if !reflect.DeepEqual(full, expected) {
		return zero, ErrRecoveryRequired
	}
	tail := upgradeInterruptedTail{NodeID: r.proof.NodeID, Reviewed: r.in.reviewed, Directory: dir, Proof: r.proof,
		Records: maps.Clone(records), Exhaustive: true, Reopen: upgradeMarkerAbsent, Pending: upgradeMarkerAbsent}
	if checkUpgradeRollbackIntent(r.in.settled, tail) != nil || r.held(ctx) != nil || !r.in.stage.intact() || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return tail, nil
}

// The supervisor owns this single branch after an independent decision.
// Never accept mixed forms here, resume a partial restore, or resurrect the
// failed launch clock. The only journal write in this branch is the intent.
func (r *ins01CrashRestore) restoreFiles(ctx context.Context, c *swappedComparison, stopped func(context.Context) error, manager upgradeSwapReload) error {
	if r == nil || c == nil || r.held == nil || r.stable != nil || stopped == nil || r.roots == nil ||
		r.restored != nil || r.in.stage == nil || r.in.stage.data != r.roots.data || !r.in.stage.intact() ||
		r.files.backups == nil || r.files.backups != r.in.backups || r.files.units != r.roots.units.pin || r.files.config != r.roots.config.pin ||
		c.journal == nil || len(c.journal.attempts) != 1 || !slices.Equal(r.in.prior, c.stageTimes[:]) ||
		!r.in.validObservations(r.proof) || !r.source.matches(r.in.pins, r.proof, r.plan) ||
		activeRollbackPredecessor(r.proof, 7) != "swapped" || upgradeReviewExpired(ctx) || stopped(ctx) != nil {
		return ErrRecoveryRequired
	}
	data, dir := r.roots.data, c.journal.attempts[0]
	records := c.journal.records[dir]
	if !r.in.matchesSettledPlan(r.proof, dir) || len(records) != 8 || records["swapped.json"] == "" ||
		hash([]byte(records["swapped.json"])) != c.lastStage || !c.matchesFiles(ctx, data, r.in.reviewed, c.journal) {
		return ErrRecoveryRequired
	}
	before, err := r.files.scan(ctx)
	if err != nil {
		return ErrRecoveryRequired
	}
	swapped, review, err := r.files.rollbackSwapReview(ctx, before, r.proof, records, r.in.initial)
	if err != nil || !reflect.DeepEqual(swapped, before) {
		return ErrRecoveryRequired
	}
	// recordRollbackIntent independently checks its evolving expected journal
	// on each side of the exclusive append, file sync and directory sync.
	guard := func(step context.Context) error {
		if stopped(step) != nil || !c.matchesFiles(step, data, r.in.reviewed, c.journal) || review(step) != nil ||
			r.held(step) != nil || !r.in.stage.intact() || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if guard(ctx) != nil {
		return ErrRecoveryRequired
	}
	advanced, err := recordRollbackIntent(ctx, r.in.stage, c.journal, r.proof, r.plan, guard, (*os.File).Sync)
	if err != nil {
		return ErrRecoveryRequired
	}
	// Only the parent's fresh observation of the synced eight-link chain
	// supplies this timestamp. Never infer it from file metadata or a caller.
	r.restored = &restoredSwap{journal: advanced}
	at, err := sampleStageTime(ctx, func(step context.Context, name string) (time.Time, error) {
		tail, err := r.tail(step)
		if err != nil || name != "rollback_intent" || tail.Directory != dir || tail.Records["swapped.json"] != records["swapped.json"] {
			return time.Time{}, ErrRecoveryRequired
		}
		return time.Now().UTC(), nil
	}, "rollback_intent", c.lastTime, guard)
	if err != nil {
		return ErrRecoveryRequired
	}
	r.restored.intentAt = at
	prefix := func(step context.Context) error {
		if stopped(step) != nil || !r.in.stage.intact() {
			return ErrRecoveryRequired
		}
		current, err := scanUpgradeRecords(data)
		if err != nil || !reflect.DeepEqual(current, advanced) || r.held(step) != nil || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if prefix(ctx) != nil || review(ctx) != nil {
		return ErrRecoveryRequired
	}
	// The production replacement routine checks every intermediate form,
	// verifies the staged bytes and syncs each file and both directories.
	restored, err := restoreUpgradeFiles(ctx, r.roots, r.files, swapped, r.in.reviewed, prefix, (*os.File).Sync)
	if err != nil || !maps.Equal(restored.files[1], swapped.files[0]) || !maps.Equal(restored.stamps[0], swapped.stamps[0]) ||
		restored.dirs[0] != swapped.dirs[0] || prefix(ctx) != nil {
		return ErrRecoveryRequired
	}
	r.restored.forms = restored
	owned := r.held
	r.held = func(step context.Context) error {
		if owned(step) != nil {
			return ErrRecoveryRequired
		}
		if _, _, err := r.files.confirm(step, restored); err != nil || owned(step) != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	r.stable = func(step context.Context) error {
		if stopped(step) != nil || at.After(time.Now()) {
			return ErrRecoveryRequired
		}
		_, err := r.tail(step)
		return err
	}
	// No failure publisher is supplied. An uncertain manager reply leaves
	// the occupied intent and intact backups for explicit operator review.
	if r.stable(ctx) != nil || manager.run(ctx, r.proof.Installed, r.stopped.units, r.stable) != nil || r.stable(ctx) != nil {
		return ErrRecoveryRequired
	}
	return nil
}
