//go:build linux || darwin

package serviceinstall

import (
	"context"
	"os"

	"golang.org/x/sys/unix"
)

// The observer owns a private directory outside DATA. The independent
// custodian stores only the health digest under this node and plan. Its
// namespace must be separate from the operator confirmation pins.
type rollbackWitnessArchive struct {
	dir        *os.File
	node, plan string
	publish    func(context.Context, string) error
	current    func(context.Context) (string, error)
}

func (a rollbackWitnessArchive) valid() bool {
	return a.dir != nil && a.current != nil && upgradeID.MatchString(a.node) && len(a.plan) == 64 && validHash(a.plan)
}

func (a rollbackWitnessArchive) ready(ctx context.Context) bool {
	if !a.valid() || a.publish == nil || upgradeReviewExpired(ctx) {
		return false
	}
	before, err := retirementOpened(a.dir, true)
	var st unix.Stat_t
	if err != nil || unix.Fstatat(int(a.dir.Fd()), a.plan+".health", &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return false
	}
	after, err := retirementOpened(a.dir, true)
	return err == nil && before == after && !upgradeReviewExpired(ctx)
}

func (a rollbackWitnessArchive) store() rollbackObservationStore {
	return rollbackObservationStore{dir: a.dir, node: a.node, plan: a.plan, syncFile: (*os.File).Sync}
}

// A lost publication reply leaves the exclusive file in place. Never
// reconstruct a missing independent pin from that file after a restart.
func (a rollbackWitnessArchive) retain(ctx context.Context, e rollbackWitnessEvidence) error {
	if !a.ready(ctx) || !e.confirmation.Matches(e.confirmation.Registration, e.window.invocation) {
		return ErrRecoveryRequired
	}
	digest, err := a.store().store(ctx, e)
	if err != nil || upgradeReviewExpired(ctx) || a.publish(ctx, digest) != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	reopened, err := a.load(ctx)
	if err != nil || reopened != e {
		return ErrRecoveryRequired
	}
	return nil
}

// Historical replay can outlive the enrollment certificate. The live
// observer enforces its own deadline before and after retention.
func (a rollbackWitnessArchive) load(ctx context.Context) (rollbackWitnessEvidence, error) {
	var zero rollbackWitnessEvidence
	if !a.valid() || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	before, err := retirementOpened(a.dir, true)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	pin, err := a.current(ctx)
	if err != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	e, stamp, err := a.store().read(ctx, pin, true)
	if err != nil || !e.confirmation.Matches(e.confirmation.Registration, e.window.invocation) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	again, err := a.current(ctx)
	if err != nil || again != pin || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	file, err := privateEntryNamed(a.dir, a.plan+".health", false, rollbackObservationLimit)
	after, statErr := retirementOpened(a.dir, true)
	if err != nil || statErr != nil || file != stamp || before != after || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return e, nil
}
