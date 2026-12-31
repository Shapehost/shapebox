package serviceinstall

import (
	"context"
	"os"
)

// Provision both digests independently of the failed installation. The
// receipt identifies exact failure bytes, never a report to acknowledge.
type occupiedUnverified struct {
	units, config     *os.File
	manifest, receipt string
}

func (u occupiedUnverified) valid() bool {
	return u.units != nil && u.config != nil && len(u.manifest) == 64 && validHash(u.manifest) &&
		len(u.receipt) == 64 && validHash(u.receipt)
}

// A match only establishes local evidence of a failed forward attempt.
// Admission is uncertain. Keep the pending marker and the occupied slot.
func (r occupiedUpgradeReview) reviewUnverified(ctx context.Context, opt *os.File, w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, observation string, a upgradeIntentArchive, u occupiedUnverified) error {
	_, err := r.inspectOutcome(ctx, opt, w, s, prior, rows, observation, a, nil, nil, &u)
	return err
}

func (u occupiedUnverified) compare(ctx context.Context, data *os.File, roots observationRoots, files upgradeFormFiles, w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, scope upgradeLaunchScope, reservation reservedReview, intact func() bool) error {
	if !u.valid() || roots.units != u.units || roots.config != u.config || files.units != u.units || files.config != u.config ||
		files.backups == nil || reservation.confirm == nil || intact == nil || !intact() {
		return ErrRecoveryRequired
	}
	locked, err := lockUpgradeServiceRoots(data, u.units, u.config, TeardownUnitDir, configRoot)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer locked.close()
	stable := func() bool {
		return intact() && locked.intact() && roots.intact() && rollbackRootMatches(files.backups, files.backups.Name())
	}
	if !stable() {
		return ErrRecoveryRequired
	}
	// The receipt reader authenticates both histories and compares the
	// installed files before this last challenge. It rechecks file identities,
	// forms and journal after the challenge with the service locks held.
	f := retainedReceiptReview{files: files, manifest: u.manifest, digest: u.receipt}
	confirmed := false
	f.confirmUnverified = func(step context.Context) error {
		times := f.receipt.Evidence.StageTimes
		if confirmed || len(times) == 0 || !times[len(times)-1].Before(scope.forward) || !stable() ||
			reservation.confirm(step) != nil || !stable() {
			return ErrRecoveryRequired
		}
		confirmed = true
		return nil
	}
	releases := &interruptedReleases{opt: roots.opt, retained: &f}
	d, _, err := w.reviewInterruption(ctx, data, s, prior, rows, scope.reviewed, reservation.historical, nil, releases, false)
	if err != nil || !confirmed || d != upgradeRetainReopened || !releases.present || f.receipt.Outcome != "node_unverified" || !stable() {
		return ErrRecoveryRequired
	}
	return nil
}
