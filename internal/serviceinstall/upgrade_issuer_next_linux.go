package serviceinstall

import (
	"context"
	"reflect"
	"time"
)

// checkLockedNext is a read-only rehearsal. The operator supplies a protected
// DATA path independently of the proposal. The lock ends with this review,
// so a successful result cannot be reused as authorization for a later write.
func (w upgradeIssuerWitness) checkLockedNext(ctx context.Context, path string, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, next upgradeProposal, reviewed string, observe func(context.Context) (upgradeGenesisObservation, error)) error {
	if upgradeReviewExpired(ctx) || observe == nil || next.Clock == nil || len(next.Observation) > 128<<10 || len(next.Plan) > maxJSON {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var plan upgradeJournalPlan
	var evidence upgradePlanEvidence
	if !canonicalUpgradeRecord(next.Plan, &plan) || hash([]byte(next.Plan)) != reviewed || decode([]byte(next.Observation), &evidence) != nil || evidence.Host.DataDir != path {
		return ErrRecoveryRequired
	}
	data, err := lockData(path)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer data.Close()
	root, err := lockedUpgradeDataStamp(data)
	if err != nil || root.Dev != evidence.Host.DataDevice || root.Ino != evidence.Host.DataInode {
		return ErrRecoveryRequired
	}
	before, err := scanUpgradeJournal(data, nil)
	if err != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	// Include elapsed time through the final walk without making another
	// callback after comparing the journal. Start before sampling so the
	// duration conservatively includes any delay inside the clock.
	clock := next.Clock
	var sampled, wall time.Time
	next.Clock = func() time.Time {
		sampled = time.Now()
		now := clock().Round(0)
		if now.Before(wall) {
			return time.Time{}
		}
		wall = now
		return wall
	}
	// A historical observation can be internally consistent but stale.
	// Recheck the running helper and enrolled node between both pairs of
	// challenges. Consume buffers before the next callback can reuse them.
	scan := func(snapshot upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		used, err := upgradeJournalScanner(data)(snapshot, verify)
		if err != nil || upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		start := next.Clock()
		if start.IsZero() || upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		o, err := observe(ctx)
		at := o.Host.ObservedAt.Round(0)
		if err != nil || upgradeReviewExpired(ctx) || at.Before(start) || at.Before(evidence.Host.ObservedAt) ||
			o.NodeID != s.NodeID || o.RuntimeTrustSHA256 != hash(evidence.RuntimeTrust) ||
			!o.CertificateExpires.Equal(evidence.CertificateExpires) || !o.Helper.Valid() ||
			o.Helper.SHA256 != plan.Binding.GenerationSHA256 || o.Host.DataDevice != root.Dev || o.Host.DataInode != root.Ino ||
			checkUpgradeHost(evidence.Installed, o.Host, o.Helper.Generation, o.CertificateExpires, at) != nil {
			return nil, ErrRecoveryRequired
		}
		if end := next.Clock(); end.Before(at) || upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		return used, nil
	}
	if _, err = w.verifyNext(ctx, s, scan, prior, rows, next, reviewed); err != nil {
		return ErrRecoveryRequired
	}
	// The issuer, journal and clock callbacks span more than the scanner's
	// own double read. Compare identities as well as file contents.
	after, err := scanUpgradeJournal(data, nil)
	final, statErr := lockedUpgradeDataStamp(data)
	if err != nil || statErr != nil || root != final || !reflect.DeepEqual(before, after) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	finish := wall.Add(time.Since(sampled))
	if !finish.Before(plan.Authorization.Payload.ExpiresAt) || evidence.CertificateExpires.Before(finish.Add(30*time.Minute)) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}
