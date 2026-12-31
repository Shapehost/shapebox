package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"os"
	"reflect"
	"slices"
	"time"
)

// Independent projection of the authenticated administrator and the original
// reviewed request. Keep the key itself out of the installation review.
// These fields must never be populated from the reply or candidate rows.
type upgradeAuthorizationExpectation struct {
	adminID, requestKeySHA256        string
	class, nodeID, installSHA256     string
	generationSHA256, manifestSHA256 string
	policyID                         string
	validitySeconds                  int
}

// Compare one returned class (ii) envelope with the witnessed issuance.
// The signature alone covers neither the request key nor the installation.
// The caller supplies the pinned prefix, active trust, protected clock and
// original exclusive DATA lock, and cancels ctx on any loss of protection.
// Success establishes correspondence only. It cannot rule out a CP void,
// authorize use, update a checkpoint or take ownership of the lock.
func (w upgradeIssuerWitness) compareAuthorizationReceiptLocked(ctx context.Context, data *os.File, s upgradeCurrentSource, prior upgradeIssuerStatement, rows []string, want upgradeAuthorizationExpectation, reply string, clock func() time.Time) error {
	if upgradeReviewExpired(ctx) || data == nil || clock == nil || len(rows) == 0 || len(rows) > 1024 ||
		len(reply) == 0 || len(reply) > maxJSON || s.firstReportSHA256 != "" || !s.boundedPins() || len(w.Key) != ed25519.PublicKeySize ||
		!upgradeID.MatchString(want.adminID) || len(want.requestKeySHA256) != 64 || !validHash(want.requestKeySHA256) || want.requestKeySHA256 == hash(nil) ||
		want.class != "ii" || want.validitySeconds < 1 || want.validitySeconds > 1800 || want.nodeID != s.NodeID || prior.NodeID != s.NodeID ||
		len(s.Initial.Plan) > maxJSON || len(s.Initial.RuntimeTrust) > maxJSON || len(s.Initial.Completion) > maxJSON ||
		prior.Trust != hash([]byte(s.Initial.RuntimeTrust)) || prior.Installation != want.installSHA256 || want.installSHA256 != hash([]byte(s.Initial.Completion)) {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// The first clock callback precedes both issuer challenges.
	w.Key, s, rows = slices.Clone(w.Key), s.clonePins(), slices.Clone(rows)
	p, err := ParsePlan([]byte(s.Initial.Plan))
	root, statErr := lockedUpgradeDataStamp(data)
	if err != nil || statErr != nil || data.Name() != p.Snapshot.DataDir || rootPath(data.Name(), true) != nil || root.Dev != p.Snapshot.DataDevice || root.Ino != p.Snapshot.DataInode {
		return ErrRecoveryRequired
	}
	before, err := scanUpgradeJournal(data, nil)
	if err != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	timer := upgradeReviewClock{clock: clock}
	a, err := verifyUpgradeAuthorization([]byte(reply), []byte(s.Initial.RuntimeTrust), s.NodeID, timer.sample())
	if err != nil || a.Class != want.class || a.GenerationSHA256 != want.generationSHA256 || a.ManifestSHA256 != want.manifestSHA256 ||
		a.PolicyID != want.policyID || a.ExpiresAt.Sub(a.IssuedAt) != time.Duration(want.validitySeconds)*time.Second || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	digest := hash([]byte(reply))
	scan := func(snapshot upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		pins := upgradeJournalPins{snapshot.InstallIntentSHA256, snapshot.InstallReceiptSHA256, snapshot.HeadSHA256}
		used, _, err := replayUpgradeJournal(data, pins, verify, nil, before)
		if _, consumed := used[digest]; err != nil || consumed {
			return nil, ErrRecoveryRequired
		}
		return used, nil
	}
	// The complete history proves a unique actor/key slot in this
	// installation. A matching retry can predate the current issuer tip.
	prefix := upgradeIssuerHead{prior.Count, prior.Head}
	if _, err := w.verify(ctx, s, scan, prefix, rows); err != nil {
		return ErrRecoveryRequired
	}
	found := false
	for _, raw := range rows {
		var row upgradeIssuerEntry
		if upgradeReviewExpired(ctx) || !canonicalUpgradeRecord(raw, &row) {
			return ErrRecoveryRequired
		}
		if row.AdminID == want.adminID && row.RequestKeySHA256 == want.requestKeySHA256 {
			if found || string(row.Authorization) != reply {
				return ErrRecoveryRequired
			}
			found = true
		}
	}
	if !found || timer.sample().IsZero() || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	// Include both witness refreshes and the final clock callback. Do not
	// run another callback after comparing the exact files and lock.
	after, err := scanUpgradeJournal(data, nil)
	final, statErr := lockedUpgradeDataStamp(data)
	if err != nil || statErr != nil || final != root || rootPath(data.Name(), true) != nil || !reflect.DeepEqual(before, after) ||
		!timer.estimate.Add(time.Since(timer.sampled)).Before(a.ExpiresAt) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}
