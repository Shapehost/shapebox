package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"reflect"
)

type upgradeDeliveryReview struct {
	report   upgradeReport
	snapshot *upgradeJournalSnapshot
}

// compareFirstReportLocked composes the offline reader and journal responder
// under the same retained installation lock. Both have independently supplied
// pins. Neither side may select a planning response for first delivery.
func (w upgradeIssuerWitness) compareFirstReportLocked(ctx context.Context, data *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reporter string, capability []byte, responder upgradeCurrentResponder) error {
	_, err := w.reviewFirstReportIssuerLocked(ctx, data, s, prior, rows, reporter, capability, responder)
	return err
}

// Release no evidence until the final journal, marker and lock comparisons
// have all succeeded. The result alone cannot authorize settlement.
func (w upgradeIssuerWitness) reviewFirstReportIssuerLocked(ctx context.Context, data *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reporter string, capability []byte, responder upgradeCurrentResponder) (upgradeReportIssuerEvidence, error) {
	var evidence upgradeReportIssuerEvidence
	if upgradeReviewExpired(ctx) || len(capability) > 16<<10 || reporter != s.NodeID ||
		s.firstReportSHA256 != "" || len(w.Key) != ed25519.PublicKeySize || !responder.catalog.boundedPins() ||
		!bytes.Equal(responder.issuer, w.Key) || !bytes.Equal(responder.catalog.Witness, s.Witness) {
		return upgradeReportIssuerEvidence{}, ErrRecoveryRequired
	}
	// The issuer's first callback precedes both journal challenges.
	responder.catalog = responder.catalog.clonePins()
	responder.issuer = bytes.Clone(responder.issuer)
	s.firstReportSHA256 = hash(capability)
	s.Fetch = func(ctx context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
		if hash(capability) != s.firstReportSHA256 {
			return upgradeCurrentReply{}, ErrRecoveryRequired
		}
		return responder.replyFirstReportLocked(ctx, data, node, nonce, capability)
	}
	err := verifyUpgradeReportMarker(ctx, data, capability, func(ctx context.Context, terminal upgradeReport) (string, error) {
		// The witnessed journal must belong to this DATA directory, even
		// when an exact copy of every record is available on another host.
		if len(s.Initial.Plan) > maxJSON {
			return "", ErrRecoveryRequired
		}
		plan, err := ParsePlan([]byte(s.Initial.Plan))
		root, statErr := lockedUpgradeDataStamp(data)
		if err != nil || statErr != nil || plan.Snapshot.DataDir != data.Name() || plan.Snapshot.DataDevice != root.Dev || plan.Snapshot.DataInode != root.Ino {
			return "", ErrRecoveryRequired
		}
		// Pin the complete journal before the first issuer or journal
		// callback, including replacements that preserve every byte.
		before, err := scanUpgradeJournal(data, &terminal)
		if err != nil || upgradeReviewExpired(ctx) {
			return "", ErrRecoveryRequired
		}
		delivery := upgradeDeliveryReview{report: terminal}
		scan := func(snapshot upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
			pins := upgradeJournalPins{snapshot.InstallIntentSHA256, snapshot.InstallReceiptSHA256, snapshot.HeadSHA256}
			return reviewUpgradeJournal(data, pins, verify, &delivery)
		}
		evidence, err = w.reviewCurrentReportIssuer(ctx, s, scan, prior, rows, reporter, capability)
		if err != nil {
			return "", err
		}
		// Both witness refreshes run after the scanner's own second walk.
		// Recheck file identities and bytes through the last callback.
		final, err := scanUpgradeJournal(data, &terminal)
		if err != nil || !reflect.DeepEqual(before, delivery.snapshot) || !reflect.DeepEqual(before, final) || upgradeReviewExpired(ctx) {
			return "", ErrRecoveryRequired
		}
		return evidence.Receipt, nil
	})
	if err != nil || upgradeReviewExpired(ctx) {
		return upgradeReportIssuerEvidence{}, ErrRecoveryRequired
	}
	return evidence, nil
}
