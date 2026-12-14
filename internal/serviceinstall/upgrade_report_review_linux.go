package serviceinstall

import (
	"context"
	"os"
	"reflect"
)

type upgradeDeliveryReview struct {
	report   upgradeReport
	snapshot *upgradeJournalSnapshot
}

// compareFirstReport is a read-only fixture under the caller's installation
// lock and DATA pin. Only this review tolerates the exact terminal marker.
// The caller supplies the authenticated reporter. Successful comparison
// cannot establish running binary identity or authorize acknowledgement.
func (w upgradeIssuerWitness) compareFirstReport(ctx context.Context, data *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reporter string, capability []byte) error {
	return verifyUpgradeReportMarker(ctx, data, capability, func(ctx context.Context, terminal upgradeReport) (string, error) {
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
		var receipt string
		delivery := upgradeDeliveryReview{report: terminal}
		scan := func(snapshot upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
			pins := upgradeJournalPins{snapshot.InstallIntentSHA256, snapshot.InstallReceiptSHA256, snapshot.HeadSHA256}
			return reviewUpgradeJournal(data, pins, func(records map[string]string) (upgradeReplayAttempt, error) {
				a, err := verify(records)
				if err == nil && a.Intent.AuthorizationSHA256 == terminal.Authorization {
					receipt = records["receipt.json"]
				}
				return a, err
			}, &delivery)
		}
		if err := w.compareCurrentReport(ctx, s, scan, prior, rows, reporter, capability); err != nil {
			return "", err
		}
		// Both witness refreshes run after the scanner's own second walk.
		// Recheck file identities and bytes through the last callback.
		final, err := scanUpgradeJournal(data, &terminal)
		if err != nil || delivery.snapshot == nil || !reflect.DeepEqual(delivery.snapshot, final) || upgradeReviewExpired(ctx) {
			return "", ErrRecoveryRequired
		}
		return receipt, nil
	})
}
