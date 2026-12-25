package serviceinstall

import (
	"context"
	"os"
	"reflect"
	"time"
)

// replyLocked serves one offline challenge under the responder's own
// independently pinned DATA descriptor. Never acquire or upgrade a lock.
// A byte-identical replacement between the two independent replays must
// not be able to obtain a response.
func (r upgradeCurrentResponder) replyLocked(ctx context.Context, data *os.File, node string, nonce [32]byte) (upgradeCurrentReply, error) {
	return r.replyWithLockedJournal(ctx, data, node, nonce, nil)
}

// Each replay needs its own single-use delivery review. Retain the exact
// receipt for the final marker check only after authenticating the history.
type upgradeReportChallenge struct {
	report     upgradeReport
	capability []byte
	receipt    string
}

func (r upgradeCurrentResponder) replyFirstReportLocked(ctx context.Context, data *os.File, node string, nonce [32]byte, capability []byte) (upgradeCurrentReply, error) {
	var reply upgradeCurrentReply
	err := verifyUpgradeReportMarker(ctx, data, capability, func(ctx context.Context, report upgradeReport) (string, error) {
		challenge := upgradeReportChallenge{report: report, capability: capability}
		var err error
		reply, err = r.replyWithLockedJournal(ctx, data, node, nonce, &challenge)
		return challenge.receipt, err
	})
	if err != nil {
		return upgradeCurrentReply{}, ErrRecoveryRequired
	}
	return reply, nil
}

func (r upgradeCurrentResponder) replyWithLockedJournal(ctx context.Context, data *os.File, node string, nonce [32]byte, delivery *upgradeReportChallenge) (upgradeCurrentReply, error) {
	var zero upgradeCurrentReply
	if data == nil || upgradeReviewExpired(ctx) || r.observe == nil || r.sign == nil || r.scan != nil || len(r.catalog.Initial.Plan) > maxJSON {
		return zero, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	root, err := lockedUpgradeDataStamp(data)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	plan, err := ParsePlan([]byte(r.catalog.Initial.Plan))
	if err != nil || plan.Snapshot.DataDir != data.Name() || plan.Snapshot.DataDevice != root.Dev || plan.Snapshot.DataInode != root.Ino {
		return zero, ErrRecoveryRequired
	}
	held := func() bool {
		current, err := lockedUpgradeDataStamp(data)
		return err == nil && current == root && !upgradeReviewExpired(ctx)
	}
	var terminal *upgradeReport
	var digest string
	if delivery != nil {
		terminal, digest = &delivery.report, hash(delivery.capability)
	}
	before, err := scanUpgradeJournal(data, terminal)
	if err != nil || !held() {
		return zero, ErrRecoveryRequired
	}
	unchanged := func() bool {
		if !held() || (delivery != nil && hash(delivery.capability) != digest) {
			return false
		}
		now, err := scanUpgradeJournal(data, terminal)
		return err == nil && reflect.DeepEqual(before, now) && held()
	}
	observe, sign := r.observe, r.sign
	r.observe = func(step context.Context) (upgradeCurrentReply, error) {
		if !held() {
			return zero, ErrRecoveryRequired
		}
		head, err := observe(step)
		if err != nil || !held() {
			return zero, ErrRecoveryRequired
		}
		return head, nil
	}
	scan := upgradeJournalScanner(data)
	if delivery != nil {
		scan = func(snapshot upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
			pins := upgradeJournalPins{snapshot.InstallIntentSHA256, snapshot.InstallReceiptSHA256, snapshot.HeadSHA256}
			review := upgradeDeliveryReview{report: delivery.report}
			used, err := reviewUpgradeJournal(data, pins, verify, &review)
			if err != nil || !reflect.DeepEqual(before, review.snapshot) {
				return nil, ErrRecoveryRequired
			}
			last := before.records[before.attempts[len(before.attempts)-1]]
			receipt := last["receipt.json"]
			if !delivery.report.matchesReceipt(receipt) {
				return nil, ErrRecoveryRequired
			}
			delivery.receipt = receipt
			return used, nil
		}
	}
	r.scan = func(snapshot upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		if !held() {
			return nil, ErrRecoveryRequired
		}
		used, err := scan(snapshot, verify)
		if err != nil || !held() {
			return nil, ErrRecoveryRequired
		}
		return used, nil
	}
	r.sign = func(step context.Context, msg []byte) ([]byte, error) {
		if !unchanged() {
			return nil, ErrRecoveryRequired
		}
		sig, err := sign(step, msg)
		if err != nil || !unchanged() {
			return nil, ErrRecoveryRequired
		}
		return sig, nil
	}
	reply, err := r.replyFor(ctx, node, nonce, digest)
	if err != nil || !unchanged() {
		return zero, ErrRecoveryRequired
	}
	return reply, nil
}
