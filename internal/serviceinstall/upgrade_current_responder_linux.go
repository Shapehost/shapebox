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
	before, err := scanUpgradeJournal(data, nil)
	if err != nil || !held() {
		return zero, ErrRecoveryRequired
	}
	unchanged := func() bool {
		if !held() {
			return false
		}
		now, err := scanUpgradeJournal(data, nil)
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
	reply, err := r.reply(ctx, node, nonce)
	if err != nil || !unchanged() {
		return zero, ErrRecoveryRequired
	}
	return reply, nil
}
