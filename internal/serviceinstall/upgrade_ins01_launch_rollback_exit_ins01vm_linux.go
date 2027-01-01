//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Both the installer and the owner compare the post-publication bytes and
// inode with their own read under the original DATA lock. The installer
// cannot supply an inventory, an invocation or a receipt to the owner.
func (p ins01RollbackReadback) unchanged(root, reviewed string, old, current *upgradeJournalSnapshot) bool {
	if !validHash(reviewed) || !validHash(p.digest) || root != ins01InstallerData ||
		!ins01ObservationExtends(root, old, current) {
		return false
	}
	dir := "0001-" + reviewed
	if old.attempts[0] != dir || len(old.records[dir]) != 10 || old.records[dir]["receipt.json"] != "" ||
		old.records[dir]["helper_started.json"] == "" || len(current.records[dir]) != 11 ||
		p.registration.Binding.PlanSHA256 != reviewed || !p.registration.Valid() ||
		hash([]byte(old.records[dir]["rollback_intent.json"])) != p.registration.RollbackIntentSHA256 {
		return false
	}
	raw := current.records[dir]["receipt.json"]
	return p.stamp.Ino != 0 && p.stamp.Size > 0 && p.stamp.Size == int64(len(raw)) &&
		hash([]byte(raw)) == p.digest && current.stamps[root+"/service-upgrade/"+dir+"/receipt.json"] == p.stamp
}

// A successful automatic restore deliberately returns no forward reply.
// Only retire the private test relay after the post-sync handshake AND a
// new read with an absent selector. This is not a settlement decision.
func (b *ins01InstallerBarrier) transportExit(ctx context.Context, result error) bool {
	if !INS01RollbackPair {
		return result == nil
	}
	if b == nil || result != ErrRecoveryRequired || upgradeReviewExpired(ctx) || !b.used.Load() ||
		!b.passed.Load() || b.lost.Load() || b.guard == nil || b.exchange == nil || b.exchange.lost.Load() {
		return false
	}
	h, pin := b.guard, b.rollback.Load()
	if pin == nil || h.live == nil || h.live(ctx) != nil || h.lost.Load() || h.state.data == nil ||
		!rollbackSelectorClear(upgradegrant.ReadRollbackSelector) {
		return false
	}
	stages, err := h.stage.Load().result()
	if err != nil {
		return false
	}
	now := time.Now().UTC()
	j, err := scanUpgradeRecords(h.state.data)
	return err == nil && pin.unchanged(h.state.data.Name(), h.reviewed, stages.journal, j) &&
		now.Before(pin.registration.Expires) && h.live(ctx) == nil && !h.lost.Load() &&
		rollbackSelectorClear(upgradegrant.ReadRollbackSelector) && !upgradeReviewExpired(ctx)
}
