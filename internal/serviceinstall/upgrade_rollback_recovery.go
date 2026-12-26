//go:build linux || darwin

package serviceinstall

import (
	"bytes"
	"context"
	"slices"
	"time"
)

// recoverPromotion checks a possible commit after a lost response. The
// custodian must supply both the pre-write digest and an independently
// retained current digest. A staged candidate alone cannot prove currency.
// No signing, append, compensation or retry is available on this path.
func (s rollbackSnapshotSigner) recoverPromotion(ctx context.Context, pins inventoryPins, a inventoryArchive, latest string) (string, error) {
	previous := s.prior.latest
	if upgradeReviewExpired(ctx) || s.prior.observe != nil || len(previous) != 64 || !validHash(previous) || len(latest) != 64 || !validHash(latest) || latest == previous ||
		a.dir == nil || a.node != s.prior.catalog.NodeID || !s.prior.catalog.boundedPins() || !bytes.Equal(a.witness, s.prior.catalog.Witness) {
		return "", ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	a.witness = bytes.Clone(a.witness)
	held, err := pins.lock(ctx)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	defer held.Close()
	archive, err := retirementOpened(a.dir, true)
	selector, other := retirementOpened(held, true)
	if err != nil || other != nil || archive.dev == selector.dev && archive.ino == selector.ino {
		return "", ErrRecoveryRequired
	}

	// Pin both archive identities before the first sync or witness call.
	// A same-byte replacement must still invalidate the entire review.
	oldFile, err := privateEntryNamed(a.dir, previous+".snapshot", false, int64(inventoryLimit))
	newFile, other := privateEntryNamed(a.dir, latest+".snapshot", false, int64(inventoryLimit))
	if err != nil || other != nil {
		return "", ErrRecoveryRequired
	}
	reader := func(digest string, expected retirementStamp) func(context.Context) (upgradeCurrentReply, error) {
		return func(c context.Context) (upgradeCurrentReply, error) {
			r, stamp, err := a.read(c, digest, true)
			if err != nil || stamp != expected {
				return upgradeCurrentReply{}, ErrRecoveryRequired
			}
			return r, nil
		}
	}
	s.prior.observe = reader(previous, oldFile)
	staged := reader(latest, newFile)
	if !s.pinInputs(ctx) {
		return "", ErrRecoveryRequired
	}
	initial, err := pins.scan(ctx, held, true)
	if err != nil || initial.previous != previous || initial.head != latest {
		return "", ErrRecoveryRequired
	}

	// Reopen without sync callbacks after each issuer challenge. Checking
	// only the head would miss an intervening append or a rewritten prefix.
	intact := func() bool {
		prefix, err := pins.scan(ctx, held, false)
		if err != nil || prefix.previous != previous || prefix.head != latest || !slices.Equal(initial.stamps, prefix.stamps) {
			return false
		}
		old, err := privateEntryNamed(a.dir, previous+".snapshot", false, int64(inventoryLimit))
		if err != nil || old != oldFile {
			return false
		}
		next, err := privateEntryNamed(a.dir, latest+".snapshot", false, int64(inventoryLimit))
		if err != nil || next != newFile {
			return false
		}
		dir, err := retirementOpened(a.dir, true)
		if err != nil || dir != archive {
			return false
		}
		locked, err := retirementOpened(held, true)
		return err == nil && locked == selector && !upgradeReviewExpired(ctx)
	}
	got, before, err := s.reviewStaged(ctx, staged)
	if err != nil || got != latest || !intact() {
		return "", ErrRecoveryRequired
	}
	got, after, err := s.reviewStaged(ctx, staged)
	if err != nil || got != latest || before != after || !intact() {
		return "", ErrRecoveryRequired
	}
	return latest, nil
}
