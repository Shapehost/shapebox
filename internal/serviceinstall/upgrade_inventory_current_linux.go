package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"slices"
	"time"
)

// latest must be an independently retained current digest. Neither the
// archive nor a consistent but shortened prefix can supply that value.
// Hold the installation lock first, then the private pin lock through both
// journal replays. The custodian protects the directory names throughout.
func withStoredInventory[T any](r upgradeCurrentResponder, ctx context.Context, data *os.File, pins inventoryPins, a inventoryArchive, serve func(context.Context, upgradeCurrentResponder) (T, error)) (T, error) {
	var zero T
	if upgradeReviewExpired(ctx) || data == nil || a.dir == nil || pins.dir == nil || r.observe != nil || r.scan != nil || r.sign == nil ||
		len(r.latest) != 64 || !validHash(r.latest) || a.node != r.catalog.NodeID || !r.catalog.boundedPins() || !bytes.Equal(a.witness, r.catalog.Witness) {
		return zero, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	root, err := lockedUpgradeDataStamp(data)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	directory, err := retirementOpened(a.dir, true)
	selector, otherErr := retirementOpened(pins.dir, true)
	if err != nil || otherErr != nil || directory.dev == selector.dev && directory.ino == selector.ino ||
		directory.dev == root.Dev && directory.ino == root.Ino || selector.dev == root.Dev && selector.ino == root.Ino {
		return zero, ErrRecoveryRequired
	}
	held, err := pins.lock(ctx)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer held.Close()
	r.catalog = r.catalog.clonePins()
	r.issuer = bytes.Clone(r.issuer)
	a.witness = bytes.Clone(a.witness)
	var initial inventoryPrefix
	var file retirementStamp
	intact := func() bool {
		d, e := retirementOpened(a.dir, true)
		h, f := retirementOpened(held, true)
		return e == nil && f == nil && d == directory && h == selector && !upgradeReviewExpired(ctx)
	}
	// Run storage callbacks inside the existing DATA and marker checks.
	// Recheck the prefix after the archive sync as well as after signing.
	r.observe = func(step context.Context) (upgradeCurrentReply, error) {
		if !intact() {
			return upgradeCurrentReply{}, ErrRecoveryRequired
		}
		prefix, err := pins.scan(step, held, true)
		if err != nil || prefix.head != r.latest || initial.head != "" && !slices.Equal(initial.stamps, prefix.stamps) {
			return upgradeCurrentReply{}, ErrRecoveryRequired
		}
		head, stamp, err := a.read(step, r.latest, true)
		if err != nil || initial.head != "" && file != stamp {
			return upgradeCurrentReply{}, ErrRecoveryRequired
		}
		after, err := pins.scan(step, held, false)
		if err != nil || after.head != r.latest || !slices.Equal(prefix.stamps, after.stamps) || !intact() {
			return upgradeCurrentReply{}, ErrRecoveryRequired
		}
		initial, file = prefix, stamp
		return head, nil
	}
	reply, err := serve(ctx, r)
	if err != nil || initial.head != r.latest || !intact() {
		return zero, ErrRecoveryRequired
	}
	return reply, nil
}

func (r upgradeCurrentResponder) replyStoredLocked(ctx context.Context, data *os.File, pins inventoryPins, a inventoryArchive, node string, nonce [32]byte) (upgradeCurrentReply, error) {
	return withStoredInventory(r, ctx, data, pins, a, func(step context.Context, stored upgradeCurrentResponder) (upgradeCurrentReply, error) {
		return stored.replyLocked(step, data, node, nonce)
	})
}

func (r upgradeCurrentResponder) replyStoredFirstReportLocked(ctx context.Context, data *os.File, pins inventoryPins, a inventoryArchive, node string, nonce [32]byte, capability []byte) (upgradeCurrentReply, error) {
	return withStoredInventory(r, ctx, data, pins, a, func(step context.Context, stored upgradeCurrentResponder) (upgradeCurrentReply, error) {
		return stored.replyFirstReportLocked(step, data, node, nonce, capability)
	})
}

// Keep one prefix and archive identity across both journal challenges and
// both issuer challenges. Check storage inside the marker and journal
// comparisons so even the last storage callback cannot exchange the report.
func (w upgradeIssuerWitness) reviewStoredFirstReportLocked(ctx context.Context, data *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reporter string, capability []byte, r upgradeCurrentResponder, pins inventoryPins, a inventoryArchive) (upgradeReportIssuerEvidence, error) {
	fetch := w.Fetch
	if fetch == nil {
		return upgradeReportIssuerEvidence{}, ErrRecoveryRequired
	}
	return withStoredInventory(r, ctx, data, pins, a, func(step context.Context, stored upgradeCurrentResponder) (upgradeReportIssuerEvidence, error) {
		w.Fetch = func(c context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
			if _, err := stored.observe(c); err != nil {
				return upgradeIssuerHead{}, nil, ErrRecoveryRequired
			}
			head, signature, err := fetch(c, node, install, nonce)
			if err != nil || len(signature) != ed25519.SignatureSize {
				return upgradeIssuerHead{}, nil, ErrRecoveryRequired
			}
			signature = bytes.Clone(signature)
			if _, err := stored.observe(c); err != nil {
				return upgradeIssuerHead{}, nil, ErrRecoveryRequired
			}
			return head, signature, nil
		}
		return w.reviewFirstReportIssuerLocked(step, data, s, prior, rows, reporter, capability, stored)
	})
}
