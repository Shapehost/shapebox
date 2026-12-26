//go:build linux || darwin

package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Use a protected directory outside DATA and the signed inventory archive.
// A single attempt reserves one name. Its digest must be retained separately.
type rollbackObservationStore struct {
	dir        *os.File
	node, plan string
	syncFile   func(*os.File) error
}

// Encode the original byte strings losslessly. The journal includes private
// messages and must never be copied into an installation receipt or log.
const rollbackObservationLimit = 2 << 20

type storedRollbackObservation struct {
	Version                                                  int
	Node, Plan, Boot, Cursor, Anchor, Invocation, Generation string
	PID                                                      int
	From, Dispatch, Started, Until                           uint64
	Historical, Receipt, Journal                             []byte
	Confirmation                                             *upgradegrant.RollbackHeartbeatConfirmation `json:",omitempty"`
}

func encodeRollbackObservation(node, plan string, e rollbackWitnessEvidence) ([]byte, error) {
	b, w := e.baseline, e.window
	var receipt upgradegrant.RollbackReceipt
	if len(plan) != 64 || !validHash(plan) || b.plan != plan || !canonicalUpgradeRecord(e.receipt, &receipt) ||
		!e.validObservation(node, receipt.Binding.FromReceiptSHA256) {
		return nil, ErrRecoveryRequired
	}
	record := storedRollbackObservation{
		Version: 1, Node: node, Plan: plan, Boot: b.bootID, Cursor: b.cursor, Anchor: b.digest, Invocation: w.invocation, Generation: e.generation,
		PID: w.pid, From: b.from, Dispatch: e.dispatch, Started: w.started, Until: w.until,
		Historical: []byte(e.historical), Receipt: []byte(e.receipt), Journal: []byte(e.journal),
	}
	// Keep version 1 byte-for-byte stable under existing independent pins.
	// A partial confirmation must never fall back to the legacy protocol.
	if c := e.confirmation; c != (upgradegrant.RollbackHeartbeatConfirmation{}) {
		record.Version, record.Confirmation = 2, &c
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > rollbackObservationLimit {
		return nil, ErrRecoveryRequired
	}
	return raw, nil
}

func decodeRollbackObservation(node, plan string, raw []byte) (rollbackWitnessEvidence, error) {
	var zero rollbackWitnessEvidence
	var r storedRollbackObservation
	if len(raw) > rollbackObservationLimit || decode(raw, &r) != nil || r.Node != node || r.Plan != plan {
		return zero, ErrRecoveryRequired
	}
	e := rollbackWitnessEvidence{dispatch: r.Dispatch, historical: string(r.Historical), receipt: string(r.Receipt), journal: string(r.Journal), generation: r.Generation,
		baseline: nodeHealthBaseline{bootID: r.Boot, plan: r.Plan, cursor: r.Cursor, digest: r.Anchor, from: r.From},
		window:   nodeJournalWindow{bootID: r.Boot, invocation: r.Invocation, cursor: r.Cursor, pid: r.PID, from: r.From, started: r.Started, until: r.Until}}
	switch r.Version {
	case 1:
		if r.Confirmation != nil {
			return zero, ErrRecoveryRequired
		}
	case 2:
		if r.Confirmation == nil || *r.Confirmation == (upgradegrant.RollbackHeartbeatConfirmation{}) {
			return zero, ErrRecoveryRequired
		}
		e.confirmation = *r.Confirmation
	default:
		return zero, ErrRecoveryRequired
	}
	canonical, err := encodeRollbackObservation(node, plan, e)
	if err != nil || !bytes.Equal(canonical, raw) {
		return zero, ErrRecoveryRequired
	}
	return e, nil
}

func (s rollbackObservationStore) store(ctx context.Context, e rollbackWitnessEvidence) (string, error) {
	if upgradeReviewExpired(ctx) {
		return "", ErrRecoveryRequired
	}
	raw, err := encodeRollbackObservation(s.node, s.plan, e)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	digest := hash(raw)
	stamp, err := publishPrivateObservation(ctx, s.dir, s.plan+".health", rollbackObservationLimit, s.syncFile, func(f *os.File) error {
		_, err := f.Write(raw)
		return err
	})
	if err != nil {
		return "", ErrRecoveryRequired
	}
	got, after, err := s.read(ctx, digest, false)
	if err != nil || after != stamp || got != e {
		return "", ErrRecoveryRequired
	}
	return digest, nil
}

func (s rollbackObservationStore) load(ctx context.Context, digest string) (rollbackWitnessEvidence, error) {
	e, _, err := s.read(ctx, digest, true)
	return e, err
}

func (s rollbackObservationStore) read(ctx context.Context, digest string, resync bool) (rollbackWitnessEvidence, retirementStamp, error) {
	var zero rollbackWitnessEvidence
	if upgradeReviewExpired(ctx) || s.dir == nil || s.syncFile == nil || len(s.plan) != 64 || !validHash(s.plan) || !upgradeID.MatchString(s.node) || len(digest) != 64 || !validHash(digest) {
		return zero, retirementStamp{}, ErrRecoveryRequired
	}
	parent, err := retirementOpened(s.dir, true)
	if err != nil {
		return zero, retirementStamp{}, ErrRecoveryRequired
	}
	var result rollbackWitnessEvidence
	stamp, err := readPrivateEntry(s.dir, parent.dev, s.plan+".health", false, rollbackObservationLimit, func(f *os.File, size int64) error {
		raw := make([]byte, size)
		if _, err := io.ReadFull(f, raw); err != nil || hash(raw) != digest || upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		e, err := decodeRollbackObservation(s.node, s.plan, raw)
		if err != nil || upgradeReviewExpired(ctx) || resync && (s.syncFile(f) != nil || s.syncFile(s.dir) != nil) {
			return ErrRecoveryRequired
		}
		result = e
		return nil
	})
	after, statErr := retirementOpened(s.dir, true)
	if err != nil || statErr != nil || parent != after || upgradeReviewExpired(ctx) {
		return zero, retirementStamp{}, ErrRecoveryRequired
	}
	return result, stamp, nil
}
