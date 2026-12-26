package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"reflect"
	"slices"
	"time"
)

// An observer must authenticate the prefix on its own descriptors. Its
// supervisor guards the writer's locks and stopped services throughout.
// Historical evidence, including intent time, comes from independent
// capture. No stage timestamps can be recovered from the journal.
type restoredPrefix struct {
	settled upgradeReplayHistory
	tail    upgradeInterruptedTail
	journal *interruptedJournal
	proof   upgradeHistoricalProof
	plan    upgradeJournalPlan
	records map[string]string
	pins    upgradeHistoryPins
	head    upgradeIssuerHead
	source  modernNodeSource
}

func (state restoredObserverState) reviewPrefix(ctx context.Context, w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string, protected func(context.Context) error) (restoredPrefix, error) {
	var zero restoredPrefix
	var proof upgradeHistoricalProof
	if upgradeReviewExpired(ctx) || protected == nil || len(w.Key) != ed25519.PublicKeySize || len(rows) > 1024 || len(historical) > 128<<10 || decode([]byte(historical), &proof) != nil || !s.boundedPins() {
		return zero, ErrRecoveryRequired
	}
	raw, err := json.Marshal(proof)
	if err != nil || string(raw) != historical {
		return zero, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	w.Key = slices.Clone(w.Key)
	rows = slices.Clone(rows)
	s = s.clonePins()
	intact := func() bool {
		return !upgradeReviewExpired(ctx) && protected(ctx) == nil && state.intact(proof) && !upgradeReviewExpired(ctx)
	}
	if !intact() {
		return zero, ErrRecoveryRequired
	}
	before, err := scanInterruptedJournal(state.data)
	if err != nil || before.pending != "" {
		return zero, ErrRecoveryRequired
	}
	dir := before.attempts[len(before.attempts)-1]
	records := before.records[dir]
	var plan upgradeJournalPlan
	if _, reopened := records["admission_reopen_intent.json"]; reopened || len(records) != 8 && len(records) != 10 || !canonicalUpgradeRecord(records["plan.json"], &plan) {
		return zero, ErrRecoveryRequired
	}
	tail := upgradeInterruptedTail{NodeID: s.NodeID, Reviewed: reviewed, Directory: dir, Proof: proof, Records: records, Exhaustive: true, Reopen: upgradeMarkerAbsent, Pending: upgradeMarkerAbsent}
	var settled upgradeReplayHistory
	scan := func(snapshot upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		h, err := before.settledPrefix(snapshot, proof.HeadReceiptSHA256, verify)
		if err != nil || checkUpgradeRollbackIntent(h, tail) != nil {
			return nil, ErrRecoveryRequired
		}
		settled = h
		return consumedUpgradeAuthorizations(h, snapshot.HeadSHA256)
	}
	pins, head, err := w.verifyIntentHistory(ctx, s, scan, prior, rows, records["plan.json"], reviewed, proof)
	source := s.modernSource(pins.manifestSHA256)
	if err != nil || !source.matches(pins, proof, plan) || !intact() {
		return zero, ErrRecoveryRequired
	}
	after, err := scanInterruptedJournal(state.data)
	if err != nil || !reflect.DeepEqual(before, after) || !intact() {
		return zero, ErrRecoveryRequired
	}
	return restoredPrefix{settled: settled, tail: tail, journal: before, proof: proof, plan: plan, records: records, pins: pins, head: head, source: source}, nil
}
