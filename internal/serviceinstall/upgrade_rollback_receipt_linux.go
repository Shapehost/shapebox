package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Private to a single live writer. No reader reconstructs this from DATA.
type restoredHealth struct {
	evidence   rollbackWitnessEvidence
	units      runningUpgradeUnits
	generation string
	verifiedAt time.Time
	source     legacyNodeSource
	stage      *terminalStage
	agent      upgradeJournalStamp
	raw        []byte
}

func (r *restoredSwap) rollbackBytes(in upgradeCompletionInput, proof upgradeHistoricalProof, h *restoredHealth) ([]byte, error) {
	if h.units.cgroupInode == 0 || r.journal == nil || len(r.journal.attempts) == 0 {
		return nil, ErrRecoveryRequired
	}
	name := r.journal.attempts[len(r.journal.attempts)-1]
	e := upgradeCompletionEvidence{proof: proof, pins: in.pins, initial: in.initial, target: in.target, forms: r.forms,
		times: append(slices.Clone(in.prior), r.intentAt), generation: h.generation, observed: h.verifiedAt}
	return e.interruptedReceipt(r.journal.records[name], true, h.units.cgroupInode)
}

// The caller retains the original locks. check must verify external
// authority, identity, release pins, backups and live files on both sides
// of publication. A sync error can leave a receipt. Never retry or replace it.
func (r *restoredSwap) recordRolledBack(ctx context.Context, in upgradeCompletionInput, proof upgradeHistoricalProof, plan upgradeJournalPlan, live runningReportReview, observe func(context.Context) (rollbackWitnessEvidence, error), check func(context.Context) error, syncFile func(*os.File) error) error {
	if r == nil || r.consumed {
		return ErrRecoveryRequired
	}
	r.consumed = true
	h := r.verified
	if !r.nodeAttempted || h == nil || observe == nil || check == nil || syncFile == nil || upgradeReviewExpired(ctx) || in.stage != h.stage || !in.stage.intact() || !h.source.matches(in.pins, in.initial, proof, plan) {
		return ErrRecoveryRequired
	}
	raw, err := r.rollbackBytes(in, proof, h)
	if err != nil || !bytes.Equal(raw, h.raw) {
		return ErrRecoveryRequired
	}
	historical, err := json.Marshal(proof)
	expectedEvidence := h.evidence
	if err != nil || expectedEvidence.historical != string(historical) || expectedEvidence.generation != h.generation || expectedEvidence.receipt != string(raw) {
		return ErrRecoveryRequired
	}
	data := in.stage.data
	dir, _, err := checkStartPrefix(data, r.journal, proof, plan, len(in.prior), true)
	if err != nil {
		return ErrRecoveryRequired
	}
	expected, err := scanUpgradeRecords(data)
	if err != nil || !reflect.DeepEqual(expected, r.journal) {
		return ErrRecoveryRequired
	}
	checked := func(step context.Context) error {
		if upgradeReviewExpired(step) || check(step) != nil || !in.stage.intact() {
			return ErrRecoveryRequired
		}
		sample, cancel := context.WithTimeout(step, 30*time.Second)
		defer cancel()
		got, err := live.compareProcesses(sample, proof.Installed, h.units.bootID, h.units.process.executable,
			func(g hostruntime.GenerationObservation) bool { return g.SHA256 == h.generation },
			func(units runningUpgradeUnits) error {
				// Do not send the observer any expected values. Compare its
				// independently retained record between live process samples.
				retained, err := observe(sample)
				if err != nil || retained != expectedEvidence || units != h.units {
					return ErrRecoveryRequired
				}
				return nil
			})
		if err != nil || got != h.generation || upgradeReviewExpired(sample) || check(step) != nil {
			return ErrRecoveryRequired
		}
		pins := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
		state, err := pins.open(data, "service-agent", true)
		if err != nil {
			return ErrRecoveryRequired
		}
		defer state.Close()
		stamp := pins.stamps[state.Name()]
		if stamp.Dev != h.agent.Dev || stamp.Ino != h.agent.Ino || !in.stage.intact() {
			return ErrRecoveryRequired
		}
		return nil
	}
	_, _, err = appendClosedRecord(ctx, in.stage, expected, dir, "receipt.json", raw, true, nil, checked, syncFile)
	return err
}
