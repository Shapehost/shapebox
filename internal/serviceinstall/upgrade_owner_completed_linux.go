package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Independently provisioned current inventory and original report bytes.
// The caller authenticates the reporter. Never use an agent's receipt echo
// or a locally reconstructed capability as proof of control-plane acceptance.
type occupiedCompletion struct {
	reporter, capability string
	responder            upgradeCurrentResponder
	archive, selector    *os.File
	anchor               string
}

// Same-boot, read-only diagnosis after the producing supervisor has exited.
// A match establishes local history only. It cannot settle an upgrade, clear
// the owner reservation, retire the marker or attest to running services.
func (r occupiedUpgradeReview) reviewCompleted(ctx context.Context, w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, observation string, a upgradeIntentArchive, completed occupiedCompletion) error {
	if upgradeReviewExpired(ctx) || completed.reporter != r.scope.node || len(completed.capability) > 16<<10 ||
		completed.archive == nil || completed.selector == nil || !validHash(completed.anchor) ||
		completed.responder.observe != nil || completed.responder.scan != nil || completed.responder.sign == nil ||
		!completed.responder.catalog.boundedPins() || len(completed.responder.issuer) != ed25519.PublicKeySize {
		return ErrRecoveryRequired
	}
	report, ok := upgradegrant.ParseTerminal([]byte(completed.capability))
	if !ok || report.Plan != r.scope.reviewed {
		return ErrRecoveryRequired
	}
	// The first owner check runs before opening DATA or the inventory.
	completed.responder.catalog = completed.responder.catalog.clonePins()
	completed.responder.issuer = bytes.Clone(completed.responder.issuer)
	_, err := r.inspectOutcome(ctx, nil, w, s, prior, rows, observation, a, nil, &completed, nil)
	return err
}

func (c occupiedCompletion) compare(ctx context.Context, data *os.File, w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, observation, admission string, a upgradeIntentArchive, forward time.Time, intact func() bool) error {
	raw := []byte(c.capability)
	report, err := parseUpgradeReport(raw)
	if err != nil || report.Plan != a.pin.Plan || report.Outcome != "completed" || w.Fetch == nil {
		return ErrRecoveryRequired
	}
	marker, err := openUpgradeReportMarker(data)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer marker.close()
	before, err := scanUpgradeJournal(data, &report)
	if err != nil || before.stamps[upgradeReportMarkerName] != marker.fileStamp || before.stamps[marker.state.Name()] != marker.stateStamp ||
		!cleanUpgradeStart(marker.state) || !intact() {
		return ErrRecoveryRequired
	}
	reserved, err := a.reservation(ctx, data, observation, admission)
	if err != nil || reserved.confirm == nil || !intact() {
		return ErrRecoveryRequired
	}
	// The separately retained latest digest covers the exact proof order.
	// The locked reader below checks this same digest against the current
	// selector and authenticates the complete journal and issuer histories.
	pins := inventoryPins{dir: c.selector, anchor: c.anchor, syncFile: (*os.File).Sync}
	archive := inventoryArchive{dir: c.archive, node: c.reporter, witness: c.responder.catalog.Witness, syncFile: (*os.File).Sync}
	head, _, err := archive.read(ctx, c.responder.latest, false)
	if err != nil || len(head.Proofs) == 0 || head.Proofs[len(head.Proofs)-1] != reserved.historical {
		return ErrRecoveryRequired
	}
	// Confirm custody on both issuer refreshes. The stored reader rechecks
	// archive, selector, DATA and marker after the last external callback.
	fetch := w.Fetch
	w.Fetch = func(step context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
		h, sig, err := fetch(step, node, install, nonce)
		if err != nil || len(sig) != ed25519.SignatureSize || !intact() {
			return upgradeIssuerHead{}, nil, ErrRecoveryRequired
		}
		sig = bytes.Clone(sig)
		if reserved.confirm(step) != nil || !intact() {
			return upgradeIssuerHead{}, nil, ErrRecoveryRequired
		}
		return h, sig, nil
	}
	evidence, err := w.reviewStoredFirstReportLocked(ctx, data, s, prior, rows, c.reporter, raw, c.responder, pins, archive)
	var receipt upgradeJournalReceipt
	if err != nil || evidence.Report != report || !canonicalUpgradeRecord(evidence.Receipt, &receipt) || !receipt.ValidCompletion() {
		return ErrRecoveryRequired
	}
	// The diagnosis can follow the deadline, but a forward completion
	// could only have been observed before it (and cannot be in the future).
	times := receipt.Completion.StageTimes
	if last := times[len(times)-1]; !last.Before(forward) || last.After(time.Now()) {
		return ErrRecoveryRequired
	}
	after, err := scanUpgradeJournal(data, &report)
	if err != nil || !reflect.DeepEqual(before, after) || !cleanUpgradeStart(marker.state) || !intact() {
		return ErrRecoveryRequired
	}
	return nil
}
