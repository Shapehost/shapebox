//go:build linux || darwin

package serviceinstall

import (
	"bytes"
	"encoding/json"

	"github.com/shapehost/shapebox/internal/enrollment"
)

// Private offline transcript. The pin must come from an independent current
// source. A hash computed from the presented transcript proves no freshness.
// The original completion and release approval are checked again by
// reviewRetirement. Never place credential bytes in this evidence.
type retirementObservation struct {
	Previous                                             string
	Boot, Invocation, Node, Fingerprint                  string
	Sequence                                             int64
	InputAbsent, CredentialAbsent, InstalledSourceAbsent bool
	State, Mount                                         record
	Files                                                []record
	Issuer                                               enrollment.TicketReceipt
}

func (r ticketRetirement) retirementRoot(prior int64) (string, error) {
	if prior < 0 || !validHash(r.releaseReview) || r.unit == "" || !validHash(r.before.PlanDigest) || !upgradeID.MatchString(r.invocation) {
		return "", ErrRecoveryRequired
	}
	raw, err := json.Marshal(struct {
		Domain, Review, Invocation, UnitSHA256 string
		Original                               completion
		PriorSequence                          int64
	}{"shapebox/ticket-retirement/v1", r.releaseReview, r.invocation, hash([]byte(r.unit)), r.before, prior})
	if err != nil {
		return "", ErrRecoveryRequired
	}
	return hash(raw), nil
}

func (o retirementObservation) restart() ticketRestart {
	return ticketRestart{boot: o.Boot, invocation: o.Invocation, node: o.Node, fingerprint: o.Fingerprint, sequence: o.Sequence,
		inputAbsent: o.InputAbsent, credentialAbsent: o.CredentialAbsent, installedSourceAbsent: o.InstalledSourceAbsent,
		state: o.State, mount: o.Mount, files: o.Files}
}

// replayRetirement requires the original positively observed restart and
// at least one post-removal check. A restart alone cannot prove removal.
// On any failure return no usable installation. The live caller would also
// need exclusive journal ownership and independent current file observations.
func (r ticketRetirement) replayRetirement(prior int64, records [][]byte, head string, fresh enrollment.TicketReceipt) (ticketlessInstallation, error) {
	var zero ticketlessInstallation
	prev, err := r.retirementRoot(prior)
	if err != nil || !validHash(head) || len(records) < 2 || len(records) > 1024 || !r.issuerMatches(fresh) {
		return zero, ErrRecoveryRequired
	}
	var retired ticketlessInstallation
	for i, raw := range records {
		var o retirementObservation
		if len(raw) == 0 || len(raw) > maxJSON || decode(raw, &o) != nil || o.Previous != prev {
			return zero, ErrRecoveryRequired
		}
		canonical, err := json.Marshal(o)
		if err != nil || !bytes.Equal(raw, canonical) {
			return zero, ErrRecoveryRequired
		}
		if i == 0 {
			retired, err = r.confirmRestart(o.restart(), prior, o.Issuer)
		} else {
			err = retired.verifyAfterRemoval(o.restart(), o.Issuer)
		}
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		prev = hash(raw)
	}
	if prev != head {
		return zero, ErrRecoveryRequired
	}
	return retired, nil
}
