package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"maps"
	"slices"
	"time"
)

// Private offline protocol. The issuer witness selects its own committed
// head. It receives no proposed head, rows or trust document from the reader.
type upgradeIssuerWitness struct {
	Key   ed25519.PublicKey
	Fetch func(ctx context.Context, node, install string, challenge [32]byte) (upgradeIssuerHead, []byte, error)
}

const upgradeIssuerWitnessDomain = "linux_node_service_upgrade_issuer_current/v1\x00"

type upgradeIssuerStatement struct {
	NodeID       string `json:"node_id"`
	Installation string `json:"install_receipt_sha256"`
	Trust        string `json:"runtime_trust_sha256"`
	Count        int    `json:"count"`
	Head         string `json:"head_sha256"`
}

func (w upgradeIssuerWitness) current(ctx context.Context, node, install, trust string) (upgradeIssuerHead, error) {
	return w.challenge(ctx, node, install, trust, upgradeIssuerWitnessDomain)
}

func (w upgradeIssuerWitness) challenge(ctx context.Context, node, install, trust, domain string) (upgradeIssuerHead, error) {
	var zero upgradeIssuerHead
	if upgradeReviewExpired(ctx) || w.Fetch == nil || len(w.Key) != ed25519.PublicKeySize {
		return zero, ErrRecoveryRequired
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	h, sig, err := w.Fetch(ctx, node, install, nonce)
	if err != nil || h.Count < 0 || h.Count > 1024 || !validHash(h.SHA256) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	body, err := json.Marshal(upgradeIssuerStatement{node, install, trust, h.Count, h.SHA256})
	msg := append([]byte(domain), nonce[:]...)
	if err != nil || !ed25519.Verify(w.Key, append(msg, body...), sig) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return h, nil
}

// verify brackets a locked journal scan and issuer history review with two
// independent challenges. Only a successful result can become the next
// separately retained checkpoint. This does not authorize an upgrade.
func (w upgradeIssuerWitness) verify(ctx context.Context, s upgradeCurrentSource, scan upgradeScanner, prior upgradeIssuerHead, rows []string) (upgradeIssuerHead, error) {
	return w.review(ctx, s, scan, prior, rows, nil, time.Time{})
}

// verifyNext requires a separately reviewed digest of the exact proposal.
// This offline projection neither consumes a grant nor writes an intent.
func (w upgradeIssuerWitness) verifyNext(ctx context.Context, s upgradeCurrentSource, scan upgradeScanner, prior upgradeIssuerHead, rows []string, next upgradeProposal, reviewed string) (upgradeIssuerHead, error) {
	if upgradeReviewExpired(ctx) || !next.matchesReview(reviewed) || !next.journalOnly() {
		return upgradeIssuerHead{}, ErrRecoveryRequired
	}
	return w.review(ctx, s, scan, prior, rows, &next, time.Time{})
}

// A state writer requires a separate, authenticated operator review.
// A journal-only reader cannot infer that review from an acknowledgement
// in the plan, even when both the plan and the release are genuine.
func (next upgradeProposal) journalOnly() bool {
	var e upgradePlanEvidence
	return next.Clock != nil && next.Review == "" && len(next.Plan) <= maxJSON && len(next.Observation) <= 128<<10 &&
		decode([]byte(next.Observation), &e) == nil && e.Compat != nil && !e.Compat.Record.HelperStartWritesState
}

// Check the proposal against the pinned node and trust before any witness
// or live observation. Only authenticated history can confirm the reported
// consumption and predecessor. Repeat the authority check after the reads.
func (next upgradeProposal) validAt(s upgradeCurrentSource, now time.Time) bool {
	var plan upgradeJournalPlan
	var e upgradePlanEvidence
	if now.IsZero() || !next.canonicalRecords(&plan, &e) || e.NodeID != s.NodeID ||
		string(e.RuntimeTrust) != s.Initial.RuntimeTrust || e.Compat == nil ||
		plan.Binding.AcknowledgeNoAutomaticRollback != e.Compat.Record.HelperStartWritesState {
		return false
	}
	auth, err := json.Marshal(plan.Authorization)
	return err == nil && validateUpgradePlanAuthority(plan.Binding, auth, e, now) == nil
}

func (next upgradeProposal) matchesReview(reviewed string) bool {
	return next.Review == "" && len(next.Plan) <= maxJSON && len(next.Observation) <= 128<<10 && hash([]byte(next.Plan)) == reviewed
}

// Historical diagnosis checks authority only at the independently supplied
// intent time. It cannot return a current issuer checkpoint.
func (w upgradeIssuerWitness) verifyIntent(ctx context.Context, s upgradeCurrentSource, scan upgradeScanner, prior upgradeIssuerHead, rows []string, plan, reviewed string, proof upgradeHistoricalProof) error {
	_, _, err := w.verifyIntentHistory(ctx, s, scan, prior, rows, plan, reviewed, proof)
	return err
}

// Use the authenticated predecessor and challenged head only to corroborate
// this diagnosis. A historical authorization cannot advance a checkpoint.
// Never expose intermediate pins after a failed second challenge.
func (w upgradeIssuerWitness) verifyIntentHistory(ctx context.Context, s upgradeCurrentSource, scan upgradeScanner, prior upgradeIssuerHead, rows []string, plan, reviewed string, proof upgradeHistoricalProof) (upgradeHistoryPins, upgradeIssuerHead, error) {
	var pins upgradeHistoryPins
	observation, err := json.Marshal(proof.upgradePlanEvidence)
	next := upgradeProposal{Plan: plan, Observation: string(observation), history: &pins}
	if err != nil || proof.IntentTime.IsZero() || !next.matchesReview(reviewed) {
		return upgradeHistoryPins{}, upgradeIssuerHead{}, ErrRecoveryRequired
	}
	head, err := w.review(ctx, s, scan, prior, rows, &next, proof.IntentTime)
	if err != nil {
		return upgradeHistoryPins{}, upgradeIssuerHead{}, err
	}
	return pins, head, nil
}

func (w upgradeIssuerWitness) review(ctx context.Context, s upgradeCurrentSource, scan upgradeScanner, prior upgradeIssuerHead, rows []string, next *upgradeProposal, intent time.Time) (upgradeIssuerHead, error) {
	var zero upgradeIssuerHead
	if upgradeReviewExpired(ctx) || w.Fetch == nil || scan == nil || s.Fetch == nil ||
		(!intent.IsZero() && (next == nil || next.Clock != nil)) ||
		!upgradeID.MatchString(s.NodeID) || len(w.Key) != ed25519.PublicKeySize || !s.boundedPins() ||
		bytes.Equal(w.Key, s.Witness) || rows == nil || len(rows) > 1024 ||
		len(s.Initial.Completion) > maxJSON || len(s.Initial.RuntimeTrust) > maxJSON {
		return zero, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	trust := []byte(s.Initial.RuntimeTrust)
	var keys runtimeTrustDocument
	key := base64.RawURLEncoding.EncodeToString(w.Key)
	if validateRuntimeTrust(trust) != nil || decode(trust, &keys) != nil || keys.NodeID != s.NodeID ||
		key == keys.PublicKey || slices.Contains(keys.RetiredPublicKeys, key) {
		return zero, ErrRecoveryRequired
	}
	// Own every mutable input before the first callback, including publisher
	// pins which the nested journal review will consume only later.
	w.Key = bytes.Clone(w.Key)
	s = s.clonePins()
	rows = slices.Clone(rows)
	for _, archive := range s.Releases {
		if bytes.Equal(w.Key, archive.Key) {
			return zero, ErrRecoveryRequired
		}
	}
	install, trustHash := hash([]byte(s.Initial.Completion)), hash(trust)
	var timer upgradeReviewClock
	if !intent.IsZero() {
		next.Clock = func() time.Time { return intent }
	} else if next != nil {
		timer.clock = next.Clock
		if timer.clock == nil || !next.validAt(s, timer.sample()) || upgradeReviewExpired(ctx) {
			return zero, ErrRecoveryRequired
		}
		next.Clock = timer.sample
	}
	head, err := w.current(ctx, s.NodeID, install, trustHash)
	if err != nil || head.Count != len(rows) {
		return zero, ErrRecoveryRequired
	}
	required, err := s.verifyHistory(ctx, func(snapshot upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		found, err := scan(snapshot, verify)
		return maps.Clone(found), err
	}, next)
	if err != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	var plan upgradeJournalPlan
	var observed upgradePlanEvidence
	var auth []byte
	if next != nil {
		// verifyHistory already checked canonical bytes, including the grant
		// digest, and refused reuse of either the ID or digest. Require that
		// exact pair in addition to all journaled attempts in the unique
		// issuer chain. Only the private copy changes.
		if decode([]byte(next.Plan), &plan) != nil || decode([]byte(next.Observation), &observed) != nil {
			return zero, ErrRecoveryRequired
		}
		auth, err = json.Marshal(plan.Authorization)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		required[plan.Binding.AuthorizationSHA256] = plan.Authorization.Payload.ID
	}
	if verifyUpgradeIssuerHistory(s.NodeID, install, trust, prior, head, rows, required) != nil {
		return zero, ErrRecoveryRequired
	}
	after, err := w.current(ctx, s.NodeID, install, trustHash)
	if err != nil || after != head || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	if next != nil {
		// The outer issuer refresh can outlast the grant or certificate margin.
		now := next.Clock()
		if now.IsZero() || upgradeReviewExpired(ctx) || validateUpgradePlanAuthority(plan.Binding, auth, observed, now) != nil || upgradeReviewExpired(ctx) {
			return zero, ErrRecoveryRequired
		}
		if intent.IsZero() && timer.check(ctx, plan.Authorization.Payload.ExpiresAt, observed.CertificateExpires) != nil {
			return zero, ErrRecoveryRequired
		}
	}
	return head, nil
}
