package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"slices"
	"time"
)

// Parse the original service_upgrade object before converting capabilities
// to maps or JSONB. A pending observation never counts as a terminal report.
type upgradeReport struct {
	Authorization, Plan, Receipt, Outcome string
}

func parseUpgradeReport(raw []byte) (upgradeReport, error) {
	var zero, r upgradeReport
	if len(raw) > 16<<10 {
		return zero, ErrRecoveryRequired
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return zero, ErrRecoveryRequired
	}
	fields := map[string]*string{"authorization_sha256": &r.Authorization, "plan_sha256": &r.Plan, "receipt_sha256": &r.Receipt, "outcome": &r.Outcome}
	for d.More() {
		tok, err := d.Token()
		name, ok := tok.(string)
		dst := fields[name]
		if err != nil || !ok || dst == nil || d.Decode(dst) != nil || *dst == "" {
			return zero, ErrRecoveryRequired
		}
		delete(fields, name)
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') || d.Decode(new(any)) != io.EOF || !validHash(r.Authorization) || !validHash(r.Plan) {
		return zero, ErrRecoveryRequired
	}
	if r.Receipt == "" && r.Outcome == "" {
		return r, nil
	}
	if !validHash(r.Receipt) {
		return zero, ErrRecoveryRequired
	}
	switch r.Outcome {
	case "completed", "rolled_back", "node_unverified", "rollback_failed":
		return r, nil
	default:
		return zero, ErrRecoveryRequired
	}
}

// Compare a report with one already pinned journal head and its exact CP
// envelope. The caller authenticates the reporter, issuer history and whole
// journal independently. A match proves only consistency of these bytes,
// never live file identity, health, settlement, or permission to acknowledge.
func (r upgradeReport) compare(a upgradeReplayAttempt, head string, envelope []byte, records map[string]string) error {
	if r.Outcome != "completed" || len(envelope) == 0 || len(envelope) > 16<<10 || hash(envelope) != r.Authorization ||
		len(records["receipt.json"]) > 16<<10 || head != r.Receipt || hash([]byte(records["receipt.json"])) != head ||
		a.Outcome != r.Outcome || a.Intent.AuthorizationSHA256 != r.Authorization || a.Intent.PlanSHA256 != r.Plan {
		return ErrRecoveryRequired
	}
	var plan upgradeJournalPlan
	if !canonicalUpgradeRecord(records["plan.json"], &plan) {
		return ErrRecoveryRequired
	}
	auth, err := json.Marshal(plan.Authorization)
	if err != nil || !bytes.Equal(auth, envelope) {
		return ErrRecoveryRequired
	}
	return nil
}

// The matching grant can precede the current issuer head. Neither its
// sequence nor the issuer count is the node's journal position.
type upgradeReportIssuerEvidence struct {
	Head           upgradeIssuerHead
	Sequence       int
	CanonicalBytes int
	Envelope       string
	Receipt        string
	InstallSHA256  string
	PublicKey      string
	Report         upgradeReport
}

// compareCurrentReport authenticates both histories around the same scan.
// Require the independently authenticated reporter and a caller-held lock.
// A matching projection conveys no permission to update or acknowledge.
func (w upgradeIssuerWitness) compareCurrentReport(ctx context.Context, s upgradeCurrentSource, scan upgradeScanner, prior upgradeIssuerHead, rows []string, reporter string, raw []byte) error {
	_, err := w.reviewCurrentReportIssuer(ctx, s, scan, prior, rows, reporter, raw)
	return err
}

func (w upgradeIssuerWitness) reviewCurrentReportIssuer(ctx context.Context, s upgradeCurrentSource, scan upgradeScanner, prior upgradeIssuerHead, rows []string, reporter string, raw []byte) (upgradeReportIssuerEvidence, error) {
	var zero upgradeReportIssuerEvidence
	if upgradeReviewExpired(ctx) || scan == nil || reporter != s.NodeID || len(rows) == 0 || len(rows) > 1024 {
		return zero, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	r, err := parseUpgradeReport(raw)
	if err != nil || r.Outcome != "completed" {
		return zero, ErrRecoveryRequired
	}
	rows = slices.Clone(rows)
	// Select only a candidate. The witness verifies the full sequence,
	// signatures and consumed IDs before this function can return success.
	var envelope []byte
	var sequence int
	var receipt string
	left := 16 << 20
	for _, row := range rows {
		var entry upgradeIssuerEntry
		if upgradeReviewExpired(ctx) || len(row) > left || !canonicalUpgradeRecord(row, &entry) {
			return zero, ErrRecoveryRequired
		}
		left -= len(row)
		if hash(entry.Authorization) == r.Authorization {
			if envelope != nil {
				return zero, ErrRecoveryRequired
			}
			envelope = entry.Authorization
			sequence = entry.Sequence
		}
	}
	if envelope == nil {
		return zero, ErrRecoveryRequired
	}
	matched, failed := false, false
	check := func(snapshot upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		if snapshot.HeadSHA256 != r.Receipt {
			return nil, ErrRecoveryRequired
		}
		return scan(snapshot, func(records map[string]string) (upgradeReplayAttempt, error) {
			if failed || matched {
				failed = true
				return upgradeReplayAttempt{}, ErrRecoveryRequired
			}
			a, err := verify(records)
			if err != nil {
				failed = true
				return upgradeReplayAttempt{}, ErrRecoveryRequired
			}
			if a.Intent.AuthorizationSHA256 == r.Authorization {
				if r.compare(a, snapshot.HeadSHA256, envelope, records) != nil {
					failed = true
					return upgradeReplayAttempt{}, ErrRecoveryRequired
				}
				receipt = records["receipt.json"]
				matched = true
			}
			return a, nil
		})
	}
	head, err := w.verify(ctx, s, check, prior, rows)
	var trust runtimeTrustDocument
	if err != nil || failed || !matched || decode([]byte(s.Initial.RuntimeTrust), &trust) != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return upgradeReportIssuerEvidence{
		Head: head, Sequence: sequence, CanonicalBytes: (16 << 20) - left,
		Envelope: string(envelope), Receipt: receipt, InstallSHA256: hash([]byte(s.Initial.Completion)),
		PublicKey: trust.PublicKey, Report: r,
	}, nil
}
