package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"time"
)

// CheckUpgradeQualification checks the selected acceptance and its row hash
// in the administrator's snapshot. The caller checks the current node,
// certificate, epoch and qualification. This does not verify the whole chain.
func CheckUpgradeQualification(ctx context.Context, tx *sql.Tx, node, challenge, generation, digest string, fingerprint []byte, accepted, sampled time.Time) (bool, error) {
	if ctx == nil || tx == nil || node == "" || len(node) > 128 || !rollbackAuditID.MatchString(challenge) ||
		!upgradeDigestPattern.MatchString(generation) || !upgradeDigestPattern.MatchString(digest) ||
		len(fingerprint) != sha256.Size || accepted.IsZero() || sampled.Before(accepted) {
		return false, nil
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	schema := current().Schema
	if schema == "" {
		var err error
		schema, err = sessionSchema(ctx, tx)
		if err != nil {
			return false, err
		}
	}
	t := tablesIn(schema)
	durable, err := durableAuditTables(ctx, tx, t)
	if err != nil {
		return false, err
	}
	if !durable {
		return false, ErrSchema
	}
	// Select by target and challenge before comparing the remaining fields.
	// A second, conflicting account of the same acceptance is ambiguous.
	rows, err := tx.QueryContext(ctx, `SELECT `+rowColumns+` FROM ONLY `+t.events+`
 WHERE target_kind OPERATOR(pg_catalog.=) 'node' AND target_id OPERATOR(pg_catalog.=) $1
 AND action OPERATOR(pg_catalog.=) 'qualification.accept'
 AND (details OPERATOR(pg_catalog.->>) 'challenge_id'::pg_catalog.text) OPERATOR(pg_catalog.=) $2
 AND occurred_at OPERATOR(pg_catalog.>=) $3 AND occurred_at OPERATOR(pg_catalog.<=) $4 LIMIT 2`,
		node, challenge, accepted, sampled)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var events []Row
	for rows.Next() {
		r, err := scanRow(rows)
		if err != nil {
			return false, err
		}
		events = append(events, r)
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	return matchesUpgradeQualification(events, node, challenge, generation, digest, fingerprint, accepted, sampled), nil
}

func matchesUpgradeQualification(events []Row, node, challenge, generation, digest string, fingerprint []byte, accepted, sampled time.Time) bool {
	if len(events) != 1 {
		return false
	}
	r := events[0]
	if r.Seq < 1 || !rollbackAuditID.MatchString(r.EventID) || r.OccurredAt.Before(accepted) || r.OccurredAt.After(sampled) ||
		r.Action != "qualification.accept" || r.Outcome != string(OutcomeSucceeded) ||
		r.ActorKind != string(ActorNode) || r.ActorID != node || r.AuthnMethod != string(AuthnNodeMTLS) ||
		!bytes.Equal(r.NodeCertFingerprint, fingerprint) || r.TargetKind != "node" || r.TargetID != node ||
		r.PlatformAdmin || r.AuthSessionID != "" || r.ReasonCode != "" || r.ProjectID != "" || r.OperationID != "" {
		return false
	}
	v := NewVerifier(r.Seq)
	v.Add(r)
	if v.Failed() {
		return false
	}
	want, err := canonicalDetails(map[string]any{"challenge_id": challenge, "generation_sha256": generation, "receipt_sha256": digest})
	if err != nil {
		return false
	}
	got, err := CanonicalJSON(r.Details)
	return err == nil && bytes.Equal(got, want)
}
