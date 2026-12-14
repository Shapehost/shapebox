package audit

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"time"
)

// EnrollmentHistory describes a single reservation while its ticket row is
// locked. Consumption and cancellation are mutually exclusive.
type EnrollmentHistory struct {
	TicketID, NodeID, Issuer          string
	TTLSeconds                        int64
	IssuedAt, ConsumedAt, CancelledAt time.Time
	Fingerprint, CSRHash              []byte
	CancelledBy, Reason               string
}

// MatchesEnrollment checks only the selected rows and their hashes. It is
// neither a full chain verification nor an external anchor. The ticket lock
// serializes legitimate writers, so this read never locks the chain head.
func MatchesEnrollment(ctx context.Context, tx *sql.Tx, h EnrollmentHistory) (bool, error) {
	schema := current().Schema
	if schema == "" {
		var err error
		schema, err = sessionSchema(ctx, tx)
		if err != nil {
			return false, err
		}
	}
	t := tablesIn(schema)
	rows, err := tx.QueryContext(ctx, `SELECT `+rowColumns+` FROM `+t.events+`
 WHERE (target_kind='ticket' AND target_id=$1 AND action IN ('enrollment.ticket.issue','enrollment.ticket.cancel'))
 OR (target_kind='node' AND target_id=$2 AND action='enrollment.redeem')
 ORDER BY seq LIMIT 3`, h.TicketID, h.NodeID)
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
		v := NewVerifier(r.Seq)
		v.Add(r)
		if v.Failed() || r.Outcome != string(OutcomeSucceeded) || r.ProjectID != "" || r.OperationID != "" {
			return false, nil
		}
		r.Details, err = CanonicalJSON(r.Details)
		if err != nil {
			return false, err
		}
		events = append(events, r)
	}
	if err = rows.Err(); err != nil {
		return false, err
	}
	if len(events) == 0 || len(events) > 2 {
		return false, nil
	}
	issue := events[0]
	details, err := canonicalDetails(map[string]any{"reserved_node_id": h.NodeID, "ttl_seconds": h.TTLSeconds})
	if err != nil {
		return false, err
	}
	if issue.Action != "enrollment.ticket.issue" || issue.ActorKind != "user" || !issue.PlatformAdmin || issue.ActorID != h.Issuer ||
		len(issue.NodeCertFingerprint) != 0 || issue.ReasonCode != "" || !bytes.Equal(issue.Details, details) || issue.OccurredAt.Before(h.IssuedAt) {
		return false, nil
	}
	if h.ConsumedAt.IsZero() && h.CancelledAt.IsZero() {
		return len(events) == 1, nil
	}
	if len(events) != 2 || !h.ConsumedAt.IsZero() && !h.CancelledAt.IsZero() {
		return false, nil
	}
	end := events[1]
	if !h.CancelledAt.IsZero() {
		return end.Action == "enrollment.ticket.cancel" && end.ActorKind == "user" && end.PlatformAdmin && end.ActorID == h.CancelledBy &&
			len(end.NodeCertFingerprint) == 0 && end.ReasonCode == h.Reason && string(end.Details) == "{}" &&
			!h.CancelledAt.Before(issue.OccurredAt) && !end.OccurredAt.Before(h.CancelledAt), nil
	}
	details, err = canonicalDetails(map[string]any{"ticket_id": h.TicketID, "csr_sha256": hex.EncodeToString(h.CSRHash)})
	if err != nil {
		return false, err
	}
	return end.Action == "enrollment.redeem" && end.ActorKind == "node" && !end.PlatformAdmin && end.ActorID == h.NodeID &&
		end.AuthnMethod == "ticket" && end.ReasonCode == "" && bytes.Equal(end.NodeCertFingerprint, h.Fingerprint) && bytes.Equal(end.Details, details) &&
		!h.ConsumedAt.Before(issue.OccurredAt) && !end.OccurredAt.Before(h.ConsumedAt), nil
}
