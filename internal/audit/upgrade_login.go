package audit

import (
	"context"
	"database/sql"
	"time"
)

// UpgradeLoginSession resolves a reviewed administrator login to its
// non-bearer session ID. Check the selected row and its hash only. The
// caller independently selects the event and checks current authorization.
func UpgradeLoginSession(ctx context.Context, tx *sql.Tx, actor, eventID string) (string, time.Time, error) {
	var zero time.Time
	if ctx == nil || tx == nil || actor == "" || eventID == "" {
		return "", zero, sql.ErrNoRows
	}
	schema := current().Schema
	if schema == "" {
		var err error
		schema, err = sessionSchema(ctx, tx)
		if err != nil {
			return "", zero, err
		}
	}
	t := tablesIn(schema)
	durable, err := durableAuditTables(ctx, tx, t)
	if err != nil {
		return "", zero, err
	}
	if !durable {
		return "", zero, ErrSchema
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+rowColumns+` FROM ONLY `+t.events+`
 WHERE event_id OPERATOR(pg_catalog.=) $1 LIMIT 2`, eventID)
	if err != nil {
		return "", zero, err
	}
	defer rows.Close()
	var login Row
	for rows.Next() {
		if login.Seq != 0 {
			return "", zero, sql.ErrNoRows
		}
		login, err = scanRow(rows)
		if err != nil {
			return "", zero, err
		}
	}
	if err := rows.Err(); err != nil {
		return "", zero, err
	}
	if login.Seq < 1 || login.EventID != eventID || login.Action != "auth.login" || login.Outcome != string(OutcomeSucceeded) ||
		login.ActorKind != "user" || login.ActorID != actor || !login.PlatformAdmin || login.TargetKind != "session" ||
		login.AuthSessionID == "" || login.TargetID != login.AuthSessionID || len(login.NodeCertFingerprint) != 0 ||
		login.ProjectID != "" || login.OperationID != "" || login.ReasonCode != "" || string(login.Details) != "{}" {
		return "", zero, sql.ErrNoRows
	}
	switch AuthnMethod(login.AuthnMethod) {
	case AuthnPassword, AuthnOIDC, AuthnBootstrap:
	default:
		return "", zero, sql.ErrNoRows
	}
	v := NewVerifier(login.Seq)
	v.Add(login)
	if v.Failed() {
		return "", zero, sql.ErrNoRows
	}
	return login.AuthSessionID, login.OccurredAt, nil
}
