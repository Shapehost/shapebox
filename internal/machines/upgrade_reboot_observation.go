package machines

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// RebootObservationScope comes from the independently authenticated first
// installation and interrupted grant. No field comes from the new heartbeat.
type RebootObservationScope struct {
	Node, Schema, InstallSHA256, IssuerHeadSHA256, AuthorizationSHA256, SourceGeneration string
	Certificate                                                                          [32]byte
	CertificateExpires                                                                   time.Time
}

var rebootObservationSchema = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// ValidRebootSchema restricts both endpoints to one named application schema.
func ValidRebootSchema(schema string) bool {
	return rebootObservationSchema.MatchString(schema) && !strings.HasPrefix(schema, "pg_") && schema != "information_schema"
}

// Valid checks structure only. The supervisor authenticates the pins.
func (s RebootObservationScope) Valid() bool {
	return commandID.MatchString(s.Node) && ValidRebootSchema(s.Schema) &&
		commandHash.MatchString(s.InstallSHA256) && commandHash.MatchString(s.IssuerHeadSHA256) &&
		commandHash.MatchString(s.AuthorizationSHA256) && commandHash.MatchString(s.SourceGeneration) &&
		s.Certificate != [32]byte{} && !s.CertificateExpires.IsZero() && s.CertificateExpires.Location() == time.UTC
}

// RebootObservation preserves the PostgreSQL text of both JSONB documents.
// The supervisor compares the original baseline and the first new heartbeat
// against the installed services. A pending observation proves no acceptance.
type RebootObservation struct {
	At, Heartbeat                         time.Time
	Sequence, Epoch                       int64
	Generation, Invocation                string
	Capabilities                          []byte
	Challenge, Digest                     string
	Issued, Expires, Accepted, ValidUntil sql.NullTime
	Receipt                               []byte
}

// Check every relation used below, including negative checks for allocations.
// A temporary table or another schema in the search path must not supply one.
const rebootObservationDatabase = `WITH required(rel) AS (VALUES
 ('nodes'),('node_certificates'),('node_capacities'),('node_maintenance_transitions'),
 ('node_qualifications'),('node_upgrade_heads'),('node_service_upgrades'),('node_upgrade_outcomes'),
 ('machines'),('machine_reservations'),('machine_checkpoint_reservations'),
 ('snapshot_reservations'),('snapshot_publication_reservations'))
 SELECT pg_catalog.current_schema()::text=$1 AND current_user=session_user
 AND NOT pg_catalog.pg_is_in_recovery() AND pg_catalog.current_setting('transaction_read_only')='on'
 AND pg_catalog.current_setting('transaction_isolation')='repeatable read'
 AND NOT EXISTS (SELECT FROM required r WHERE NOT EXISTS (
   SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
   WHERE n.nspname=$1 AND c.relname=r.rel::name AND c.relkind='r' AND c.relpersistence='p'
   AND pg_catalog.pg_table_is_visible(c.oid)))`

// Only the first grant, on a continuously cordoned node with no tenant
// allocations. A changed generation voids that grant in the heartbeat
// transaction. Neither the old nor the new observation can be a settlement.
const rebootObservationQuery = `WITH seen AS MATERIALIZED (SELECT pg_catalog.clock_timestamp() AS at)
 SELECT seen.at,n.last_heartbeat_at,n.last_sequence,n.qualification_epoch,n.reported_generation,
 n.capabilities::text,COALESCE(q.id,''),COALESCE(q.receipt_sha256,''),
 q.issued_at,q.expires_at,q.accepted_at,q.valid_until,q.receipt::text,
 encode(h.key_id,'hex'),u.issued_at,u.expires_at,o.voided_at,COALESCE(o.void_reason,''),count(*) OVER ()
 FROM ONLY nodes n CROSS JOIN seen
 JOIN ONLY node_certificates c ON c.node_id=n.id AND c.fingerprint=n.cert_fingerprint
 JOIN ONLY node_capacities d ON d.node_id=n.id AND d.maintenance AND NOT d.drain_only
 JOIN LATERAL (SELECT to_mode,created_at FROM ONLY node_maintenance_transitions
   WHERE node_id=n.id ORDER BY sequence DESC LIMIT 1) m ON m.to_mode='cordoned'
 JOIN ONLY node_upgrade_heads h ON h.node_id=n.id AND h.install_receipt_sha256=decode($4,'hex')
 JOIN ONLY node_service_upgrades u ON u.node_id=n.id AND u.install_receipt_sha256=h.install_receipt_sha256 AND u.sequence=h.sequence
 JOIN ONLY node_upgrade_outcomes o ON o.node_id=n.id AND o.install_receipt_sha256=h.install_receipt_sha256 AND o.sequence=h.sequence
 LEFT JOIN ONLY node_qualifications q ON q.node_id=n.id AND q.epoch=n.qualification_epoch
 WHERE n.id=$1 AND n.revoked_at IS NULL AND n.state='Validating' AND n.upgrade_heartbeat IS NULL
 AND c.status='active' AND c.fingerprint=$2 AND c.serial=n.cert_serial AND c.not_after=n.cert_not_after
 AND c.not_after=$3 AND c.not_before=n.cert_not_before AND c.not_before<=n.last_heartbeat_at AND c.not_after>seen.at
 AND octet_length(n.capabilities::text)<=16384 AND m.created_at<=u.issued_at
 AND h.sequence=1 AND h.head_sha256=decode($5,'hex') AND u.envelope_sha256=decode($6,'hex')
 AND u.generation_sha256=decode($7,'hex') AND o.expired_at IS NULL AND o.reported_at IS NULL
 AND o.receipt IS NULL AND o.report_sha256 IS NULL AND o.authorization_state IS NULL
 AND NOT EXISTS (SELECT FROM ONLY node_upgrade_heads WHERE node_id=n.id AND install_receipt_sha256<>h.install_receipt_sha256)
 AND NOT EXISTS (SELECT FROM ONLY machines WHERE node_id=n.id)
 AND NOT EXISTS (SELECT FROM ONLY machine_reservations WHERE node_id=n.id)
 AND NOT EXISTS (SELECT FROM ONLY machine_checkpoint_reservations WHERE node_id=n.id)
 AND NOT EXISTS (SELECT FROM ONLY snapshot_reservations WHERE node_id=n.id)
 AND NOT EXISTS (SELECT FROM ONLY snapshot_publication_reservations WHERE node_id=n.id)
 AND (q.id IS NULL OR (q.generation_sha256=n.reported_generation AND q.retired_at IS NULL))
 AND ((q.accepted_at IS NULL AND n.qualification_id IS NULL AND n.qualification_valid_until IS NULL)
 OR (q.accepted_at IS NOT NULL AND n.qualification_id=q.id AND n.qualification_valid_until=q.valid_until
 AND octet_length(q.receipt::text)<=65536)) LIMIT 1`

type rebootObservedGrant struct {
	issued, expires time.Time
	voided          sql.NullTime
	reason          string
}

func (g rebootObservedGrant) matches(r RebootObservation, source string) bool {
	if g.issued.IsZero() || r.At.Before(g.issued) || !r.At.Before(g.expires) {
		return false
	}
	if r.Generation == source {
		return !g.voided.Valid && g.reason == ""
	}
	return g.voided.Valid && g.reason == "generation_changed" && !r.Heartbeat.Before(g.issued) &&
		!g.voided.Time.Before(r.Heartbeat) && !g.voided.Time.After(r.At)
}

// ReadRebootObservation uses the supervisor's verified control-plane pool.
// The caller checks the runtime role, migration ledger and grant signature,
// and brackets each sample with live installation checks. No report is sent.
func ReadRebootObservation(ctx context.Context, db *sql.DB, s RebootObservationScope) (RebootObservation, error) {
	var zero, r RebootObservation
	if ctx == nil || db == nil || !s.Valid() {
		return zero, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if !time.Now().Before(s.CertificateExpires) {
		return zero, ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "SET LOCAL row_security=off"); err != nil {
		return zero, err
	}
	var pinned bool
	if err := tx.QueryRowContext(ctx, rebootObservationDatabase, s.Schema).Scan(&pinned); err != nil {
		return zero, err
	}
	if !pinned {
		return zero, ErrConflict
	}
	var key string
	var g rebootObservedGrant
	var count int
	err = tx.QueryRowContext(ctx, rebootObservationQuery, s.Node, s.Certificate[:], s.CertificateExpires,
		s.InstallSHA256, s.IssuerHeadSHA256, s.AuthorizationSHA256, s.SourceGeneration).
		Scan(&r.At, &r.Heartbeat, &r.Sequence, &r.Epoch, &r.Generation, &r.Capabilities, &r.Challenge,
			&r.Digest, &r.Issued, &r.Expires, &r.Accepted, &r.ValidUntil, &r.Receipt,
			&key, &g.issued, &g.expires, &g.voided, &g.reason, &count)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrConflict
	}
	if err != nil {
		return zero, err
	}
	generation, invocation, ok := upgradegrant.ParseQualificationCapabilities(r.Capabilities)
	if count != 1 || !ok || generation != r.Generation || !g.matches(r, s.SourceGeneration) ||
		r.Sequence < 1 || r.Epoch < 1 || r.Heartbeat.IsZero() || r.At.Before(r.Heartbeat) || r.At.After(time.Now().Add(5*time.Second)) {
		return zero, ErrConflict
	}
	r.Invocation = invocation
	// The observed key is only a projection. The pinned canonical entry
	// and envelope digests bind the actual grant, including both timestamps.
	entries, err := readUpgradeHistory(ctx, tx, s.Node, s.InstallSHA256, key)
	if err != nil {
		return zero, err
	}
	if len(entries) != 1 || !r.qualificationMatches(s.SourceGeneration) {
		return zero, ErrConflict
	}
	if r.Accepted.Valid {
		ok, err := audit.CheckUpgradeQualification(ctx, tx, s.Node, r.Challenge, r.Generation, r.Digest, s.Certificate[:], r.Accepted.Time, r.At)
		if err != nil {
			return zero, err
		}
		if !ok {
			return zero, ErrConflict
		}
	}
	if err := tx.Commit(); err != nil {
		return zero, err
	}
	if err := upgradeRestoreDeadline(ctx); err != nil {
		return zero, err
	}
	return r, nil
}

func (r RebootObservation) qualificationMatches(source string) bool {
	changed := r.Generation != source
	if changed && (r.Invocation == "" || !r.At.Before(r.Heartbeat.Add(2*time.Minute))) {
		return false
	}
	if r.Challenge == "" {
		return changed && !r.Issued.Valid && !r.Expires.Valid && !r.Accepted.Valid && !r.ValidUntil.Valid && r.Digest == "" && len(r.Receipt) == 0
	}
	if !commandID.MatchString(r.Challenge) || !r.Issued.Valid || !r.Expires.Valid || r.Issued.Time.After(r.At) ||
		!r.Issued.Time.Before(r.Expires.Time) || changed && r.Issued.Time.Before(r.Heartbeat) {
		return false
	}
	if !r.Accepted.Valid {
		return changed && !r.ValidUntil.Valid && r.Digest == "" && len(r.Receipt) == 0 && r.At.Before(r.Expires.Time)
	}
	if !r.ValidUntil.Valid || !r.At.Before(r.ValidUntil.Time) || r.Accepted.Time.Before(r.Issued.Time) ||
		r.Accepted.Time.After(r.At) || !r.Accepted.Time.Before(r.Expires.Time) {
		return false
	}
	_, err := restartQualificationGeneration(r.Receipt, r.Digest, r.Generation, r.Challenge)
	return err == nil
}
