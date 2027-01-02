//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01reboot && !ins01rollback && !ins01fleet && !ins01crash

package audit

import (
	"context"
	"database/sql"
	"time"
)

// The query requires maintenance without any tenant allocation in the
// dedicated sbins test database. Accepted evidence must have exactly one
// committed node_mtls audit event for this certificate and receipt. There is
// no upgrade coordination slot and no terminal settlement is inferred.
const ins01RebootHealthQuery = `WITH seen AS MATERIALIZED (SELECT clock_timestamp() AS at)
 SELECT seen.at,n.last_heartbeat_at,n.last_sequence,n.qualification_epoch,n.reported_generation,
 COALESCE(n.capabilities->>'service_invocation_id',''),n.capabilities::text,
 COALESCE(q.id,''),COALESCE(q.receipt_sha256,''),q.issued_at,q.expires_at,q.accepted_at,q.valid_until,q.receipt::text,count(*) OVER ()
 FROM nodes n CROSS JOIN seen
 JOIN node_certificates c ON c.node_id=n.id AND c.fingerprint=n.cert_fingerprint
 JOIN node_capacities d ON d.node_id=n.id
 JOIN node_upgrade_heads h ON h.node_id=n.id AND h.install_receipt_sha256=decode($5,'hex')
 LEFT JOIN node_qualifications q ON q.node_id=n.id AND q.epoch=n.qualification_epoch
 WHERE current_database()='sbins' AND session_user='root' AND current_user=session_user
 AND current_schema()::text=$1 AND NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='on'
 AND n.id=$2 AND n.revoked_at IS NULL AND n.state='Validating' AND n.upgrade_heartbeat IS NULL
 AND c.status='active' AND c.fingerprint=$3 AND c.serial=n.cert_serial AND c.not_after=n.cert_not_after
 AND c.not_after=$4 AND c.not_before<=n.last_heartbeat_at AND c.not_after>seen.at
 AND n.capabilities->>'host_generation_sha256'=n.reported_generation
 AND NOT (n.capabilities ? 'service_upgrade') AND h.sequence=1 AND h.head_sha256=decode($6,'hex')
 AND d.maintenance AND NOT d.drain_only AND NOT EXISTS(SELECT FROM machines) AND NOT EXISTS(SELECT FROM machine_reservations)
 AND (q.id IS NULL OR (q.generation_sha256=n.reported_generation AND q.retired_at IS NULL))
 AND ((q.accepted_at IS NULL AND n.qualification_id IS NULL AND n.qualification_valid_until IS NULL)
 OR (q.accepted_at IS NOT NULL AND n.qualification_id=q.id AND n.qualification_valid_until=q.valid_until
 AND octet_length(q.receipt::text)<=65536 AND 1=(SELECT count(*) FROM audit_events a
 WHERE a.action='qualification.accept' AND a.actor_kind='node' AND a.actor_id=n.id
 AND a.authn_method='node_mtls' AND a.node_cert_fingerprint=c.fingerprint
 AND a.target_kind='node' AND a.target_id=n.id AND a.outcome='succeeded' AND a.occurred_at BETWEEN q.accepted_at AND seen.at
 AND a.details=jsonb_build_object('challenge_id',q.id,'receipt_sha256',q.receipt_sha256,'generation_sha256',n.reported_generation))))
 LIMIT 1`

// INS01RebootHealth reads the installed node's health together with its
// qualification audit evidence in one read-only database snapshot. The
// caller verifies the exact row count before committing the read.
func INS01RebootHealth(ctx context.Context, tx *sql.Tx, schema, node string, certificate [32]byte, expires time.Time, install, head string) *sql.Row {
	return tx.QueryRowContext(ctx, ins01RebootHealthQuery, schema, node, certificate[:], expires, install, head)
}
