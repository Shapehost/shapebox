package serviceinstall

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
)

// Private offline adapters. Provision one checkpoint database per scope,
// independently from the issuer, and supply dedicated role-pinned pools.
// No code here provisions storage, writes grants or owns signing keys.
type upgradeIssuerPostgres struct {
	db           *sql.DB
	role, schema string
	prior        upgradeIssuerStatement
}

func (s upgradeIssuerPostgres) valid(ctx context.Context) bool {
	p := s.prior
	return !upgradeReviewExpired(ctx) && s.db != nil && s.role != "" && s.schema != "" &&
		upgradeID.MatchString(p.NodeID) && validHash(p.Installation) && validHash(p.Trust) && validHash(p.Head) &&
		p.Count >= 0 && p.Count <= 1024 && (p.Count != 0 || p.Head == initialUpgradeIssuerHead(p.NodeID, p.Installation).SHA256)
}

func (s upgradeIssuerPostgres) history(ctx context.Context, trust string) (upgradeIssuerStatement, []string, error) {
	var zero upgradeIssuerStatement
	var keys runtimeTrustDocument
	p := s.prior
	if !s.valid(ctx) || len(trust) > maxJSON || hash([]byte(trust)) != p.Trust || validateRuntimeTrust([]byte(trust)) != nil || decode([]byte(trust), &keys) != nil || keys.NodeID != p.NodeID {
		return zero, nil, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	rows, err := machines.ReadUpgradeIssuerSnapshot(ctx, s.db, s.role, s.schema, p.NodeID, p.Installation, keys.PublicKey)
	if err != nil || rows == nil || upgradeReviewExpired(ctx) {
		return zero, nil, ErrRecoveryRequired
	}
	current := p
	current.Count = len(rows)
	current.Head = initialUpgradeIssuerHead(p.NodeID, p.Installation).SHA256
	if len(rows) > 0 {
		current.Head = hash([]byte(rows[len(rows)-1]))
	}
	verifier := upgradeIssuerPublication{prior: p, trust: trust}
	if !verifier.verify(ctx, current, rows) {
		return zero, nil, ErrRecoveryRequired
	}
	return current, rows, nil
}

func (s upgradeIssuerPostgres) retained(ctx context.Context) (upgradeIssuerStatement, error) {
	return s.checkpoint(ctx, nil)
}

// Only the publisher may request an independently reviewed successor.
// Compare both the scope and the original statement before replacing it.
func (s upgradeIssuerPostgres) reserve(ctx context.Context, prior, next upgradeIssuerStatement) error {
	if prior != s.prior || next.Count != prior.Count+1 || next.Count > 1024 ||
		next.NodeID != prior.NodeID || next.Installation != prior.Installation || next.Trust != prior.Trust || !validHash(next.Head) || next.Head == prior.Head {
		return ErrRecoveryRequired
	}
	_, err := s.checkpoint(ctx, &next)
	return err
}

func (s upgradeIssuerPostgres) checkpoint(ctx context.Context, next *upgradeIssuerStatement) (upgradeIssuerStatement, error) {
	var zero, head upgradeIssuerStatement
	if !s.valid(ctx) {
		return zero, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer tx.Rollback()
	// The checkpoint role only has SELECT and UPDATE(head). ACCESS SHARE
	// protects relation identity, not all DDL. The operator must fence
	// schema, policy, trigger, inheritance and role changes for the whole
	// publication/review. These checks detect drift after a restore.
	if _, err = tx.ExecContext(ctx, "LOCK TABLE ONLY reserved IN ACCESS SHARE MODE NOWAIT"); err != nil {
		return zero, ErrRecoveryRequired
	}
	if _, err = tx.ExecContext(ctx, "SET LOCAL row_security=off"); err != nil {
		return zero, ErrRecoveryRequired
	}
	// Check the actual session. A role or database default can undo the
	// cluster's synchronous commit setting after a restore.
	// A restored database can inherit TEMPORARY through PUBLIC. Never accept
	// a different login, a schema owner, or a reservation table owned by it.
	var pinned bool
	if err = tx.QueryRowContext(ctx, `SELECT current_user=session_user AND session_user::text=$1
 AND current_setting('fsync')='on' AND current_setting('full_page_writes')='on'
 AND current_setting('synchronous_commit') IN ('on','remote_apply')
 AND current_schema()::text=$2 AND NOT r.rolsuper AND NOT pg_has_role(r.oid,n.nspowner,'MEMBER')
 AND NOT pg_has_role(r.oid,c.relowner,'MEMBER') AND NOT has_schema_privilege(r.oid,n.oid,'CREATE')
 AND NOT has_database_privilege(session_user,current_database(),'TEMPORARY')
 AND NOT has_table_privilege(r.oid,c.oid,'INSERT,DELETE,TRUNCATE,TRIGGER')
 AND NOT has_any_column_privilege(r.oid,c.oid,'INSERT')
 AND NOT has_column_privilege(r.oid,c.oid,'id','UPDATE')
 AND has_column_privilege(r.oid,c.oid,'head','UPDATE')
 FROM pg_roles r JOIN pg_namespace n ON n.nspname=current_schema()
 JOIN pg_class c ON c.relnamespace=n.oid AND c.relname='reserved'
 WHERE r.rolname=session_user AND c.relkind='r' AND c.relpersistence='p' AND pg_table_is_visible(c.oid)
 AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
 AND NOT EXISTS (SELECT FROM pg_rewrite WHERE ev_class=c.oid)
 AND NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid=c.oid)
 AND NOT EXISTS (SELECT FROM pg_inherits WHERE inhparent=c.oid OR inhrelid=c.oid)`, s.role, s.schema).Scan(&pinned); err != nil || !pinned {
		return zero, ErrRecoveryRequired
	}
	const read = "SELECT head FROM ONLY reserved WHERE id AND octet_length(head)<=1024 AND (SELECT count(*) FROM ONLY reserved)=1 "
	query := read + "FOR SHARE NOWAIT"
	if next != nil {
		query = read + "FOR UPDATE NOWAIT"
	}
	var raw []byte
	if tx.QueryRowContext(ctx, query).Scan(&raw) != nil || json.Unmarshal(raw, &head) != nil {
		return zero, ErrRecoveryRequired
	}
	canonical, err := json.Marshal(head)
	prior := s.prior
	if err != nil || !bytes.Equal(raw, canonical) ||
		head.NodeID != prior.NodeID || head.Installation != prior.Installation || head.Trust != prior.Trust || !validHash(head.Head) ||
		head.Count < prior.Count || head.Count > 1024 || head.Count == prior.Count && head != prior {
		return zero, ErrRecoveryRequired
	}
	if next != nil {
		if head != prior {
			return zero, ErrRecoveryRequired
		}
		encoded, err := json.Marshal(next)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		result, err := tx.ExecContext(ctx, "UPDATE ONLY reserved SET head=$2 WHERE id AND head=$1", raw, encoded)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return zero, ErrRecoveryRequired
		}
		// RowsAffected alone cannot tell us which bytes survived an update.
		var stored []byte
		if tx.QueryRowContext(ctx, read).Scan(&stored) != nil || !bytes.Equal(stored, encoded) {
			return zero, ErrRecoveryRequired
		}
		head = *next
	}
	if upgradeReviewExpired(ctx) || tx.Commit() != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return head, nil
}
