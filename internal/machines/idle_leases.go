package machines

import (
	"context"
	"database/sql"
	"github.com/shapehost/shapebox/internal/auth"
)

const leaseColumns = `id,machine_id,generation,expires_at,released_at`

func scanLease(row scanner) (KeepaliveLease, error) {
	var l KeepaliveLease
	e := row.Scan(&l.ID, &l.MachineID, &l.Generation, &l.ExpiresAt, &l.ReleasedAt)
	return l, e
}

// A lease returned by INSERT or UPDATE is provisional until commit. On a
// lost acknowledgement the caller can read the current lease state.
func commitLease(ctx context.Context, tx *sql.Tx, p auth.Principal, lease KeepaliveLease) (KeepaliveLease, error) {
	// An individual lease row can remain locked past session expiry even
	// after admission through the machine lock.
	if err := checkIdleExpiry(ctx, tx, p); err != nil {
		return KeepaliveLease{}, err
	}
	if err := tx.Commit(); err != nil {
		return KeepaliveLease{}, err
	}
	return lease, nil
}

func (s *Store) AcquireKeepalive(ctx context.Context, p auth.Principal, project, machine, key string, ttl int) (KeepaliveLease, error) {
	var z KeepaliveLease
	if ttl < 30 || ttl > 300 || !text(key, 256) {
		return z, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, e
	}
	defer tx.Rollback()
	if e = lockIdleAction(ctx, tx, p, project, machine); e != nil {
		return z, e
	}
	m, e := idleMachine(ctx, tx, project, machine)
	if e != nil {
		return z, e
	}
	var result KeepaliveLease
	var oldTTL int
	e = tx.QueryRowContext(ctx, `SELECT `+leaseColumns+`,ttl_seconds FROM machine_keepalive_leases WHERE machine_id=$1 AND auth_session_id=$2 AND request_key=$3`, machine, p.SessionID, key).Scan(&result.ID, &result.MachineID, &result.Generation, &result.ExpiresAt, &result.ReleasedAt, &oldTTL)
	if e == nil {
		if oldTTL != ttl {
			return z, ErrConflict
		}
		return commitLease(ctx, tx, p, result)
	}
	if e != sql.ErrNoRows {
		return z, e
	}
	if m.DesiredState != "running" || m.ObservedState != "running" {
		return z, ErrConflict
	}
	// Request-key replay is retained for 24 hours; only already terminal rows
	// beyond that documented window are collected, never live leases.
	if _, e = tx.ExecContext(ctx, `DELETE FROM machine_keepalive_leases WHERE machine_id=$1 AND created_at<clock_timestamp()-interval '24 hours' AND expires_at<clock_timestamp()`, machine); e != nil {
		return z, e
	}
	var retained, live int
	if e = tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE l.generation=$2 AND l.released_at IS NULL AND l.expires_at>clock_timestamp() AND EXISTS(SELECT 1 FROM auth_sessions s JOIN auth_users u ON u.id=s.user_id JOIN project_memberships pm ON pm.user_id=u.id WHERE s.id=l.auth_session_id AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp() AND u.disabled_at IS NULL AND pm.project_id=$3 AND pm.role IN ('owner','admin','operator'))) FROM machine_keepalive_leases l WHERE machine_id=$1`, machine, m.Generation, project).Scan(&retained, &live); e != nil {
		return z, e
	}
	if retained >= 1024 || live >= 32 {
		return z, ErrConflict
	}
	lid, e := id()
	if e != nil {
		return z, e
	}
	result, e = scanLease(tx.QueryRowContext(ctx, `INSERT INTO machine_keepalive_leases(id,machine_id,user_id,auth_session_id,generation,request_key,ttl_seconds,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,LEAST(clock_timestamp()+make_interval(secs=>$7::integer),(SELECT expires_at FROM auth_sessions WHERE id=$4))) RETURNING `+leaseColumns, lid, machine, p.User.ID, p.SessionID, m.Generation, key, ttl))
	if e != nil {
		return z, e
	}
	return commitLease(ctx, tx, p, result)
}
func (s *Store) RenewKeepalive(ctx context.Context, p auth.Principal, project, machine, lease string, ttl int) (KeepaliveLease, error) {
	return s.changeKeepalive(ctx, p, project, machine, lease, ttl, false)
}
func (s *Store) ReleaseKeepalive(ctx context.Context, p auth.Principal, project, machine, lease string) (KeepaliveLease, error) {
	return s.changeKeepalive(ctx, p, project, machine, lease, 0, true)
}
func (s *Store) changeKeepalive(ctx context.Context, p auth.Principal, project, machine, lease string, ttl int, release bool) (KeepaliveLease, error) {
	var z KeepaliveLease
	if !commandID.MatchString(lease) || (!release && (ttl < 30 || ttl > 300)) {
		return z, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, e
	}
	defer tx.Rollback()
	if e = lockIdleAction(ctx, tx, p, project, machine); e != nil {
		return z, e
	}
	m, e := idleMachine(ctx, tx, project, machine)
	if e != nil {
		return z, e
	}
	var result KeepaliveLease
	if release {
		result, e = scanLease(tx.QueryRowContext(ctx, `UPDATE machine_keepalive_leases SET released_at=COALESCE(released_at,clock_timestamp()) WHERE id=$1 AND machine_id=$2 AND auth_session_id=$3 AND user_id=$4 RETURNING `+leaseColumns, lease, machine, p.SessionID, p.User.ID))
	} else {
		if m.DesiredState != "running" || m.ObservedState != "running" {
			return z, ErrConflict
		}
		// PostgreSQL can evaluate the expiry predicate before waiting on a
		// row lock. Lock the owned lease first so the UPDATE uses a fresh clock.
		var lockedID string
		if e = tx.QueryRowContext(ctx, `SELECT id FROM machine_keepalive_leases
			WHERE id=$1 AND machine_id=$2 AND auth_session_id=$3 AND user_id=$4
			AND generation=$5 AND released_at IS NULL FOR UPDATE`, lease, machine, p.SessionID, p.User.ID, m.Generation).Scan(&lockedID); e == sql.ErrNoRows {
			return z, ErrConflict
		} else if e != nil {
			return z, e
		}
		if e = checkIdleExpiry(ctx, tx, p); e != nil {
			return z, e
		}
		result, e = scanLease(tx.QueryRowContext(ctx, `UPDATE machine_keepalive_leases SET expires_at=LEAST(clock_timestamp()+make_interval(secs=>$5::integer),(SELECT expires_at FROM auth_sessions WHERE id=$3)) WHERE id=$1 AND machine_id=$2 AND auth_session_id=$3 AND user_id=$4 AND generation=$6 AND released_at IS NULL AND expires_at>clock_timestamp() RETURNING `+leaseColumns, lease, machine, p.SessionID, p.User.ID, ttl, m.Generation))
	}
	if e == sql.ErrNoRows {
		return z, ErrConflict
	}
	if e != nil {
		return z, e
	}
	return commitLease(ctx, tx, p, result)
}
