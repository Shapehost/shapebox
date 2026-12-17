package machines

import (
	"context"
	"database/sql"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

type customerResolver func(context.Context, string) (customerAuthority, customerRouteProof, error)

type customerWake struct {
	key, host string
	port      uint16
	proof     customerRouteProof
}

// Resolve only an authorized project's configuration. No database locks or
// connections span either call to the operator.
func (s *Store) wakeCustomerPreview(ctx context.Context, p auth.Principal, project, machine, key string, port uint16, resolve customerResolver) (WakeResult, error) {
	if !text(key, 256) || !commandID.MatchString(machine) || port == 0 {
		return WakeResult{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := s.customerPreviewOwner(ctx, p, project, machine); err != nil {
		return WakeResult{}, err
	}
	if resolve == nil {
		return WakeResult{}, ErrConflict
	}
	authority, proof, err := resolve(ctx, project)
	if err != nil {
		return WakeResult{}, ErrConflict
	}
	if err = s.customerPreviewOwner(ctx, p, project, machine); err != nil {
		return WakeResult{}, err
	}
	a, b := proof.assignment, proof.reservation
	if !s.customerProofCurrent(ctx, authority, a, b, proof.receipt, project, a.Origin, b.Generation) {
		return WakeResult{}, ErrConflict
	}
	policy, err := previeworigin.New(a.Dashboard, a.Origin)
	if err != nil {
		return WakeResult{}, ErrConflict
	}
	host, err := policy.RouteHost(project, machine, key)
	if err != nil || !validPreviewHost(host) {
		return WakeResult{}, ErrInvalid
	}
	return s.wake(ctx, p, project, machine, &customerWake{key, host, port, proof})
}

// A suspended machine cannot replay a route from its old runtime. Check
// the key and host under the same project lock used by route admission.
func (w *customerWake) validate(ctx context.Context, tx *sql.Tx, p auth.Principal, project, machine string, running bool) (time.Time, error) {
	if err := lockPreviewProjectShared(ctx, tx, project); err != nil {
		return time.Time{}, err
	}
	var old string
	err := tx.QueryRowContext(ctx, "SELECT id FROM preview_routes WHERE project_id=$1 AND request_key=$2", project, w.key).Scan(&old)
	switch err {
	case nil:
		if !running {
			return time.Time{}, ErrConflict
		}
		r, err := loadLivePreview(ctx, tx, p, project, machine, old, &w.proof)
		if err != nil {
			return time.Time{}, err
		}
		if r.ExpectedHost != w.host || r.Discovery.Port != w.port {
			return time.Time{}, ErrConflict
		}
		return r.ExpiresAt, nil
	case sql.ErrNoRows:
	default:
		return time.Time{}, err
	}
	if err = sessionKeyPruned(ctx, tx, "preview", project, w.key); err != nil {
		return time.Time{}, err
	}
	if err = execLock(ctx, tx, "preview-host:"+w.host); err != nil {
		return time.Time{}, err
	}
	var taken bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM preview_routes WHERE expected_host=$1)
 OR EXISTS(SELECT FROM session_record_tombstones WHERE preview_host=$1)`, w.host).Scan(&taken); err != nil {
		return time.Time{}, err
	}
	if taken {
		return time.Time{}, ErrConflict
	}
	return w.proof.deadline(ctx, tx, project)
}
