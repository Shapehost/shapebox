package auth

import (
	"context"
	"errors"
)

// ErrNotReady reports that the authoritative database cannot currently accept
// durable mutations. Callers must fail closed rather than serve stale success.
var ErrNotReady = errors.New("control-plane database not ready")

// Ready verifies that PostgreSQL is reachable and writable: not a hot standby
// in recovery, and the probe's own transaction is not read-only. The second
// check catches a role or database configured with
// default_transaction_read_only=on, where every mutation would fail although
// the server is a primary. It reads no tenant data and performs no writes.
func (s *Service) Ready(ctx context.Context) error {
	if s == nil || s.db == nil {
		return ErrNotReady
	}
	var writable bool
	if err := s.db.QueryRowContext(ctx, `SELECT NOT pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off'`).Scan(&writable); err != nil || !writable {
		return ErrNotReady
	}
	return nil
}
