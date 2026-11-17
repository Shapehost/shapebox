package auth

import (
	"context"
	"errors"
)

// ErrNotReady reports that the authoritative database cannot currently accept
// durable mutations. Callers must fail closed rather than serve stale success.
var ErrNotReady = errors.New("control-plane database not ready")

// Ready verifies that PostgreSQL is reachable and writable (not a hot standby
// in recovery). It reads no tenant data and performs no writes.
func (s *Service) Ready(ctx context.Context) error {
	if s == nil || s.db == nil {
		return ErrNotReady
	}
	var writable bool
	if err := s.db.QueryRowContext(ctx, `SELECT NOT pg_is_in_recovery()`).Scan(&writable); err != nil || !writable {
		return ErrNotReady
	}
	return nil
}
