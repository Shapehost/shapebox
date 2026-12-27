package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"time"
)

// AuthorizeStart issues a fresh bounded capability only after revalidating live
// assignment authority. Historical delivery receipts alone never authorize starts.
func (s *Store) AuthorizeStart(ctx context.Context, leaf *x509.Certificate, operation, hash string) (executiongrant.Grant, error) {
	var empty executiongrant.Grant
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) {
		return empty, ErrInvalid
	}
	if s.signer == nil {
		return empty, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return empty, e
	}
	c, e := loadCommand(ctx, tx, node, operation)
	if e != nil {
		if a := authenticate(ctx, tx, leaf, node); a != nil {
			return empty, a
		}
		return empty, e
	}
	if c.SHA256() != hash {
		if a := authenticate(ctx, tx, leaf, node); a != nil {
			return empty, a
		}
		return empty, ErrConflict
	}
	if e = deliveryAuthority(ctx, tx, leaf, c); e != nil {
		if a := authenticate(ctx, tx, leaf, node); a != nil {
			return empty, a
		}
		return empty, e
	}
	if e = publicationRestoreAbortAbsent(ctx, tx, c); e != nil {
		return empty, e
	}
	var receivedHash string
	e = tx.QueryRowContext(ctx, `SELECT command_sha256 FROM machine_command_receipts WHERE operation_id=$1 AND assignment_id=$2 AND node_id=$3`, operation, c.AssignmentID, node).Scan(&receivedHash)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, ErrConflict
	}
	if e != nil {
		return empty, e
	}
	if receivedHash != hash {
		return empty, ErrConflict
	}
	if e := rebootUnfenced(ctx, tx, c.MachineID); e != nil {
		return empty, e
	}
	// Lock waits can outlast the certificate overlap or heartbeat window.
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return empty, e
	}
	if e = snapshotNodeReady(ctx, tx, c); e != nil {
		return empty, e
	}
	grant, e := s.signer.Sign(hash, node, c.NodeGeneration, operation, time.Now())
	if e != nil {
		return empty, e
	}
	if e = tx.Commit(); e != nil {
		return empty, e
	}
	return grant, nil
}
