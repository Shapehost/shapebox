package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

// A reservation is pending. It cannot authorize DNS changes, discovery or traffic.
type customerReservation struct {
	BindingID  string
	Generation int64
}

// customerPreviewAssignment is one static operator assignment for the next
// generation. Load it independently of the project request and keep it fixed
// for the transaction. It authorizes a pending claim only, never activation.
type customerPreviewAssignment struct {
	// Revision identifies the operator-reviewed configuration snapshot.
	Revision                                         [32]byte
	Installation                                     [32]byte
	Dashboard, Shared, Project, Origin, Registration string
	Generation                                       int64
	Expires                                          time.Time
}

// Match exact canonical origins, including ports. Recompute the registration
// independently so a suffix change cannot silently widen the assignment.
func (a customerPreviewAssignment) matches(installation [32]byte, dashboard, shared, project, origin, registration string, generation int64) bool {
	return a.Revision != [32]byte{} && a.Installation == installation && a.Dashboard == dashboard && a.Shared == shared &&
		a.Project == project && a.Origin == origin && a.Registration == registration &&
		a.Generation == generation && !a.Expires.IsZero()
}

// Commit the entire assignment to this binding. Encode the instant without
// a time zone or process-local monotonic clock. Only the SQL deadline check
// rounds down to microseconds. A change of even one nanosecond needs a rebind.
func (a customerPreviewAssignment) commitment(binding string) [32]byte {
	data := []byte("shapebox/customer-preview-assignment/v1\x00")
	data = append(data, a.Revision[:]...)
	data = append(data, a.Installation[:]...)
	for _, field := range []string{binding, a.Dashboard, a.Shared, a.Project, a.Origin, a.Registration} {
		data = binary.BigEndian.AppendUint64(data, uint64(len(field)))
		data = append(data, field...)
	}
	data = binary.BigEndian.AppendUint64(data, uint64(a.Generation))
	data = binary.BigEndian.AppendUint64(data, uint64(a.Expires.Unix()))
	data = binary.BigEndian.AppendUint32(data, uint32(a.Expires.Nanosecond()))
	return sha256.Sum256(data)
}

// The installation fingerprint and both operator origins must come from
// trusted configuration. Keep this internal until the operator review,
// proof, withdrawal and upgrade paths can enforce the same generation.
func (s *Store) reserveCustomerPreview(ctx context.Context, p auth.Principal, installation [32]byte, dashboard, shared, project, origin string, expectedGeneration int64, assignment customerPreviewAssignment) (customerReservation, error) {
	var zero customerReservation
	if installation == [32]byte{} || !commandID.MatchString(project) || expectedGeneration < 0 || expectedGeneration >= 1<<53-1 {
		return zero, ErrInvalid
	}
	if !text(p.User.ID, 128) || !text(p.SessionID, 128) {
		return zero, ErrUnauthorized
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()

	// Lock the project before membership, as in provisioning. The operator
	// role can create a route but cannot reserve a registration.
	var expires time.Time
	var found string
	if err = tx.QueryRowContext(ctx, "SELECT id FROM auth_users WHERE id=$1 AND disabled_at IS NULL FOR SHARE", p.User.ID).Scan(&found); err != nil {
		return zero, customerReservationAuthError(err)
	}
	if err = tx.QueryRowContext(ctx, "SELECT expires_at FROM auth_sessions WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp() FOR SHARE", p.SessionID, p.User.ID).Scan(&expires); err != nil {
		return zero, customerReservationAuthError(err)
	}
	if err = tx.QueryRowContext(ctx, "SELECT id FROM projects WHERE id=$1 FOR SHARE", project).Scan(&found); err != nil {
		return zero, customerReservationAuthError(err)
	}
	if err = tx.QueryRowContext(ctx, "SELECT role FROM project_memberships WHERE project_id=$1 AND user_id=$2 AND role IN ('owner','admin') FOR SHARE", project, p.User.ID).Scan(&found); err != nil {
		return zero, customerReservationAuthError(err)
	}

	registration, err := previeworigin.CustomerRegistration(dashboard, shared, origin)
	if err != nil {
		return zero, ErrInvalid
	}
	if err = execLock(ctx, tx, "preview-project:"+project); err != nil {
		return zero, err
	}
	// Registrations can gain or lose labels across suffix list versions.
	// Serialize names that can overlap even when two binaries derive
	// different keys. Unrelated top-level domains do not share this lock.
	if err = execLock(ctx, tx, "preview-registration:"+registration[strings.LastIndexByte(registration, '.')+1:]); err != nil {
		return zero, err
	}
	if !assignment.matches(installation, dashboard, shared, project, origin, registration, expectedGeneration+1) {
		return zero, ErrUnauthorized
	}
	// Use the tighter deadline for both the locked check and the final
	// audit update, even if a later insert blocks. Round down to SQL precision.
	if deadline := assignment.Expires.Truncate(time.Microsecond); deadline.Before(expires) {
		expires = deadline
	}
	var checked time.Time
	if err = tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&checked); err != nil {
		return zero, err
	}
	if !checked.Before(expires) {
		return zero, ErrUnauthorized
	}

	var previous []byte
	var generation int64
	err = tx.QueryRowContext(ctx, "SELECT installation,generation FROM preview_customer_reservations WHERE project_id=$1 ORDER BY generation DESC LIMIT 1", project).Scan(&previous, &generation)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	if generation != expectedGeneration || (generation > 0 && !bytes.Equal(previous, installation[:])) {
		return zero, ErrConflict
	}

	// Keep old claims even after a project rebinds. A changed suffix
	// boundary requires reconciliation. Never replace a parent with a
	// descendant or the reverse, including across different ports.
	var overlap bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS (
 SELECT FROM preview_customer_sites
 WHERE right(registration,length($1)+1)='.'||$1
 OR right($1,length(registration)+1)='.'||registration
 ) OR EXISTS (
 SELECT FROM (SELECT split_part(substr(origin,9),':',1) AS previous
 FROM preview_customer_reservations WHERE registration=$1) history
 CROSS JOIN (SELECT split_part(substr($2::text,9),':',1) AS candidate) request
 WHERE right(previous,length(candidate)+1)='.'||candidate
 OR right(candidate,length(previous)+1)='.'||previous
 )`, registration, origin).Scan(&overlap)
	if err != nil {
		return zero, err
	}
	if overlap {
		return zero, ErrConflict
	}

	if _, err = tx.ExecContext(ctx, "INSERT INTO preview_customer_sites(registration,project_id,installation) VALUES($1,$2,$3) ON CONFLICT(registration) DO NOTHING", registration, project, installation[:]); err != nil {
		return zero, err
	}
	binding, err := id()
	if err != nil {
		return zero, err
	}
	next := customerReservation{binding, generation + 1}
	commitment := assignment.commitment(binding)
	result, err := tx.ExecContext(ctx, `INSERT INTO preview_customer_reservations
 (binding_id,project_id,installation,registration,generation,origin,actor_id,assignment_hash)
 SELECT $1,project_id,installation,registration,$2,$3,$4,$8 FROM preview_customer_sites
 WHERE registration=$5 AND project_id=$6 AND installation=$7
 ON CONFLICT DO NOTHING`, binding, next.Generation, origin, p.User.ID, registration, project, installation[:], commitment[:])
	if err != nil {
		return zero, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, ErrConflict
	}
	event := audit.User(p.User.ID, "preview.customer.reserve", audit.OutcomeSucceeded).Target(project, binding).
		Authn(audit.AuthnSession, p.SessionID).With("generation", next.Generation).WithCommitWindow(checked, expires)
	if err = audit.RecordAndCommit(ctx, tx, event); errors.Is(err, audit.ErrCommitWindow) {
		return zero, ErrUnauthorized
	} else if err != nil {
		return zero, err
	}
	return next, nil
}

func customerReservationAuthError(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUnauthorized
	}
	return err
}
