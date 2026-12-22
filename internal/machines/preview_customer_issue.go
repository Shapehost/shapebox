package machines

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

// Only the operator's reviewed assignment can select a customer origin.
// A pending route does not authorize discovery or traffic.
type customerRouteProof struct {
	assignment  customerPreviewAssignment
	reservation customerReservation
	receipt     [32]byte
}

func (s *Store) createCustomerPreview(ctx context.Context, p auth.Principal, project, machine, key string, port uint16, authority customerAuthority, a customerPreviewAssignment, b customerReservation, receipt [32]byte) (PreviewRoute, bool, error) {
	var empty PreviewRoute
	if !text(key, 256) || !commandID.MatchString(machine) || port == 0 {
		return empty, false, ErrInvalid
	}
	// Authorize before consulting the binding. Drop the locks before any
	// operator I/O and repeat both checks in the write transaction.
	if err := s.customerPreviewOwner(ctx, p, project, machine); err != nil {
		return empty, false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if !s.customerProofCurrent(ctx, authority, a, b, receipt, project, a.Origin, b.Generation) {
		return empty, false, ErrConflict
	}
	policy, err := previeworigin.New(a.Dashboard, a.Origin)
	if err != nil {
		return empty, false, ErrConflict
	}
	host, err := policy.RouteHost(project, machine, key)
	if err != nil {
		return empty, false, ErrConflict
	}
	return s.createPreviewRoute(ctx, p, project, machine, key, port, host, &customerRouteProof{a, b, receipt})
}

// Keep the shared digest byte-for-byte unchanged. The customer digest also
// covers the installation, origin, project and generation via the assignment.
func (proof customerRouteProof) digest(request [32]byte) [32]byte {
	data, _ := json.Marshal(struct {
		Domain                       string
		Request, Assignment, Receipt [32]byte
	}{"shapebox/customer-route/v1", request, proof.assignment.commitment(proof.reservation.BindingID), proof.receipt})
	return sha256.Sum256(data)
}

// Bind the discovery challenge to the random route ID and exact request.
func customerRouteChallenge(route string, digest [32]byte) string {
	h := sha256.Sum256(append([]byte("shapebox/customer-discovery/v1\x00"+route), digest[:]...))
	return hex.EncodeToString(h[:16])
}

// The writer owns the project lock. Re-read the exact receipt and latest
// generation before considering either a new route or a replay.
func (proof customerRouteProof) deadline(ctx context.Context, tx *sql.Tx, project string) (time.Time, error) {
	a, b := proof.assignment, proof.reservation
	verified, until, err := customerProofWindow(ctx, tx, a, b, proof.receipt, project)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrConflict
	}
	if err != nil {
		return time.Time{}, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return time.Time{}, err
	}
	if now.Unix() < verified || now.Unix() >= until || until > a.Expires.Unix() {
		return time.Time{}, ErrConflict
	}
	return time.Unix(until, 0), nil
}

func (s *Store) customerPreviewOwner(ctx context.Context, p auth.Principal, project, machine string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = terminalPrincipal(ctx, tx, p, project); err != nil {
		return err
	}
	if err = machineInProject(ctx, tx, project, machine); err != nil {
		return err
	}
	return tx.Commit()
}
