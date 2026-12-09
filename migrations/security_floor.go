package migrations

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// Control-plane security floor, slice A3 of docs/design/release-anti-rollback.md
// (REL-05), report only. Migration 0083 keeps one row with the highest release
// security epoch whose control plane has started on this database.

// BelowSecurityFloorCode is the typed code of a start below the floor.
const BelowSecurityFloorCode = "below_security_floor"

// MaxSecurityEpoch bounds the floor (migration 0083's CHECK).
const MaxSecurityEpoch = 65535

// SecurityFloorObservation is the result of one start check.
type SecurityFloorObservation struct {
	// Epoch is the starting binary's compiled epoch.
	Epoch int `json:"epoch"`
	// Floor is the floor after the check: raised to Epoch, or unchanged.
	Floor int `json:"floor"`
	// Raised means this start raised the floor.
	Raised bool `json:"raised"`
}

// WouldRefuse reports whether an enforcing control plane (slice A4) would refuse
// this start.
func (o SecurityFloorObservation) WouldRefuse() bool { return o.Epoch < o.Floor }

// Message is the one log line for a start an enforcing control plane would refuse,
// or "".
func (o SecurityFloorObservation) Message() string {
	if !o.WouldRefuse() {
		return ""
	}
	return fmt.Sprintf("%s: control-plane security epoch %d is below the database's security floor %d; an enforcing control plane would refuse to start (report only, REL-05 A3)", BelowSecurityFloorCode, o.Epoch, o.Floor)
}

// ApplyAndObserveSecurityFloor is Apply followed, in the same transaction and under
// the same advisory lock, by the start check of design §3.2: it raises the floor to
// epoch if that is higher and never lowers it. Concurrent starts serialize on the
// lock, so the floor ends at the highest epoch that started. In this slice a start
// below the floor is reported, not refused.
func ApplyAndObserveSecurityFloor(ctx context.Context, db *sql.DB, epoch int) (SecurityFloorObservation, error) {
	if epoch < 0 || epoch > MaxSecurityEpoch {
		return SecurityFloorObservation{}, errors.New("security epoch out of range")
	}
	var o SecurityFloorObservation
	err := applyWith(ctx, db, migrationPlan(), func(ctx context.Context, tx *sql.Tx) error {
		var e error
		o, e = observeSecurityFloor(ctx, tx, epoch)
		return e
	})
	if err != nil {
		return SecurityFloorObservation{}, err
	}
	return o, nil
}

func observeSecurityFloor(ctx context.Context, tx *sql.Tx, epoch int) (SecurityFloorObservation, error) {
	o := SecurityFloorObservation{Epoch: epoch}
	// FOR UPDATE keeps the read and the raise one step even without the advisory
	// lock (shapebox bootstrap and the control plane share it anyway).
	if err := tx.QueryRowContext(ctx, `SELECT security_floor FROM release_security_floor WHERE id=1 FOR UPDATE`).Scan(&o.Floor); err != nil {
		return o, fmt.Errorf("read security floor: %w", err)
	}
	if epoch <= o.Floor {
		return o, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE release_security_floor SET security_floor=$1,raised_at=clock_timestamp() WHERE id=1`, epoch); err != nil {
		return o, fmt.Errorf("raise security floor: %w", err)
	}
	o.Floor, o.Raised = epoch, true
	return o, nil
}

// SecurityFloorStatus is the read-only status of the floor row.
type SecurityFloorStatus struct {
	Floor    int    `json:"floor"`
	RaisedAt string `json:"raised_at"`
}

// ReadSecurityFloor reads the floor without changing it. It fails on a database
// without migration 0083.
func ReadSecurityFloor(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (SecurityFloorStatus, error) {
	var s SecurityFloorStatus
	err := q.QueryRowContext(ctx, `SELECT security_floor,to_char(raised_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"') FROM release_security_floor WHERE id=1`).Scan(&s.Floor, &s.RaisedAt)
	return s, err
}
