package machines

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

// Typed terminal failure of a publication restore (register SNP-56 (a), owner
// decision 2026-12-05). A node reports every failed import of an unstarted
// publication restore with the closed class of SNP-56 (b). Only the classes
// that mean the publication can never be restored count: the publication's
// bytes fail their digest or pin (integrity_mismatch), or its objects are gone
// (store_missing). A failure of any other class (an outage, a timeout, a
// helper or authority error) is recorded as the last class but neither counts
// nor resets the count: a flapping outage between corrupt reads must not keep
// a corrupt restore held, and it is no evidence that the bytes are good. Only
// the restore preparing, or an abort, ends the count.
//
// At the PublicationRestoreTerminalAttempts-th counted failure the report
// requests the ordinary publication restore abort in the same transaction
// (requestPublicationRestoreAbort). The node drains the import, the helper
// removes it under a control-plane grant, and CompletePublicationRestoreAbort
// releases the reservation, staging and reference exactly as for a user
// abort; it then settles the restore operation as failed with the class. No
// new release authority exists: this file only counts and requests.

// PublicationRestoreTerminalAttempts is the number of counted failures that
// makes a restore terminal. Migration 0089 bounds terminal_failures to it.
const PublicationRestoreTerminalAttempts = 5

// PublicationRestoreFailureClasses is the closed class set of
// nodeclient.PublicationRestoreFailureClass (SNP-56 (b)).
var PublicationRestoreFailureClasses = []string{"integrity_mismatch", "store_missing", "store_unreadable", "backend_unavailable", "authority", "helper", "control_plane", "abort", "journal", "timeout", "canceled", "internal"}

// PublicationRestoreTerminalClasses are the classes that count.
var PublicationRestoreTerminalClasses = []string{"integrity_mismatch", "store_missing"}

// PublicationRestoreFailureReport is a node's report of one failed import.
// AttemptID is fresh per failed import; resending it is a replay.
type PublicationRestoreFailureReport struct {
	Version       int    `json:"version"`
	OperationID   string `json:"operation_id"`
	CommandSHA256 string `json:"command_sha256"`
	AttemptID     string `json:"attempt_id"`
	Class         string `json:"class"`
}

func (r PublicationRestoreFailureReport) valid() bool {
	return r.Version == 1 && commandID.MatchString(r.OperationID) && commandHash.MatchString(r.CommandSHA256) && commandID.MatchString(r.AttemptID) && slices.Contains(PublicationRestoreFailureClasses, r.Class)
}

// PublicationRestoreFailureState is the class-level failure record of one
// restore. It never carries error text, object keys or backend settings.
type PublicationRestoreFailureState struct {
	LastClass        string `json:"last_class"`
	TerminalFailures int    `json:"terminal_failures"`
	TerminalClass    string `json:"terminal_class,omitempty"`
	Terminal         bool   `json:"terminal"`
}

// PublicationRestoreTerminalFailure is the failure a restore operation
// settled as failed carries in its observed state.
type PublicationRestoreTerminalFailure struct {
	Class    string `json:"class"`
	Attempts int    `json:"attempts"`
}

type publicationRestoreFailedCompletion struct {
	PublicationRestoreAbort
	Failure PublicationRestoreTerminalFailure `json:"failure"`
}

func publicationRestoreTerminalKey(operation string) string {
	return "publication-restore-terminal:" + operation
}

// ReportPublicationRestoreFailure records one failed import of the node's
// unstarted publication restore operation and, at the terminal count,
// requests its abort. A restore with an abort already requested, a terminal
// restore and a replayed attempt return the record unchanged.
func (s *Store) ReportPublicationRestoreFailure(ctx context.Context, leaf *x509.Certificate, r PublicationRestoreFailureReport) (PublicationRestoreFailureState, error) {
	var z PublicationRestoreFailureState
	if !r.valid() {
		return z, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, e
	}
	defer tx.Rollback()
	// Node row, then machine row: the order of every node publication
	// route, and a suffix of the user abort's (project quota, node, machine).
	c, m, e := publicationAbortNodeLock(ctx, tx, leaf, r.OperationID, r.CommandSHA256)
	if e != nil {
		return z, e
	}
	if c.Action != "machine.restore.publication" {
		return z, ErrConflict
	}
	spec, e := c.PublicationRestoreSpec()
	if e != nil {
		return z, ErrConflict
	}
	if e = rebootUnfenced(ctx, tx, c.MachineID); e != nil {
		return z, e
	}
	var v PublicationRestoreFailureState
	var lastAttempt string
	var terminalAt *time.Time
	var terminalClass sql.NullString
	found := true
	e = tx.QueryRowContext(ctx, `SELECT last_class,last_attempt_id,terminal_failures,terminal_class,terminal_at FROM publication_restore_failures WHERE operation_id=$1 AND machine_id=$2 FOR UPDATE`, c.OperationID, c.MachineID).Scan(&v.LastClass, &lastAttempt, &v.TerminalFailures, &terminalClass, &terminalAt)
	if errors.Is(e, sql.ErrNoRows) {
		found = false
	} else if e != nil {
		return z, e
	}
	v.TerminalClass, v.Terminal = terminalClass.String, terminalAt != nil
	if found && lastAttempt == r.AttemptID {
		if v.LastClass != r.Class {
			return z, ErrConflict
		}
		return confirmedResult(v, tx.Commit())
	}
	// A delayed retry can follow other reported failures. The aggregate's
	// last ID alone cannot distinguish it from a new failed import.
	if found {
		var prior string
		err := tx.QueryRowContext(ctx, `SELECT class FROM publication_restore_attempts WHERE operation_id=$1 AND attempt_id=$2`, c.OperationID, r.AttemptID).Scan(&prior)
		if err == nil {
			if prior != r.Class {
				return z, ErrConflict
			}
			return confirmedResult(v, tx.Commit())
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return z, err
		}
	}
	if v.Terminal {
		return confirmedResult(v, tx.Commit())
	}
	// An abort already requested owns the restore: nothing more is counted.
	var aborted bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM publication_restore_aborts WHERE operation_id=$1)`, c.OperationID).Scan(&aborted); e != nil {
		return z, e
	}
	if aborted {
		return confirmedResult(v, tx.Commit())
	}
	if e = publicationAbortUnstarted(ctx, tx, c, m); e != nil {
		return z, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return z, e
	}
	now = now.UTC()
	v.LastClass = r.Class
	if slices.Contains(PublicationRestoreTerminalClasses, r.Class) {
		v.TerminalFailures++
	}
	// The fifth counted failure requests the abort in this transaction and
	// records the terminal class with the count in one row write (the table
	// refuses a count of 5 without them).
	var abortOperation, terminalClassArg sql.NullString
	var terminalAtArg *time.Time
	if v.TerminalFailures >= PublicationRestoreTerminalAttempts {
		// The abort request is the user abort's request, made by the control
		// plane under a key derived from the restore operation.
		raw, _ := json.Marshal(map[string]string{"machine_id": c.MachineID})
		hash := sha256.Sum256(raw)
		abort, e := requestPublicationRestoreAbort(ctx, tx, m.ProjectID, c.MachineID, publicationRestoreTerminalKey(c.OperationID), raw, hash[:], c, spec, true)
		if e != nil {
			return z, e
		}
		abortOperation = sql.NullString{String: abort.Abort.AbortOperationID, Valid: true}
		terminalClassArg = sql.NullString{String: r.Class, Valid: true}
		terminalAtArg = &now
	}
	if !found {
		_, e = tx.ExecContext(ctx, `INSERT INTO publication_restore_failures(operation_id,machine_id,last_class,last_attempt_id,reports,terminal_failures,first_reported_at,last_reported_at,terminal_class,terminal_at,abort_operation_id) VALUES($1,$2,$3,$4,1,$5,$6,$6,$7,$8,$9)`, c.OperationID, c.MachineID, r.Class, r.AttemptID, v.TerminalFailures, now, terminalClassArg, terminalAtArg, abortOperation)
	} else {
		_, e = tx.ExecContext(ctx, `UPDATE publication_restore_failures SET last_class=$2,last_attempt_id=$3,reports=reports+1,terminal_failures=$4,last_reported_at=$5,terminal_class=$6,terminal_at=$7,abort_operation_id=$8 WHERE operation_id=$1`, c.OperationID, r.Class, r.AttemptID, v.TerminalFailures, now, terminalClassArg, terminalAtArg, abortOperation)
	}
	if e != nil {
		return z, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO publication_restore_attempts(operation_id,attempt_id,class) VALUES($1,$2,$3)`, c.OperationID, r.AttemptID, r.Class); e != nil {
		return z, e
	}
	if !abortOperation.Valid {
		return confirmedResult(v, tx.Commit())
	}
	v.TerminalClass, v.Terminal = r.Class, true
	fingerprint := sha256.Sum256(leaf.Raw)
	return confirmedResult(v, audit.RecordAndCommit(ctx, tx, audit.Node(c.NodeID, fingerprint[:], "publication.restore.failed", audit.OutcomeAccepted).Target(m.ProjectID, c.MachineID).Operation(abortOperation.String).With("restore_operation_id", c.OperationID, "class", r.Class)))
}

// publicationRestoreTerminalFailureOf returns the terminal failure that
// requested the abort abortOperation of restore operation, or nil.
func publicationRestoreTerminalFailureOf(ctx context.Context, tx *sql.Tx, operation, abortOperation string) (*PublicationRestoreTerminalFailure, error) {
	var f PublicationRestoreTerminalFailure
	e := tx.QueryRowContext(ctx, `SELECT terminal_class,terminal_failures FROM publication_restore_failures WHERE operation_id=$1 AND abort_operation_id=$2 AND terminal_at IS NOT NULL`, operation, abortOperation).Scan(&f.Class, &f.Attempts)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	return &f, nil
}
