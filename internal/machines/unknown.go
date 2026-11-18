package machines

import (
	"context"
	"database/sql"
	"errors"
)

// unknownIsUnauthorized maps a missing row in a project-scoped browser method
// to ErrUnauthorized (deferred with the method's named error result).
//
// Those methods first check membership of the project, then look up the
// machine, checkpoint, snapshot or publication named in the request (and,
// before that, rows the actor's own project needs to admit work, such as its
// quota). A missing row there means the id is unknown or belongs to another
// project; both answer exactly like a non-member (403 unauthorized), so a
// foreign resource is indistinguishable from a nonexistent one and a missing
// row is never reported as a retryable 503 (finding F1). sql.ErrNoRows is
// never a transient database fault, so no outage is hidden by the mapping.
func unknownIsUnauthorized(err *error) {
	if errors.Is(*err, sql.ErrNoRows) {
		*err = ErrUnauthorized
	}
}

// Request bodies also name records by id: a transition preparation, a
// terminal or retirement operation, an ordinary-resume recovery, disposal or
// cleanup, or a recovery root registration. Each query below reports whether
// that record belongs to the path's machine in the path's project. A record
// that does not (unknown, another project's, or another machine's) is refused
// with ErrUnauthorized before any state-dependent answer, exactly like an
// unknown id, so a refusal never reveals whether another project's record
// exists or what state it is in (finding F1). The reads take no row lock, so
// the admission lock order is unchanged; the locked, scoped lookups that
// follow still decide.
const (
	ownedTransitionPreparation = `SELECT EXISTS(SELECT 1 FROM checkpoint_transition_preparations WHERE id=$1 AND machine_id=$2 AND project_id=$3)`
	ownedTransitionLifecycle   = `SELECT EXISTS(SELECT 1 FROM checkpoint_transition_lifecycle l JOIN checkpoint_resume_attempts a ON a.operation_id=l.resume_operation_id JOIN machine_checkpoints c ON c.id=a.checkpoint_id WHERE l.operation_id=$1 AND c.machine_id=$2 AND c.project_id=$3)`
	ownedResumeRetirement      = `SELECT EXISTS(SELECT 1 FROM checkpoint_resume_retirements r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE r.operation_id=$1 AND c.machine_id=$2 AND c.project_id=$3)`
	ownedOrdinaryRecovery      = `SELECT EXISTS(SELECT 1 FROM checkpoint_ordinary_resume_recoveries r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE r.operation_id=$1 AND c.machine_id=$2 AND c.project_id=$3)`
	ownedOrdinaryDisposal      = `SELECT EXISTS(SELECT 1 FROM checkpoint_ordinary_resume_disposals r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE r.operation_id=$1 AND c.machine_id=$2 AND c.project_id=$3)`
	ownedOrdinaryCleanup       = `SELECT EXISTS(SELECT 1 FROM checkpoint_ordinary_resume_cleanups r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE r.operation_id=$1 AND c.machine_id=$2 AND c.project_id=$3)`
	// A registration's stored ownership closure lists every (machine,
	// project) reservation it covers; retirement and collection require the
	// fresh closure to match it, so a legitimate request always names a
	// machine listed there.
	ownedRebootRegistration = `SELECT EXISTS(SELECT 1 FROM node_recovery_registrations WHERE id=$1 AND ownership_closure->'reservations' @> jsonb_build_array(jsonb_build_object('machine_id',$2::text,'project_id',$3::text)))`
	// Collection may also name a cleaned owner, which the closure lists
	// apart from reservations: the cleanup released them.
	ownedRebootCollectionRegistration = `SELECT EXISTS(SELECT 1 FROM node_recovery_registrations WHERE id=$1 AND (ownership_closure->'reservations' @> jsonb_build_array(jsonb_build_object('machine_id',$2::text,'project_id',$3::text)) OR ownership_closure->'cleaned' @> jsonb_build_array(jsonb_build_object('machine_id',$2::text,'project_id',$3::text))))`
)

// bodyRecordOwned runs one of the owned* queries (package constants only).
func bodyRecordOwned(ctx context.Context, tx *sql.Tx, query, id, machine, project string) error {
	var owned bool
	if e := tx.QueryRowContext(ctx, query, id, machine, project).Scan(&owned); e != nil {
		return e
	}
	if !owned {
		return ErrUnauthorized
	}
	return nil
}
