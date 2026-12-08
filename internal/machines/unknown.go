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
	// Collection may also name a cleaned or deleted owner (CKP-06 D1),
	// which the closure lists apart from reservations: the cleanup or the
	// completed delete released them.
	ownedRebootCollectionRegistration = `SELECT EXISTS(SELECT 1 FROM node_recovery_registrations WHERE id=$1 AND (ownership_closure->'reservations' @> jsonb_build_array(jsonb_build_object('machine_id',$2::text,'project_id',$3::text)) OR ownership_closure->'cleaned' @> jsonb_build_array(jsonb_build_object('machine_id',$2::text,'project_id',$3::text)) OR ownership_closure->'deleted' @> jsonb_build_array(jsonb_build_object('machine_id',$2::text,'project_id',$3::text)) OR ownership_closure->'checkpoint_deleted' @> jsonb_build_array(jsonb_build_object('machine_id',$2::text,'project_id',$3::text))))`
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

// machineInProject, checkpointInProject and snapshotInProject refuse an id
// that is unknown or belongs to another project exactly like an unknown id
// (ErrUnauthorized). Project-scoped mutations call them after the membership
// check and before the idempotency record, so reusing a key cannot turn that
// refusal into a changed-request 409 (SEC-58). They take no row lock and keep
// each method's lock order. Machine, checkpoint and snapshot rows are never
// deleted and never change project, so an idempotent replay of a request that
// named an own record always passes.
func machineInProject(ctx context.Context, tx *sql.Tx, project, machine string) error {
	return recordInProject(ctx, tx, `SELECT EXISTS(SELECT 1 FROM machines WHERE id=$1 AND project_id=$2)`, machine, project)
}

func checkpointInProject(ctx context.Context, tx *sql.Tx, project, checkpoint string) error {
	return recordInProject(ctx, tx, `SELECT EXISTS(SELECT 1 FROM machine_checkpoints WHERE id=$1 AND project_id=$2)`, checkpoint, project)
}

func snapshotInProject(ctx context.Context, tx *sql.Tx, project, snapshot string) error {
	return recordInProject(ctx, tx, `SELECT EXISTS(SELECT 1 FROM disk_snapshots WHERE id=$1 AND project_id=$2)`, snapshot, project)
}

func recordInProject(ctx context.Context, tx *sql.Tx, query, id, project string) error {
	var found bool
	if e := tx.QueryRowContext(ctx, query, id, project).Scan(&found); e != nil {
		return e
	}
	if !found {
		return ErrUnauthorized
	}
	return nil
}
