package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// TransitionPreparation records an administrator's approval of exact protected
// evidence and a node acknowledgement. It is not execution/admission authority.
type TransitionPreparation struct {
	ID               string                                   `json:"id"`
	IssuerID         string                                   `json:"issuer_id"`
	ProjectID        string                                   `json:"project_id"`
	MachineID        string                                   `json:"machine_id"`
	PolicyID         string                                   `json:"policy_id"`
	ArtifactPolicyID string                                   `json:"artifact_policy_id"`
	Evidence         hostruntime.CheckpointTransitionEvidence `json:"evidence"`
	ExpiresAt        time.Time                                `json:"expires_at"`
	AcceptedAt       *time.Time                               `json:"accepted_at,omitempty"`
}

// ApproveCheckpointTransitionPolicy requires a platform administrator's exact
// helper-pair audit decision. No node can create or reactivate this policy.
func (s *Store) ApproveCheckpointTransitionPolicy(ctx context.Context, actor, pool, key string, p hostruntime.CheckpointTransitionPolicy) error {
	if !text(pool, 128) || !text(key, 256) || !p.Valid() {
		return ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "checkpoint-transition-policy:"+actor+":"+key); e != nil {
		return e
	}
	var priorID, priorPool, hash string
	e = tx.QueryRowContext(ctx, `SELECT id,pool,policy_sha256 FROM checkpoint_transition_policies WHERE issuer_id=$1 AND request_key=$2`, actor, key).Scan(&priorID, &priorPool, &hash)
	if e == nil {
		if priorID != p.PolicyID || priorPool != pool || hash != p.SHA256() {
			return ErrConflict
		}
		return tx.Commit()
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return e
	}
	if !p.ValidAt(now) {
		return ErrConflict
	}
	raw, _ := json.Marshal(p)
	if _, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_policies(id,issuer_id,request_key,pool,policy,policy_sha256) VALUES($1,$2,$3,$4,$5,$6)`, p.PolicyID, actor, key, pool, string(raw), p.SHA256()); e != nil {
		return e
	}
	// SEC-07: the approval is recorded once, at creation, after the request
	// lock; the replay returned above records nothing. The pool name is free
	// text and is not recorded.
	return audit.RecordAndCommit(ctx, tx, audit.Admin(actor, "transition_policy.create", audit.OutcomeSucceeded).Target("", p.PolicyID).With("policy_sha256", p.SHA256(), "source_helper_sha256", p.SourceHelperSHA256, "target_helper_sha256", p.TargetHelperSHA256))
}
func (s *Store) RevokeCheckpointTransitionPolicy(ctx context.Context, actor, id string) error {
	if !commandID.MatchString(id) {
		return ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return e
	}
	var found string
	if e = tx.QueryRowContext(ctx, `SELECT id FROM checkpoint_transition_policies WHERE id=$1 FOR UPDATE`, id).Scan(&found); e != nil {
		return e
	}
	inserted, e := tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_policy_revocations(policy_id,issuer_id) VALUES($1,$2) ON CONFLICT(policy_id) DO NOTHING`, id, actor)
	if e != nil {
		return e
	}
	n, e := inserted.RowsAffected()
	if e != nil {
		return e
	}
	if n == 0 {
		// Already revoked: the first revocation stands and nothing is recorded.
		return tx.Commit()
	}
	// SEC-07: the first revocation is recorded after the policy lock.
	return audit.RecordAndCommit(ctx, tx, audit.Admin(actor, "transition_policy.revoke", audit.OutcomeSucceeded).Target("", id))
}

// transitionPreparationFresh must run again at future admission/signing. Merely
// reading an old accepted preparation can never grant authority.
func transitionPolicyFresh(ctx context.Context, tx *sql.Tx, r TransitionPreparation) (string, error) {
	if e := admin(ctx, tx, r.IssuerID); e != nil {
		return "", e
	}
	if e := member(ctx, tx, r.IssuerID, r.ProjectID, true); e != nil {
		return "", e
	}
	var raw []byte
	var pool, issuer, hash string
	var revoked bool
	e := tx.QueryRowContext(ctx, `SELECT p.policy,p.pool,p.issuer_id,p.policy_sha256,EXISTS(SELECT 1 FROM checkpoint_transition_policy_revocations v WHERE v.policy_id=p.id) FROM checkpoint_transition_policies p WHERE p.id=$1 FOR SHARE OF p`, r.PolicyID).Scan(&raw, &pool, &issuer, &hash, &revoked)
	if e != nil {
		return "", e
	}
	if revoked {
		return "", ErrConflict
	}
	if e = admin(ctx, tx, issuer); e != nil {
		return "", e
	}
	var policy hostruntime.CheckpointTransitionPolicy
	if json.Unmarshal(raw, &policy) != nil || policy.PolicyID != r.PolicyID || policy.SHA256() != hash || hostruntime.ValidateCheckpointTransitionDiff(policy, r.Evidence) != nil {
		return "", ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return "", e
	}
	if !policy.ValidAt(now) || !now.Before(r.ExpiresAt) {
		return "", ErrConflict
	}
	// Node lock serializes qualification/generation changes. Policy locks serialize
	// revocation; machine/checkpoint locks serialize retirement and normal resume.
	var node string
	if e = tx.QueryRowContext(ctx, `SELECT n.id FROM nodes n JOIN project_quotas q ON q.project_id=$2 WHERE n.id=$1 AND n.pool=$3 AND q.pool=$3 FOR UPDATE OF n`, r.Evidence.NodeID, r.ProjectID, pool).Scan(&node); e != nil {
		return "", ErrNoCapacity
	}
	return pool, nil
}

func transitionQualificationsFresh(ctx context.Context, tx *sql.Tx, r TransitionPreparation, pool string) error {
	var artifactID string
	source, _ := json.Marshal(r.Evidence.Source.Qualification)
	target, _ := json.Marshal(r.Evidence.Target.Qualification)
	artifacts, _ := json.Marshal(r.Evidence.Target.Qualification.Artifacts)
	// Preparation and delivery (checkpoint_transition_delivery.go) both
	// call this: a source prepared while live may be compacted into the
	// anchor ledger (migration 0071) by delivery.
	valid, e := acceptedQualificationPair(ctx, tx, r.Evidence.NodeID, r.Evidence.SourceNodeGenerationSHA256, source)
	if e != nil {
		return e
	}
	if !valid {
		return ErrConflict
	}
	e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM nodes n JOIN node_inventory v ON v.id=n.id JOIN node_qualifications q ON q.id=n.qualification_id JOIN node_capacities c ON c.node_id=n.id JOIN node_artifact_policies a ON a.id=$3 WHERE n.id=$1 AND n.reported_generation=$2 AND q.generation_sha256=$2 AND v.state='Ready' AND v.readiness_scope='linux_microvm' AND NOT c.maintenance AND q.receipt->'host_generation'=$4::jsonb AND a.pool=$5 AND a.revoked_at IS NULL AND a.manifest=$6::jsonb)`, r.Evidence.NodeID, r.Evidence.TargetNodeGenerationSHA256, r.ArtifactPolicyID, string(target), pool, string(artifacts)).Scan(&valid)
	if e != nil {
		return e
	}
	if !valid {
		return ErrNoCapacity
	}
	// Lock the approved artifact row through commit, matching ordinary admission.
	if e = tx.QueryRowContext(ctx, `SELECT id FROM node_artifact_policies WHERE id=$1 AND revoked_at IS NULL FOR SHARE`, r.ArtifactPolicyID).Scan(&artifactID); e != nil {
		return ErrNoCapacity
	}
	return nil
}

func transitionPreparationFresh(ctx context.Context, tx *sql.Tx, r TransitionPreparation) error {
	pool, e := transitionPolicyFresh(ctx, tx, r)
	if e != nil {
		return e
	}
	node := r.Evidence.NodeID
	var machine, currentOperation string
	if e = tx.QueryRowContext(ctx, `SELECT id,current_operation_id FROM machines WHERE id=$1 AND project_id=$2 AND node_id=$3 AND desired_state='suspended' AND observed_state='suspended' FOR UPDATE`, r.MachineID, r.ProjectID, node).Scan(&machine, &currentOperation); e != nil {
		return ErrConflict
	}
	cp, e := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1 AND machine_id=$2 AND state='resume_retryable' FOR UPDATE`, r.Evidence.CheckpointID, machine))
	if e != nil {
		return ErrConflict
	}
	if cp.SuspendReceipt == nil || cp.SuspendCommand == nil || !cp.SuspendReceipt.ValidFor(*cp.SuspendCommand) || cp.RetryOwnership == nil || !cp.RetryOwnership.ValidFor(cp.SuspendReceipt.Manifest) || cp.RetryOwnership.Phase != "resume_retryable" || cp.ResumeRetirementReceipt == nil || cp.ResumeRetirementCommand == nil || !cp.ResumeRetirementReceipt.ValidFor(*cp.ResumeRetirementCommand) {
		return ErrConflict
	}
	if cp.ResumeCommand == nil || cp.ResumeCommand.OperationID != currentOperation || len(cp.RetryOwnership.RetiredAttempts) == 0 || cp.RetryOwnership.RetiredAttempts[len(cp.RetryOwnership.RetiredAttempts)-1].SHA256() != cp.ResumeRetirementReceipt.StoreRetirement().SHA256() {
		return ErrConflict
	}
	m := cp.SuspendReceipt.Manifest
	if m.SHA256() != r.Evidence.ManifestSHA256 || checkpoint.OwnershipSHA256(*cp.RetryOwnership) != r.Evidence.ExpectedOwnershipSHA256 || m.Source.NodeGenerationSHA256 != r.Evidence.SourceNodeGenerationSHA256 || m.Compatibility != r.Evidence.Source.Compatibility {
		return ErrConflict
	}
	if e = checkpointCollectionPending(ctx, tx, machine); e != nil {
		return e
	}
	if e = transitionPendingPredecessorDisposals(ctx, tx, cp); e != nil {
		return e
	}
	return transitionQualificationsFresh(ctx, tx, r, pool)
}

// PrepareCheckpointTransition records an explicit admin+project-writer
// attestation of the full historical/current evidence. The caller must resolve
// provenance and root/lane references from protected records before approval.
// No assignment, operation, reservation, machine state or execution grant changes.
func (s *Store) PrepareCheckpointTransition(ctx context.Context, actor, project, machine, key, policyID, artifactPolicyID string, evidence hostruntime.CheckpointTransitionEvidence) (_ TransitionPreparation, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var zero TransitionPreparation
	if !text(key, 256) || !commandID.MatchString(machine) || !commandID.MatchString(policyID) || !commandID.MatchString(artifactPolicyID) || !evidence.Valid() {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return zero, false, e
	}
	if e = member(ctx, tx, actor, project, true); e != nil {
		return zero, false, e
	}
	// SEC-58: an unknown or foreign machine is refused like an unknown id
	// (403) before the preparation record the key names, so a reused key
	// cannot turn the refusal into a changed-request 409. Machine rows are
	// never deleted or moved, so a replay always passes.
	if e = machineInProject(ctx, tx, project, machine); e != nil {
		return zero, false, e
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "checkpoint-transition-prepare:"+actor+":"+key); e != nil {
		return zero, false, e
	}
	var previous string
	e = tx.QueryRowContext(ctx, `SELECT id FROM checkpoint_transition_preparations WHERE issuer_id=$1 AND request_key=$2`, actor, key).Scan(&previous)
	if e == nil {
		r, e := readTransitionPreparation(ctx, tx, previous)
		if e != nil {
			return zero, false, e
		}
		if r.ProjectID != project || r.MachineID != machine || r.PolicyID != policyID || r.ArtifactPolicyID != artifactPolicyID || r.Evidence.SHA256() != evidence.SHA256() {
			return zero, false, ErrConflict
		}
		return confirmedRelease(r, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return zero, false, e
	}
	id, e := id()
	if e != nil {
		return zero, false, e
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, false, e
	}
	r := TransitionPreparation{ID: id, IssuerID: actor, ProjectID: project, MachineID: machine, PolicyID: policyID, ArtifactPolicyID: artifactPolicyID, Evidence: evidence, ExpiresAt: now.UTC().Add(9 * time.Minute)}
	if e = transitionPreparationFresh(ctx, tx, r); e != nil {
		return zero, false, e
	}
	raw, _ := json.Marshal(evidence)
	if _, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_preparations(id,issuer_id,request_key,project_id,machine_id,checkpoint_id,node_id,policy_id,artifact_policy_id,evidence,evidence_sha256,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, id, actor, key, project, machine, evidence.CheckpointID, evidence.NodeID, policyID, artifactPolicyID, string(raw), evidence.SHA256(), r.ExpiresAt); e != nil {
		return zero, false, e
	}
	// SEC-07 (audit design §2.2, checkpoint.transition.*): the administrator's
	// attestation, as the last step; a keyed replay returns above.
	if e = audit.RecordAndCommit(ctx, tx, audit.Admin(actor, "checkpoint.transition.prepare", audit.OutcomeSucceeded).Target(project, machine).With("preparation_id", id, "checkpoint_id", evidence.CheckpointID, "policy_id", policyID, "artifact_policy_id", artifactPolicyID, "evidence_sha256", evidence.SHA256())); e != nil {
		return zero, false, e
	}
	return r, false, nil
}
func readTransitionPreparation(ctx context.Context, tx *sql.Tx, id string) (TransitionPreparation, error) {
	var r TransitionPreparation
	var raw []byte
	var hash string
	e := tx.QueryRowContext(ctx, `SELECT p.id,p.issuer_id,p.project_id,p.machine_id,p.policy_id,p.artifact_policy_id,p.evidence,p.evidence_sha256,p.expires_at,a.accepted_at FROM checkpoint_transition_preparations p LEFT JOIN checkpoint_transition_preparation_acceptances a ON a.preparation_id=p.id WHERE p.id=$1`, id).Scan(&r.ID, &r.IssuerID, &r.ProjectID, &r.MachineID, &r.PolicyID, &r.ArtifactPolicyID, &raw, &hash, &r.ExpiresAt, &r.AcceptedAt)
	if e != nil {
		return r, e
	}
	if json.Unmarshal(raw, &r.Evidence) != nil || !r.Evidence.Valid() || r.Evidence.SHA256() != hash {
		return TransitionPreparation{}, ErrConflict
	}
	return r, nil
}
func (s *Store) AcceptCheckpointTransitionPreparation(ctx context.Context, leaf *x509.Certificate, id, hash string) (TransitionPreparation, error) {
	var zero TransitionPreparation
	if !commandID.MatchString(id) || !commandHash.MatchString(hash) {
		return zero, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return zero, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return zero, e
	}
	r, e := readTransitionPreparation(ctx, tx, id)
	if e != nil {
		return zero, nodeRecord(e)
	}
	// Another node's preparation answers like an unknown one (SEC-61).
	if r.Evidence.NodeID != node {
		return zero, ErrUnauthorized
	}
	if r.Evidence.SHA256() != hash {
		return zero, ErrConflict
	}
	if e = transitionPreparationFresh(ctx, tx, r); e != nil {
		return zero, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_transition_preparation_acceptances(preparation_id) VALUES($1) ON CONFLICT(preparation_id) DO NOTHING`, id); e != nil {
		return zero, e
	}
	r, e = readTransitionPreparation(ctx, tx, id)
	if e != nil {
		return zero, e
	}
	if e = tx.Commit(); e != nil {
		return zero, e
	}
	return r, nil
}
