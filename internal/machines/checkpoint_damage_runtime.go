package machines

import (
	"context"
	"database/sql"
	"errors"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// This binding is for reporting and stopping an existing runtime only.
// A damage successor's machine preimage is not a dispatchable command.
type runtimeBinding struct {
	machine Command
	digest  string
	startup *hostruntime.PersistentStatus
}

func loadRuntimeBinding(ctx context.Context, tx *sql.Tx, node, op string) (runtimeBinding, error) {
	var zero runtimeBinding
	var project, digest string
	var raw, result, previous []byte
	err := tx.QueryRowContext(ctx, `SELECT f.project_id,f.recovery_sha256,f.recovery_command,f.recovery_result,k.resume_command
 FROM checkpoint_damage_fences f JOIN machine_checkpoints k ON k.id=f.checkpoint_id AND k.machine_id=f.machine_id
 AND k.project_id=f.project_id AND k.node_id=f.node_id AND k.resume_operation_id=f.resume_operation_id
 WHERE f.node_id=$1 AND f.recovery_operation_id=$2`, node, op).Scan(&project, &digest, &raw, &result, &previous)
	if errors.Is(err, sql.ErrNoRows) {
		c, e := loadCommand(ctx, tx, node, op)
		if e != nil {
			return zero, e
		}
		return runtimeBinding{machine: c, digest: c.SHA256()}, nil
	}
	if err != nil {
		return zero, err
	}
	var old Command
	var e damageRecoveryEnvelope
	var r hostruntime.CheckpointDamageRecoveryResult
	if decodeStrictJSON(previous, &old) != nil || decodeStrictJSON(raw, &e) != nil || !e.validFor(old) ||
		e.Machine.OperationID != op || e.Machine.NodeID != node || e.Recovery.SHA256() != digest ||
		decodeStrictJSON(result, &r) != nil || !r.ValidFor(e.Recovery) {
		return zero, ErrConflict
	}
	if err = verifyDamageApplication(ctx, tx, project, op, digest); err != nil {
		return zero, err
	}
	return runtimeBinding{machine: e.Machine, digest: digest, startup: &r.Status}, nil
}

func (b runtimeBinding) matchesStatus(s hostruntime.PersistentStatus, stop bool) bool {
	if b.startup == nil {
		if stop {
			return commandRuntimeProfileMatches(b.machine, s)
		}
		return b.machine.MatchesRuntimeObservation(s)
	}
	first := b.startup
	return s.StartedSuccessfully() && s.Evidence.CheckpointNetwork == nil &&
		s.GuestBootID == first.GuestBootID && s.StartedAt.Equal(first.StartedAt) &&
		s.OperationID == first.OperationID && s.CommandSHA256 == b.digest &&
		s.ProfileSHA256 == first.ProfileSHA256 && s.NetworkMode == first.NetworkMode &&
		s.Evidence.RuntimeUID == first.Evidence.RuntimeUID &&
		s.RuntimeProfile != nil && first.RuntimeProfile != nil && *s.RuntimeProfile == *first.RuntimeProfile && s.RuntimeProfileSHA256 == first.RuntimeProfileSHA256
}
