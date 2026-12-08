package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// runtimeArtifactPolicy resolves current execution authority without rewriting
// the original immutable template. An override must trace through exact admitted
// command hashes to a completed typed transition with the same approved target
// policy, node generation, guest artifacts and disk ownership.
func runtimeArtifactPolicy(ctx context.Context, tx *sql.Tx, c Command) error {
	if !c.Valid() {
		return ErrConflict
	}
	var artifacts hostruntime.RuntimeArtifacts
	if json.Unmarshal(c.Artifacts, &artifacts) != nil || !artifacts.Valid() {
		return ErrConflict
	}
	var original string
	if err := tx.QueryRowContext(ctx, `SELECT t.artifact_policy_id FROM machines m JOIN machine_templates t ON t.id=m.template_id WHERE m.id=$1`, c.MachineID).Scan(&original); err != nil {
		return err
	}
	if original == c.Template.ArtifactPolicyID && c.Version != 7 {
		return nil
	}
	current := c
	for hops := 0; hops < 1024; hops++ {
		var currentArtifacts hostruntime.RuntimeArtifacts
		if json.Unmarshal(current.Artifacts, &currentArtifacts) != nil || currentArtifacts != artifacts {
			return ErrConflict
		}
		if !current.Valid() || current.MachineID != c.MachineID || current.NodeID != c.NodeID || current.NodeGeneration != c.NodeGeneration || !sameCheckpointJSON(current.Template, c.Template) || current.Template.ArtifactPolicyID != c.Template.ArtifactPolicyID || current.DiskOwnerOperationID != c.DiskOwnerOperationID {
			return ErrConflict
		}
		if current.Version == 7 {
			r, err := readTransitionOperation(ctx, tx, current.OperationID)
			if err != nil {
				return err
			}
			if r.Command.SHA256() != current.SHA256() || r.Result == nil || current.CheckpointTransition == nil || current.CheckpointTransition.TargetArtifactPolicyID != c.Template.ArtifactPolicyID || !r.Result.ValidFor(*current.CheckpointTransition) {
				return ErrConflict
			}
			return nil
		}
		if current.Version != 5 && current.Version != 2 {
			return ErrConflict
		}
		previous, err := loadCommand(ctx, tx, current.NodeID, current.PreviousOperationID)
		if err != nil {
			return err
		}
		if previous.SHA256() != current.PreviousCommandSHA256 || previous.Generation+1 != current.Generation {
			return ErrConflict
		}
		current = previous
	}
	return ErrConflict
}
