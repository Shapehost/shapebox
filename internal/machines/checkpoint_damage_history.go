package machines

import (
	"context"
	"database/sql"
	"slices"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Read all retained observations for a scanned fence under the checkpoint
// lock or in a reporting snapshot. Never filter by route, class or time:
// that could silently discard a journal hold. The helper's receipt rerun
// is not a recorded diagnosis. Return oldest first for evidence inspection.
func checkpointDamageHistory(ctx context.Context, tx *sql.Tx, f CheckpointDamageFenceOperation) ([]hostruntime.CheckpointDamageObservation, error) {
	rows, err := tx.QueryContext(ctx, `SELECT challenge_id,machine_id,project_id,node_id,trigger,class,diagnosis_sha256,observation
 FROM checkpoint_damage_diagnoses WHERE checkpoint_id=$1 ORDER BY recorded_at DESC,challenge_id LIMIT $2`, f.CheckpointID, checkpointDamageDiagnosisLimit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	resume := f.Command.Resume()
	var history []hostruntime.CheckpointDamageObservation
	for rows.Next() {
		var challenge, machine, project, node, trigger, class, digest string
		var raw []byte
		if err = rows.Scan(&challenge, &machine, &project, &node, &trigger, &class, &digest, &raw); err != nil {
			return nil, err
		}
		var o hostruntime.CheckpointDamageObservation
		if len(history) >= checkpointDamageDiagnosisLimit || decodeStrictJSON(raw, &o) != nil || !validDamageReport(o) ||
			challenge != o.Probe.ChallengeID || machine != f.MachineID || project != resume.Manifest.Source.ProjectID || node != f.NodeID ||
			trigger != o.Probe.Trigger || class != o.Diagnosis.Class || digest != o.Diagnosis.SHA256() ||
			!sameCheckpointJSON(o.Probe.Resume, resume) || checkpoint.DamageJournalHold(o.Diagnosis) {
			return nil, ErrConflict
		}
		if len(history) == 0 {
			if !sameCheckpointJSON(o, f.Command.Observation) {
				return nil, ErrConflict
			}
		} else if !o.Diagnosis.ObservedAt.Before(history[len(history)-1].Diagnosis.ObservedAt) {
			return nil, ErrConflict
		}
		history = append(history, o)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(history) == 0 {
		return nil, ErrConflict
	}
	slices.Reverse(history)
	return history, nil
}
