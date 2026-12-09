package machines

import (
	"context"
	"database/sql"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
)

// transferWarmCleanup reads immutable, completed checkpoint receipts. It takes
// no machine/node locks after the transfer lock: fresh admission locks those in
// the opposite order. Concurrent lifecycle changes can invalidate this selection;
// the helper must revalidate the exact current target under its lifecycle lock.
// Neither selection nor grant issuance releases the historical transfer hold.
func transferWarmCleanup(ctx context.Context, tx *sql.Tx, original fs.Command) (*fs.WarmCleanup, error) {
	m, err := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND project_id=$2`, original.MachineID, original.ProjectID))
	if err != nil {
		return nil, ErrConflict
	}
	if m.CurrentOperationID == original.StartOperationID {
		return nil, nil
	}
	if m.NodeID != original.NodeID || m.Generation <= original.MachineGeneration || m.DesiredState != "running" || m.ObservedState != "running" {
		return nil, ErrConflict
	}
	current, err := loadCommand(ctx, tx, m.NodeID, m.CurrentOperationID)
	if err != nil || !current.Valid() || current.AssignmentID != m.AssignmentID || current.Generation != m.Generation {
		return nil, ErrConflict
	}
	target := transferRuntime(original.ProjectID, current)
	target.GuestBootID = original.GuestBootID
	target.AgentEpoch = original.AgentEpoch
	w := fs.WarmCleanup{Version: 1, Command: original, Target: target}
	for current.OperationID != original.StartOperationID {
		if len(w.Chain) >= fs.MaxWarmCleanupHops {
			return nil, ErrConflict
		}
		cp, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE machine_id=$1 AND resume_operation_id=$2`, m.ID, current.OperationID))
		if err != nil || cp.State != "running" || cp.ProjectID != original.ProjectID || cp.NodeID != original.NodeID || cp.SuspendCommand == nil || cp.SuspendReceipt == nil || cp.ResumeCommand == nil || cp.ResumeReceipt == nil || cp.CleanupCommand != nil || cp.CleanupReceipt != nil || !cp.SuspendReceipt.ValidFor(*cp.SuspendCommand) || !cp.ResumeCommand.Valid() || cp.ResumeCommand.SHA256() != current.SHA256() || current.CheckpointResume == nil || !cp.ResumeReceipt.ValidFor(*current.CheckpointResume) {
			return nil, ErrConflict
		}
		manifest := cp.SuspendReceipt.Manifest
		if manifest.CheckpointID != cp.ID || current.CheckpointResume.ManifestSHA256 != manifest.SHA256() || !current.CheckpointResume.Manifest.Equal(manifest) || manifest.Source.GuestBootID != original.GuestBootID {
			return nil, ErrConflict
		}
		source, err := loadCommand(ctx, tx, original.NodeID, manifest.Source.StartOperationID)
		if err != nil || !source.Valid() || source.SHA256() != manifest.Source.StartCommandSHA256 || source.Generation != manifest.Source.Generation || source.AssignmentID != manifest.Source.AssignmentID || source.Epoch != manifest.Source.AssignmentEpoch {
			return nil, ErrConflict
		}
		a, b := transferRuntime(original.ProjectID, source), transferRuntime(original.ProjectID, current)
		a.GuestBootID = original.GuestBootID
		a.AgentEpoch = original.AgentEpoch
		b.GuestBootID = original.GuestBootID
		b.AgentEpoch = original.AgentEpoch
		hop := fs.WarmCleanupHop{Source: a, Target: b, CheckpointID: cp.ID, ManifestSHA256: manifest.SHA256()}
		if current.CheckpointResume.RetryOwnership != nil {
			hop.RetiredAttempts = current.CheckpointResume.RetryOwnership.RetiredAttempts
		}
		w.Chain = append([]fs.WarmCleanupHop{hop}, w.Chain...)
		current = source
	}
	if w.Validate() != nil {
		return nil, ErrConflict
	}
	return &w, nil
}

func (s *Store) signHistoricalFileTransfer(ctx context.Context, tx *sql.Tx, r *FileTransfer, scope string, now, until time.Time) (executiongrant.Grant, error) {
	if r.Command == nil {
		return executiongrant.Grant{}, ErrConflict
	}
	if e := rebootUnfenced(ctx, tx, r.Command.MachineID); e != nil {
		return executiongrant.Grant{}, e
	}
	w, err := transferWarmCleanup(ctx, tx, *r.Command)
	if err != nil {
		return executiongrant.Grant{}, err
	}
	if w == nil {
		return s.signer.SignFileStream(scope, *r.Command, nil, now, until)
	}
	warmScope := executiongrant.FileStreamWarmReleaseScope
	if scope == executiongrant.FileStreamLookupScope {
		warmScope = executiongrant.FileStreamWarmLookupScope
	} else if scope != executiongrant.FileStreamReleaseScope {
		return executiongrant.Grant{}, ErrInvalid
	}
	grant, err := s.signer.SignFileStreamWarm(warmScope, *w, now, until)
	if err == nil {
		r.WarmCleanup = w
	}
	return grant, err
}
