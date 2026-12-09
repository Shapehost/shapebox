package machines

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func coldReceiptHash(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// coldOriginForCommand selects immutable accepted receipts, never a tenant
// supplied anchor or an historical cold row merely sharing the machine ID.
// Callers hold the current machine lock before reading this ownership history.
func coldOriginForCommand(ctx context.Context, tx *sql.Tx, c Command) (*hostruntime.CheckpointColdOrigin, error) {
	row, err := scanCold(tx.QueryRowContext(ctx, `SELECT `+coldColumns+` FROM machine_checkpoint_cold_recoveries WHERE machine_id=$1 FOR UPDATE`, c.MachineID))
	if errors.Is(err, sql.ErrNoRows) {
		if c.ColdOrigin != nil || c.Version == 6 {
			return nil, ErrConflict
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if row.Receipt == nil || row.SourceCleanupReceipt == nil || row.DisposalReceipt != nil || row.LaunchRecoveryReceipt != nil || row.ContainedRecoveryReceipt != nil {
		return nil, ErrConflict
	}
	r, cleanup := *row.Receipt, *row.SourceCleanupReceipt
	origin := &hostruntime.CheckpointColdOrigin{Version: 1, ColdOperationID: row.OperationID, ColdCommandSHA256: r.Command.SHA256(), ColdMachineCommandSHA256: r.Command.MachineCommandSHA256, ColdResultSHA256: coldReceiptHash(r), ColdGeneration: row.Command.Generation, TargetProfileSHA256: r.Status.ProfileSHA256, SourceDiskOwnerOperationID: cleanup.Command.DiskOwnerOperationID, SourceCleanupOperationID: cleanup.Command.OperationID, SourceCleanupSHA256: coldReceiptHash(cleanup)}
	if !origin.ValidFor(r, cleanup) || row.NodeID != c.NodeID || row.MachineID != c.MachineID || c.DiskOwnerOperationID != origin.ColdOperationID {
		return nil, ErrConflict
	}
	if c.Version == 6 {
		if c.OperationID != row.OperationID || c.SHA256() != row.Command.SHA256() || c.Generation != origin.ColdGeneration {
			return nil, ErrConflict
		}
	} else if c.ColdOrigin == nil || c.ColdOrigin.SHA256() != origin.SHA256() || c.Generation <= origin.ColdGeneration {
		return nil, ErrConflict
	}
	var released bool
	if err = tx.QueryRowContext(ctx, `SELECT source_disk_released_at IS NOT NULL FROM machine_checkpoint_cold_recoveries WHERE operation_id=$1`, row.OperationID).Scan(&released); err != nil {
		return nil, err
	}
	if !released {
		return nil, ErrConflict
	}
	return origin, nil
}
