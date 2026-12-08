package machines

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// CheckpointColdOldBoot is the reason of a cold recovery refused because the
// node no longer runs on the aborted checkpoint's host boot (CKP-102
// remainder 3).
const CheckpointColdOldBoot = "checkpoint_cold_old_boot"

// CheckpointColdRefusal is the typed refusal of a cold recovery admission.
type CheckpointColdRefusal struct{ Reason string }

func (e *CheckpointColdRefusal) Error() string {
	return fmt.Sprintf("checkpoint cold recovery refused: %s", e.Reason)
}

// Unwrap keeps the refusal in the conflict class: nothing was changed.
func (e *CheckpointColdRefusal) Unwrap() error { return ErrConflict }

// checkpointColdSameBoot admits a cold recovery only on the host boot of the
// checkpoint it recovers. The helper boots one only there: it requires the
// abort's manifest compatibility, except the CPU and microcode identity,
// before it writes anything (ColdCompatibilityMatches). After a reboot it
// would refuse every attempt, and the admitted operation would hold the
// machine and its reservation with no way to complete. Whether a pre-reboot
// pair may boot a fresh owner is CKP-10 Q6 (slice S6b); until it is decided
// the CP refuses what the helper refuses.
//
// The node's boot is proven only by its accepted qualification for the
// generation it reports, as for the refusal probe
// (checkpointGenerationChangeProbeAdmissible). Without that proof the
// admission is refused as no_capacity, like an unqualified launch. Another
// boot or host is refused as CheckpointColdOldBoot.
func checkpointColdSameBoot(ctx context.Context, tx *sql.Tx, node string, source checkpoint.Compatibility) error {
	host, e := maintenanceCurrentHost(ctx, tx, node)
	if e != nil {
		return e
	}
	if host == nil {
		return ErrNoCapacity
	}
	if host.BootID != source.HostBootID || host.MachineIDHash != source.HostID {
		return &CheckpointColdRefusal{Reason: CheckpointColdOldBoot}
	}
	return nil
}
