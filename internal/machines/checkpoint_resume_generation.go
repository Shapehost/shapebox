package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// checkpointGenerationChangeProbeAdmissible decides whether a resume refused
// only because the node now reports another host generation may still be
// admitted, for its refusal probe alone. It requires, from the node's current
// accepted qualification:
//   - every other launch condition, checked against the current generation;
//   - the checkpoint's host boot, host identity and architecture, which the
//     helper's refusal probe and abort require (a reboot strands the checkpoint
//     through the boot binding instead, CKP-06);
//   - a CPU identity (CPU model, flags and every microcode revision) other than
//     the checkpoint's, so the helper necessarily observes an incompatibility.
//
// Such an attempt can never restore RAM state on the new generation: its
// command names the source generation, which AuthorizeResume compares with
// the node's reported one, and the helper checks exact compatibility. It
// returns ErrNoCapacity, the refusal the resume already had, otherwise.
func checkpointGenerationChangeProbeAdmissible(ctx context.Context, tx *sql.Tx, c Command) error {
	if c.CheckpointResume == nil {
		return ErrNoCapacity
	}
	var reported string
	var raw []byte
	e := tx.QueryRowContext(ctx, `SELECT n.reported_generation,q.receipt->'host_generation' FROM nodes n JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1 AND q.node_id=n.id AND q.generation_sha256=n.reported_generation AND q.accepted_at IS NOT NULL`, c.NodeID).Scan(&reported, &raw)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrNoCapacity
	}
	if e != nil {
		return e
	}
	var host hostruntime.HostGeneration
	if reported == c.NodeGeneration || json.Unmarshal(raw, &host) != nil {
		return ErrNoCapacity
	}
	source := c.CheckpointResume.Manifest.Compatibility
	if host.BootID != source.HostBootID || host.MachineIDHash != source.HostID || host.Architecture != source.Architecture || host.CPUIdentitySHA256 == source.CPUFingerprintSHA256 {
		return ErrNoCapacity
	}
	current := c
	current.NodeGeneration = reported
	return checkpointLaunchEligible(ctx, tx, current, true)
}
