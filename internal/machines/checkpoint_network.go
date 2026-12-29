package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// Network policy qualification alone does not establish the guest's ability to
// rebind a restored NIC. Callers already hold node/machine locks and authenticate
// the current artifact policy and generation before checking this capability.
func checkpointNetworkQualified(ctx context.Context, tx *sql.Tx, c Command) error {
	if c.Template.EffectiveNetworkMode() == "isolated_no_nic" {
		return nil
	}
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT q.receipt->'evidence' FROM nodes n JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1`, c.NodeID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoCapacity
	}
	if err != nil {
		return err
	}
	if !qualificationRebindProof(raw, c.Template.EffectiveRuntimeProfile()) {
		return ErrNoCapacity
	}
	return nil
}

func checkpointNetworkSource(ctx context.Context, tx *sql.Tx, c Command) error {
	if err := checkpointNetworkQualified(ctx, tx, c); err != nil {
		return err
	}
	if c.Template.EffectiveNetworkMode() == "isolated_no_nic" {
		return nil
	}
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT report->'status'->'evidence' FROM machine_runtime_observations WHERE operation_id=$1 AND report->>'command_sha256'=$2 AND report->'status'->>'state'='running' ORDER BY received_at DESC,report_key DESC LIMIT 1`, c.OperationID, c.SHA256()).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoCapacity
	}
	if err != nil {
		return err
	}
	if !sessionRebindProof(raw, c.Template.EffectiveRuntimeProfile()) {
		return ErrNoCapacity
	}
	return nil
}

// qualificationRebindProof checks the node's accepted qualification
// evidence. Its smoke may have retried one allow probe; Passed checks the
// record's consistency (docs/renewal-smoke-probe-retry.md).
func qualificationRebindProof(raw []byte, shape runtimeprofile.Shape) bool {
	var evidence hostruntime.Evidence
	if json.Unmarshal(raw, &evidence) != nil || !evidence.NetworkRebind || !evidence.Network.PassedForProfile(shape) {
		return false
	}
	return true
}

// sessionRebindProof checks a running session's evidence. A session never
// retries an allow probe, so its evidence refuses a retry record.
func sessionRebindProof(raw []byte, shape runtimeprofile.Shape) bool {
	var evidence hostruntime.Evidence
	if json.Unmarshal(raw, &evidence) != nil || !evidence.NetworkRebind || !evidence.Network.PassedForProfile(shape) {
		return false
	}
	return evidence.Network.AllowRetry == nil
}
