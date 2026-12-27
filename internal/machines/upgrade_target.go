package machines

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Keep a missing matching row distinct from other maintenance conflicts.
var errUpgradeTargetPolicy = fmt.Errorf("target policy: %w", ErrConflict)

// lockTargetPolicy checks the exact target in the locked node's pool. Use it
// only for new requests, before assessNew rechecks time after lock waits.
// Release authentication and the helper-only delta are separate checks.
func (l upgradeMaintenanceLock) lockTargetPolicy(ctx context.Context, policy string, target hostruntime.RuntimeArtifacts) error {
	if !target.Valid() || !commandID.MatchString(policy) {
		return ErrInvalid
	}
	raw, err := json.Marshal(target)
	if err != nil {
		return err
	}
	// Match both the JSONB value and the digest from ApproveArtifacts.
	// Decoding the row into the struct would ignore extra manifest fields.
	sum := sha256.Sum256(raw)
	var id string
	err = l.tx.QueryRowContext(ctx, `SELECT p.id FROM nodes n
		JOIN node_artifact_policies p ON p.pool=n.pool
		WHERE n.id=$1 AND p.id=$2 AND p.revoked_at IS NULL
		AND p.manifest=$3::jsonb AND p.manifest_sha256=$4
		FOR SHARE OF p`, l.node, policy, string(raw), hex.EncodeToString(sum[:])).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return errUpgradeTargetPolicy
	}
	return err
}

// assessBinaryUpgrade derives the only artifact change allowed for a new
// class (ii) request. The caller must authenticate the installation and
// release, including targetHelper, and resolve retries before this step.
// Nothing returned here authorizes execution outside the transaction.
func (l upgradeMaintenanceLock) assessBinaryUpgrade(ctx context.Context, source hostruntime.HostGeneration, policy, targetHelper string) (NodeMaintenancePlan, hostruntime.RuntimeArtifacts, error) {
	var zero NodeMaintenancePlan
	var none hostruntime.RuntimeArtifacts
	if !source.ValidQualificationGeneration() || source.CgroupDevice == 0 || source.CgroupInode == 0 ||
		!commandHash.MatchString(targetHelper) || targetHelper == source.HelperSHA256 {
		return zero, none, ErrInvalid
	}
	target := *source.Artifacts
	target.Helper = targetHelper
	if err := l.lockTargetPolicy(ctx, policy, target); err != nil {
		return zero, none, err
	}
	plan, err := l.assessNew(ctx, source.SHA256())
	if err != nil {
		return zero, none, err
	}
	return plan, target, nil
}
