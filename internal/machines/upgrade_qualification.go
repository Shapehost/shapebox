package machines

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// UpgradeQualification is a point-in-time comparison for a separately
// witnessed recovery. Sequence and any invocation describe the latest heartbeat.
// The acceptance binds the node, generation, epoch and qualification digest.
// It cannot by itself attest to a service restart or grant admission.
type UpgradeQualification struct {
	Sequence         int64     `json:"heartbeat_sequence"`
	Invocation       string    `json:"service_invocation_id,omitempty"`
	Epoch            int64     `json:"epoch"`
	GenerationSHA256 string    `json:"generation_sha256"`
	ReceiptSHA256    string    `json:"receipt_sha256"`
	AcceptedAt       time.Time `json:"accepted_at"`
	ValidUntil       time.Time `json:"valid_until"`
}

// Read the current pointer in the same repeatable-read snapshot and at the
// same sample time as the plan. A prior receipt for the same generation,
// including after an A to B to A transition, cannot substitute for it.
func readUpgradeQualification(ctx context.Context, tx *sql.Tx, p NodeMaintenancePlan) (*UpgradeQualification, error) {
	if !p.Cordoned || p.MaintenanceMode != NodeModeCordoned || !p.RuntimeDrained || !p.Upgrade.Allowed ||
		!p.HeartbeatCurrent || p.LastHeartbeat == nil || p.InventoryState != "Ready" ||
		!commandHash.MatchString(p.ReportedGenerationSHA256) || p.GeneratedAt.IsZero() {
		return nil, nil
	}
	var q UpgradeQualification
	var challenge string
	var fingerprint, caps, receipt []byte
	err := tx.QueryRowContext(ctx, `
 SELECT n.last_sequence,n.capabilities,n.cert_fingerprint,q.epoch,q.generation_sha256,q.id,
        q.receipt_sha256,q.receipt,q.accepted_at,q.valid_until
 FROM nodes n
 JOIN node_capacities d ON d.node_id=n.id AND d.maintenance AND NOT d.drain_only
 JOIN node_certificates c ON c.node_id=n.id AND c.fingerprint=n.cert_fingerprint
 JOIN node_qualifications q ON q.node_id=n.id AND q.id=n.qualification_id
 WHERE n.id=$1 AND n.reported_generation=$2 AND n.last_heartbeat_at=$3
 AND n.last_sequence>0 AND n.last_heartbeat_at BETWEEN c.not_before AND $4
 AND n.last_heartbeat_at>$4::timestamptz-interval '2 minutes'
 AND n.state='Validating' AND n.revoked_at IS NULL AND n.upgrade_heartbeat IS NULL
 AND c.status='active' AND c.serial=n.cert_serial AND c.not_before=n.cert_not_before
 AND c.not_after=n.cert_not_after AND c.not_after>$4 AND isfinite(c.not_after)
 AND q.epoch=n.qualification_epoch AND q.generation_sha256=n.reported_generation
 AND q.retired_at IS NULL AND q.accepted_at BETWEEN q.issued_at AND $4
 AND q.issued_at>=c.not_before AND q.accepted_at<q.expires_at
 AND q.valid_until=n.qualification_valid_until AND q.valid_until>$4 AND isfinite(q.valid_until)
 AND octet_length(q.receipt::text)<=65536 AND octet_length(n.capabilities::text)<=16384`,
		p.NodeID, p.ReportedGenerationSHA256, *p.LastHeartbeat, p.GeneratedAt).
		Scan(&q.Sequence, &caps, &fingerprint, &q.Epoch, &q.GenerationSHA256, &challenge,
			&q.ReceiptSHA256, &receipt, &q.AcceptedAt, &q.ValidUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	generation, invocation, valid := upgradegrant.ParseQualificationCapabilities(caps)
	if !valid || generation != q.GenerationSHA256 {
		return nil, nil
	}
	if _, err := restartQualificationGeneration(receipt, q.ReceiptSHA256, q.GenerationSHA256, challenge); err != nil {
		return nil, nil
	}
	ok, err := audit.CheckUpgradeQualification(ctx, tx, p.NodeID, challenge, q.GenerationSHA256, q.ReceiptSHA256, fingerprint, q.AcceptedAt, p.GeneratedAt)
	if err != nil || !ok {
		return nil, err
	}
	q.Invocation = invocation
	q.AcceptedAt, q.ValidUntil = q.AcceptedAt.UTC(), q.ValidUntil.UTC()
	return &q, nil
}
