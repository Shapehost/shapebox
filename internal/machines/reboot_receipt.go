package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// RebootRetirementReceipt reads already committed evidence. It never signs a
// grant, renews registration, invokes a helper, or changes reservation state.
// Registration expiry does not invalidate a receipt completed within its window.
func (s *Store) RebootRetirementReceipt(ctx context.Context, leaf *x509.Certificate, operation string) (hostruntime.RebootRetirementReceipt, error) {
	var out hostruntime.RebootRetirementReceipt
	if !commandID.MatchString(operation) {
		return out, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	var node, registration string
	if e = tx.QueryRowContext(ctx, `SELECT node_id,registration_id FROM machine_reboot_retirements WHERE operation_id=$1`, operation).Scan(&node, &registration); e != nil {
		if e == sql.ErrNoRows {
			return out, ErrUnauthorized
		}
		return out, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return out, e
	}
	var commandRaw, fenceRaw, resultRaw []byte
	if e = tx.QueryRowContext(ctx, `SELECT command,fence,result FROM machine_reboot_retirements WHERE operation_id=$1 AND completed_at IS NOT NULL AND superseded_at IS NULL`, operation).Scan(&commandRaw, &fenceRaw, &resultRaw); e != nil {
		if e == sql.ErrNoRows {
			return out, ErrConflict
		}
		return out, e
	}
	in, _, e := loadRebootRegistration(ctx, tx, registration)
	if e != nil {
		return out, e
	}
	out.Graph = in.Graph
	var fence RebootFence
	if json.Unmarshal(commandRaw, &out.Command) != nil || json.Unmarshal(fenceRaw, &fence) != nil || json.Unmarshal(resultRaw, &out.Result) != nil || !out.Valid() || out.Command.OperationID != operation || out.Command.RegistrationSHA256 != in.Registration.SHA256() || out.Command.FenceSHA256 != rebootFenceHash(fence) {
		return hostruntime.RebootRetirementReceipt{}, ErrConflict
	}
	if e = tx.Commit(); e != nil {
		return hostruntime.RebootRetirementReceipt{}, e
	}
	return out, nil
}
