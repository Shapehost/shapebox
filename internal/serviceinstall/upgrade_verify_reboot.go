package serviceinstall

import (
	"context"
	"strings"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// RebootVerification contains independent observations. A verifier never
// uses the receipt under review to select its expected pins.
type RebootVerification struct {
	CheckpointSHA256, OperatorIntentSHA256, ReceiptSHA256, QualificationSHA256 string
}

// Valid rejects missing, noncanonical or reused pins before any host access.
func (v RebootVerification) Valid() bool {
	seen := make(map[string]bool, 4)
	for _, pin := range [...]string{v.CheckpointSHA256, v.OperatorIntentSHA256, v.ReceiptSHA256, v.QualificationSHA256} {
		if len(pin) != 64 || !validHash(pin) || pin == strings.Repeat("0", 64) || seen[pin] {
			return false
		}
		seen[pin] = true
	}
	return true
}

// VerifiedReboot describes a local comparison. This result is neither a
// readiness verdict nor authority to report, continue, or clear an attempt.
type VerifiedReboot struct {
	Scope               string `json:"scope"`
	Outcome             string `json:"outcome"`
	UpgradePlanSHA256   string `json:"upgrade_plan_sha256"`
	ReceiptSHA256       string `json:"receipt_sha256"`
	JournalStages       int    `json:"journal_stages"`
	HeartbeatSequence   int64  `json:"heartbeat_sequence"`
	QualificationSHA256 string `json:"qualification_sha256"`
	Ready               string `json:"ready"`
}

// VerifyRebootRollback is restricted to the first interrupted class II
// upgrade, recovered from a witnessed swap on the current boot. The caller
// excludes changes to the installation and supplies independent review pins.
func VerifyRebootRollback(ctx context.Context, planPath, recoveryDir string, want RebootVerification) (VerifiedReboot, error) {
	if ctx == nil || ctx.Err() != nil || !safePathText(planPath) || !safePathText(recoveryDir) || len(planPath) > 4095 || len(recoveryDir) > 4095 || planPath == recoveryDir || !want.Valid() {
		return VerifiedReboot{}, ErrRecoveryRequired
	}
	return checkRebootRollback(ctx, planPath, recoveryDir, want)
}

func verifiedReboot(r upgradegrant.RebootRollbackReceipt, want RebootVerification) VerifiedReboot {
	return VerifiedReboot{
		Scope: "installed_reboot_rollback", Outcome: r.Outcome, UpgradePlanSHA256: r.Binding.PlanSHA256,
		ReceiptSHA256: want.ReceiptSHA256, JournalStages: len(r.Stages), HeartbeatSequence: r.HeartbeatSequence,
		QualificationSHA256: r.QualificationSHA256, Ready: "not_claimed",
	}
}
