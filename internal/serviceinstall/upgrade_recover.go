package serviceinstall

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// RebootRecovery is a fresh operator decision to restore the previous
// release after a witnessed swap. No candidate can be started by this path.
type RebootRecovery struct {
	PlanPath, RecoveryDir, ReleasesDir, Schema                string
	CheckpointSHA256, OperatorIntentSHA256, DecisionSHA256    string
	PublisherSHA256, SourceManifestSHA256, ControlPlaneSHA256 string
}

func independentRebootPins(pins ...string) bool {
	seen := make(map[string]bool, len(pins))
	for _, pin := range pins {
		if len(pin) != 64 || !validHash(pin) || pin == strings.Repeat("0", 64) || seen[pin] {
			return false
		}
		seen[pin] = true
	}
	return len(pins) > 0
}

// Valid rejects incomplete or ambiguous inputs before accessing the installation.
func (v RebootRecovery) Valid() bool {
	for _, name := range []string{v.PlanPath, v.RecoveryDir, v.ReleasesDir} {
		if len(name) > 4095 || !safePathText(name) {
			return false
		}
	}
	return v.PlanPath != v.RecoveryDir && v.PlanPath != v.ReleasesDir && v.RecoveryDir != v.ReleasesDir &&
		machines.ValidRebootSchema(v.Schema) && independentRebootPins(v.CheckpointSHA256, v.OperatorIntentSHA256, v.DecisionSHA256, v.PublisherSHA256, v.SourceManifestSHA256, v.ControlPlaneSHA256)
}

// RecoverReboot consumes the supervisor's socket on all outcomes. Never
// expose an unverified, incomplete or late result, even if a write succeeded.
func RecoverReboot(parent context.Context, req RebootRecovery, observer *os.File) ([]byte, error) {
	if observer == nil {
		return nil, ErrRecoveryRequired
	}
	if parent == nil || parent.Err() != nil || !req.Valid() {
		observer.Close()
		return nil, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
	defer cancel()
	raw, err := recoverReboot(ctx, req, observer)
	if err != nil {
		return nil, err
	}
	r, ok := upgradegrant.ParseRebootRollbackReceipt(raw)
	if !ok || r.CheckpointSHA256 != req.CheckpointSHA256 || r.DecisionSHA256 != req.DecisionSHA256 || r.Evidence.FromManifestSHA256 != req.SourceManifestSHA256 || ctx.Err() != nil {
		return nil, ErrRecoveryRequired
	}
	return raw, nil
}
