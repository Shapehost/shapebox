package hostruntime

import (
	"context"
	"strconv"

	"github.com/shapehost/shapebox/internal/resourcepolicy"
)

// ObserveUpgradeControls reads the live memory controls before the installer
// stops the original node. The caller supplies the verified installation
// policy and release digest and checks the helper PID and start time
// before and after the read. This observation is for continuity checks only.
// It does not change the generation or authorize admission.
func ObserveUpgradeControls(ctx context.Context, policy resourcepolicy.Policy, fleet FleetLimits, qualification *QualificationReserve, helperSHA string, helperPID int) (*ResourceEnvelope, error) {
	if ctx == nil || helperPID <= 1 || helperPID > 1<<31-1 || policy.ValidateStructure() != nil || !fleet.Valid() || !digestPattern.MatchString(helperSHA) {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cfg := resourceEnvelopeConfig{policy: policy, fleet: fleet}
	if qualification != nil {
		reserve := *qualification
		if !reserve.Valid() {
			return nil, ErrInvalid
		}
		cfg.qualification = &reserve
	}
	return observeResourceEnvelopeFor(ctx, cfg, helperSHA, "/proc/"+strconv.Itoa(helperPID)+"/exe")
}
