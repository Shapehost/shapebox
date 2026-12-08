package localhelper

import "github.com/shapehost/shapebox/internal/hostruntime"

// withRebootRecoveryFence binds the protected reboot recovery registry to a
// runtime profile. Every owner-workspace lock and fleet open derived from the
// returned profile then refuses a root that the registry fences. Without the
// binding the hostruntime fence is a no-op, so every helper mode that opens a
// fleet or manager from the smoke profile must pass through here.
func withRebootRecoveryFence(c Config, p hostruntime.Profile) hostruntime.Profile {
	if c.RebootRecovery == nil {
		return p
	}
	return hostruntime.WithRecoveryState(p, c.RebootRecovery.StateDirectory, c.RebootRecovery.StateDirectoryIdentity)
}
