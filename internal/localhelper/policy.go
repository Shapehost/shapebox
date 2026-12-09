package localhelper

import (
	"context"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
)

// preflightPolicy is the helper's qualification policy digest (preimage
// version 2). The node-agent pin is bound relative to the running helper,
// whose executable digest the generation observer supplies; see
// installer.PreflightPolicyDigest for the exact self-pin rule.
func preflightPolicy(c installer.Config, s installer.Snapshot, helperSHA256 string) (string, error) {
	return installer.PreflightPolicyDigest(c, s, helperSHA256)
}

// helperPreflightObserver is the helper's hostruntime.PolicyObserver: a fresh
// preflight observation of config, the runtime workspace check, then the
// version 2 digest relative to helperSHA256. helperSHA256 is only ever the
// argument policyGeneration passes (the generation's HelperSHA256, hashed from
// /proc/self/exe); it is never derived from config or the snapshot.
func helperPreflightObserver(config installer.Config, observe func(context.Context, installer.Config) (installer.Snapshot, error), workspace func(installer.Snapshot) error) hostruntime.PolicyObserver {
	return func(ctx context.Context, helperSHA256 string) (string, error) {
		snapshot, e := observe(ctx, config)
		if e != nil {
			return "", e
		}
		if e = workspace(snapshot); e != nil {
			return "", e
		}
		return preflightPolicy(config, snapshot, helperSHA256)
	}
}
