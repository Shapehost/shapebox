package localhelper

import "github.com/ccycv/agents-cloud/internal/installer"

// preflightPolicy is the helper's qualification policy digest (preimage
// version 2). The node-agent pin is bound relative to the running helper,
// whose executable digest the generation observer supplies; see
// installer.PreflightPolicyDigest for the exact self-pin rule.
func preflightPolicy(c installer.Config, s installer.Snapshot, helperSHA256 string) (string, error) {
	return installer.PreflightPolicyDigest(c, s, helperSHA256)
}
