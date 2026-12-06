//go:build !linux

package nodeteardown

import "context"

// Apply refuses on unsupported platforms.
func Apply(context.Context, Environment, ApplyInput) (ApplyResult, error) {
	return ApplyResult{}, &Refusal{Reason: RefusalUnsupportedPlatform}
}

// Verify refuses on unsupported platforms.
func Verify(context.Context, Environment, []byte) (VerifyReport, error) {
	return VerifyReport{Status: "refused"}, &Refusal{Reason: RefusalUnsupportedPlatform}
}
