//go:build linux && integration && ins01vm && (!ins01cycle || !ins01writer || !ins01stage || !ins01stop)

package serviceinstall

import "context"

// INS01StopEnabled prevents issuance in every earlier fixture mode.
const INS01StopEnabled = false

// CheckINS01VMStopReceipt never falls back to a stage-only check.
func CheckINS01VMStopReceipt(context.Context, Plan, string, string, string, INS01VMEnrollment, INS01VMReceipt, string, string) string {
	return "stop-disabled"
}

// WithINS01VMStopMetrics is inert on every earlier fixture build.
func WithINS01VMStopMetrics(ctx context.Context, _ string) (context.Context, func() string) {
	return ctx, nil
}

func ins01StopPoint(context.Context, string) {}
