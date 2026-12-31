//go:build linux && integration && ins01vm && (!ins01cycle || !ins01writer || !ins01stage || !ins01stop || !ins01quiesce)

package serviceinstall

import "context"

// INS01SnapshotEnabled keeps the request disabled before first issuance.
const INS01SnapshotEnabled = false

// CheckINS01VMThawedReceipt cannot fall back to a plain admission stop.
func CheckINS01VMThawedReceipt(context.Context, Plan, string, string, string, INS01VMEnrollment, INS01VMReceipt, string, string) string {
	return "snapshot-disabled"
}
