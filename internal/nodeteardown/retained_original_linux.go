package nodeteardown

import (
	"context"
	"maps"
	"slices"
)

// originalObservation constructs an unsigned candidate only at the original
// teardown, before any paths can be reused. The caller must independently
// authenticate the host, ordered prefix and current plan/receipt pins. It
// cannot reconstruct historical verification or authorize a new installation.
func originalObservation(ctx context.Context, env Environment, root *fsys, host Host, pins []retainedPin, o retainedObservation) (retainedOriginalStatement, bool) {
	var statement retainedOriginalStatement
	if env.Units == nil || !retainedWitnessPins(pins) {
		return statement, false
	}
	pins = slices.Clone(pins)
	ok := withRetainedLock(ctx, env, root, host, o, func(ctx context.Context, fs *fsys, data int, held func() bool, o retainedObservation) bool {
		journals := inspectRetainedJournals(ctx, data, host, pins, o)
		if journals == nil {
			return false
		}
		archives := inspectRetainedArchives(ctx, env, fs, host, pins, o)
		if archives == nil || !held() {
			return false
		}
		r, err := DecodeReceipt(o.Journals[len(o.Journals)-1].Receipt)
		if err != nil {
			return false
		}
		report := verifyReceipt(ctx, env, fs, r)
		if report.Status != StatusVerified || !held() || !maps.Equal(archives, inspectRetainedArchives(ctx, env, fs, host, pins, o)) ||
			!slices.Equal(journals, inspectRetainedJournals(ctx, data, host, pins, o)) {
			return false
		}
		statement = retainedOriginalStatement{Host: host, NodeID: r.CP.NodeID, InstallPlanSHA256: r.Install.PlanDigest, Prefix: pins, Report: report}
		return true
	})
	if !ok {
		return retainedOriginalStatement{}, false
	}
	return statement, true
}
