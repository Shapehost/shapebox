//go:build linux && integration && ins01vm && ins01cycle

package serviceinstall

import (
	"context"
	"os"
	"reflect"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/release"
)

// Reacquire DATA under the original occupied owner lease. The receipt
// context and its process and directory watches remain live even though
// the transport commits to the (longer) forward deadline. No child
// executable, packet endpoint or journal writer is available here.
func (first ins01VMFirst) checkReservedSource(ctx, owner context.Context, r writerIntentInspection, q writerIntentRequest, res writerIntentReservation, spend bool, decision func(writerIntentTransport, writerJournalSource) string) (why string) {
	l := res.life
	e, err := r.evidence(q.path, q.next, q.forward)
	if err != nil || l == nil || l.lease == nil || l.intact(ctx) != nil || l.started || l.running || spend && decision == nil ||
		e.Installed.Config.Runtime == nil || e.SecurityFloor == nil || e.Generation.SHA256() != first.enrolled.Generation ||
		len(q.rows) != 1 || !r.input.matchesInstaller(q.issuer, q.catalog, q.prior, q.rows) {
		return "source-input"
	}
	releaseFile := func(f *os.File) {
		if f.Close() != nil {
			why = "source-close"
		}
	}
	data, err := lockData(q.path)
	if err != nil {
		return "source-lock"
	}
	defer releaseFile(data)
	units, err := os.Open(TeardownUnitDir)
	if err != nil {
		return "source-units"
	}
	defer releaseFile(units)
	config, err := os.Open(configRoot)
	if err != nil {
		return "source-config"
	}
	defer releaseFile(config)
	in := r.input.cloneTrust()
	in.roots = observationRoots{q.opt, units, config}
	if !in.roots.intact() || requireNoUpgradeJournal(data) != nil || in.protected(ctx) != nil {
		return "source-roots"
	}
	before, err := r.files(ctx, data, q.opt, q.catalog, e)
	if err != nil {
		return "source-before"
	}
	pins, err := q.catalog.initialPins(ctx, upgradeSnapshot{
		InstallIntentSHA256:  hash(installIntentBytes(first.plan)),
		InstallReceiptSHA256: hash([]byte(q.catalog.Initial.Completion)),
	})
	if err != nil {
		return "source-install"
	}
	target := q.catalog.Releases[first.review.R2.Manifest]
	_, _, digests, err := release.VerifyWithDigests(ctx, target.Manifest, target.Signature, target.Archive, target.Key,
		release.Expectation{Version: ins01R2, OS: "linux", Arch: "amd64", MinSecurityEpoch: *e.SecurityFloor})
	if err != nil || !target.matches(ctx, e) || digests.SignatureSHA256 != first.review.R2.Signature || l.intact(ctx) != nil {
		return "source-release"
	}
	lease, err := hostruntime.PinFleetHandoff(e.Installed.Config.Runtime.Capacity)
	if err != nil {
		return "source-fleet"
	}
	defer func() {
		if lease.Close() != nil {
			why = "source-lease-close"
		}
	}()
	retention := reviewedINS01Retention(ctx)
	observe := observeRunningUpgrade
	if retention != nil {
		if !spend {
			return "source-permission"
		}
		observe = retention.observe
	}
	sample := func(step context.Context) (restoredFleetSource, error) {
		if step != l.forward || upgradeReviewExpired(ctx) || l.intact(ctx) != nil || !lease.Intact() || !in.roots.intact() {
			return restoredFleetSource{}, ErrRecoveryRequired
		}
		// Delegate live I/O to the shorter watched receipt context.
		source, err := captureRestoredFleetSource(ctx, first.plan, r.approved.journal, first.enrolled.Generation,
			runningReportReview{observe, runningHelperGeneration},
			func(step context.Context, p upgradeHelperProcess) bool {
				return p == first.live.process && p.holdsFleet(step, lease.HeldBy)
			}, nodeHealthUsec)
		if err != nil || source.units != first.live.stageUnitsDigest() || !lease.Intact() || l.intact(ctx) != nil || !in.roots.intact() {
			return restoredFleetSource{}, ErrRecoveryRequired
		}
		return source, nil
	}
	source, err := sample(l.forward)
	if err != nil {
		return "source-sample"
	}
	guard := requireNoUpgradeJournal
	if retention != nil {
		guard = retention.guard
	}
	protected := in.protected
	in.protected = func(step context.Context) error {
		if step != l.forward || !lease.Intact() || l.intact(ctx) != nil || protected(ctx) != nil || guard(data) != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	head := upgradeIssuerHead{1, hash([]byte(q.rows[0]))}
	review := writerIntentReview{input: in, pins: pins, head: head, signature: digests.SignatureSHA256, proposal: q.next, forward: q.forward}
	v := writerIntentTransport{scope: l.scope, pin: r.pin, key: l.scope.intent.key, expected: r.expected, review: review, owner: owner, lost: r.lost, source: source, sample: sample}
	binding := v.binding(l.forward)
	ticket := l.scope.admissionTicket(r.approved.trust)
	if !res.holds(l.forward, v) || !v.matches(l.forward, binding, ticket) || !v.intact(l.forward, binding) {
		return "source-binding"
	}
	// A different helper incarnation or a changed ticket must fail even
	// with the right owner, signed releases and held service locks.
	drift := v
	drift.source.process.start++
	ticket[0] ^= 1
	if drift.matches(l.forward, binding, l.scope.admissionTicket(r.approved.trust)) ||
		v.matches(l.forward, binding, ticket) || l.acceptsObservation(l.forward, r.approved.journal, q.next.Plan, q.next.Observation) {
		return "source-negative"
	}
	if decision != nil {
		if step := decision(v, writerJournalSource{data: data, fleet: lease}); step != "" {
			return step
		}
	}
	same := false
	if retention != nil && retention.staged() {
		same = retention.sourceAfter(ctx, data, q.opt, before)
	} else {
		after, err := r.files(ctx, data, q.opt, q.catalog, e)
		if err == nil {
			same = reflect.DeepEqual(before, after)
			if retention != nil {
				same = before.destination == after.destination && reflect.DeepEqual(before.archives, after.archives) &&
					retention.changed(before.root, before.journal) && retention.guard(data) == nil
			}
		}
	}
	if !same || !res.holds(l.forward, v) || l.started != spend || l.running || !l.waitedAt.IsZero() ||
		guard(data) != nil || !in.roots.intact() || in.protected(l.forward) != nil ||
		!v.matches(l.forward, binding, l.scope.admissionTicket(r.approved.trust)) {
		return "source-continuity"
	}
	return ""
}
