//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
)

// During handoff the installer still owns DATA. The stopped-agent lock is
// separately required from admission closure until the authenticated stage
// observer retires at helper_verified. The running service is measured from
// fresh first-heartbeat evidence and never from the child's registration.
func (s *ins01LaunchSession) observing(ctx context.Context) error {
	if s == nil || s.timeline == nil || s.timeline.draft == nil || !s.announced.Load() || s.ended.Load() || s.failed.Load() || ctx == nil || upgradeReviewExpired(ctx) {
		s.rejectQualification("qualification-context")
		return s.fail()
	}
	h := s.holder.Load()
	if h == nil || h.live == nil || h.lost.Load() || h.live(ctx) != nil || h.data.Load() == nil || !h.held(ctx, false) {
		s.rejectQualification("qualification-data")
		return s.fail()
	}
	o := h.stage.Load()
	if o == nil || o != s.timeline.stage.Load() || o.failed.Load() || o.reviewed != s.timeline.draft.reviewed || !s.timeline.holds(ctx) {
		s.rejectQualification("qualification-stage")
		return s.fail()
	}
	if INS01RollbackPair {
		if s.barrier == nil || !s.barrier.rollback.protected(ctx, h, o) {
			return s.fail()
		}
	} else if o.retired.Load() {
		if !h.forwardHeld(ctx) {
			s.rejectQualification("qualification-held")
			return s.fail()
		}
	} else if o.admissionClosed.Load() && !h.held(ctx, true) {
		return s.fail()
	}
	if h.live(ctx) != nil || h.lost.Load() || o.failed.Load() || !h.held(ctx, false) || s.failed.Load() || upgradeReviewExpired(ctx) {
		s.rejectQualification("qualification-recheck-owner")
		return s.fail()
	}
	return nil
}

// Start only after the parent has observed the actual DATA holder. The
// installed child may not retire that lock or publish a completed report
// until the independent observer has seen its own confirmed heartbeat.
func (s *ins01LaunchSession) observe(ctx context.Context, request ins01LaunchRequest, submit func(context.Context, machines.UpgradeHeartbeatEvidence) error) error {
	if s == nil || s.first == nil || s.barrier == nil || s.barrier.arrived == nil || s.barrier.measured == nil || s.timeline == nil ||
		s.timeline.draft == nil || s.timeline.draft.authorities == nil || ctx == nil || upgradeReviewExpired(ctx) || submit == nil || !request.authorized() {
		return s.fail()
	}
	select {
	case <-s.first:
	case <-ctx.Done():
		return s.fail()
	}
	// The first guard publishes the measured holder just before its caller
	// pins the observer. Rollback begin waits only for the running source.
	for s.timeline.stage.Load() == nil {
		if s.failed.Load() || s.timeline.failed.Load() || upgradeReviewExpired(ctx) {
			return s.fail()
		}
		select {
		case <-time.After(time.Millisecond):
		case <-ctx.Done():
			return s.fail()
		}
	}
	if s.observing(ctx) != nil {
		return s.fail()
	}
	d := s.timeline.draft
	in := d.in
	head, err := d.authorities.head(ctx)
	if err != nil || s.observing(ctx) != nil {
		return s.fail()
	}
	sample := INS01ObservationInput{
		turn: s.barrier.start,
		Data: in.state.data, Agent: in.state.agent, Opt: in.roots.opt, Units: in.roots.units, Config: in.roots.config,
		Observation: d.next.Observation, PlanSHA256: d.reviewed, InstallSHA256: request.completion, ManifestSHA256: ins01LaunchTarget, TargetSHA256: ins01LaunchAgent,
		IssuerHeadSHA256: head.HeadSHA256, NodeConfig: []byte(in.catalog.Initial.NodeConfig), NodeCA: in.ca, HelperPreflight: []byte(in.catalog.Initial.HelperPreflight),
		Enrollment: request.enrolled, Intent: s.timeline.intent, Issuer: d.authorities.head, Protected: s.observing,
	}
	if INS01RollbackPair {
		return s.observeRollback(ctx, sample, head, submit)
	}
	return s.observeHeartbeat(ctx, sample, head, submit, INS01ObserveLaunch)
}

type ins01ForwardSubmit = func(context.Context, machines.UpgradeHeartbeatEvidence) error

// Keep both handoffs together. The installer needs the helper before
// registration, and the final observation requires both confirmations.
func (s *ins01LaunchSession) observeHeartbeat(ctx context.Context, sample INS01ObservationInput, head machines.UpgradeIssuerHead,
	submit ins01ForwardSubmit, observe func(context.Context, INS01ObservationInput, ins01ForwardSubmit) error) error {
	type measured struct {
		evidence machines.UpgradeHeartbeatEvidence
		until    time.Time
	}
	var accepted atomic.Pointer[measured]
	confirm := func(step context.Context, e machines.UpgradeHeartbeatEvidence) error {
		if sample.Protected(step) != nil || e.Head != head || e.Forward == nil || e.Rollback != nil || e.Forward.Pending.Plan != sample.PlanSHA256 ||
			!s.barrier.start.finish(step) {
			s.barrier.start.reject("observer-ready")
			return s.fail()
		}
		until, ok := step.Deadline()
		registered := *e.Forward
		if !ok || submit(step, e) != nil || *e.Forward != registered || sample.Protected(step) != nil {
			s.barrier.start.reject("observer-submit")
			return s.fail()
		}
		select {
		case <-s.barrier.arrived:
		case <-step.Done():
			return s.fail()
		}
		e.Forward = &registered
		if !accepted.CompareAndSwap(nil, &measured{e, until}) {
			return s.fail()
		}
		return sample.Protected(step)
	}
	if observe(ctx, sample, confirm) != nil || !s.barrier.used.Load() || sample.Protected(ctx) != nil {
		return s.fail()
	}
	m := accepted.Load()
	if m == nil || m.until.IsZero() {
		return s.fail()
	}
	step, cancel := context.WithDeadline(ctx, m.until)
	defer cancel()
	if s.barrier.qualify(step, m.evidence, sample.Protected) != nil {
		return s.fail()
	}
	return nil
}
