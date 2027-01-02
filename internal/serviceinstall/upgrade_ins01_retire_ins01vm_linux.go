//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && ins01retire && !ins01rollback && !ins01interrupt

package serviceinstall

import (
	"context"
	"os"
	"reflect"
	"slices"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// The trusted caller obtains a new confirmation from a later authenticated
// heartbeat for this exact installation. An earlier ack or inventory echo
// cannot supply freshness: SettlementAck itself carries no sequence/time.
type INS01ReportReadback func(context.Context, INS01ReportArm) (upgradegrant.SettlementAck, error)

// INS01LaunchRetiring adds one fresh readback and marker-only retirement to
// the reporting rehearsal. The ordinary reporting entry point is unchanged.
func INS01LaunchRetiring(ctx context.Context, in INS01LaunchInput, exchange INS01ReportExchange, readback INS01ReportReadback) (upgradegrant.Terminal, INS01ForwardRuntimeReport, string) {
	if readback == nil {
		return upgradegrant.Terminal{}, INS01ForwardRuntimeReport{}, "retire-readback-input"
	}
	return ins01LaunchReporting(ctx, in, exchange, &ins01ForwardRetirement{readback: readback})
}

type ins01RetirementHistory struct {
	source upgradeCurrentSource
	reply  upgradeCurrentReply
	latest string
}

func ins01PinRetirementHistory(source upgradeCurrentSource, reply upgradeCurrentReply) (ins01RetirementHistory, error) {
	if !source.boundedPins() || source.firstReportSHA256 != "" || !reply.bounded() || reply.Signature != nil {
		return ins01RetirementHistory{}, ErrRecoveryRequired
	}
	source = source.clonePins()
	// Signed retirement never asks the old planning responder for a head.
	source.Fetch = nil
	reply.Proofs = slices.Clone(reply.Proofs)
	return ins01RetirementHistory{source, reply, reply.digest()}, nil
}

func (p ins01RetirementHistory) matches(source upgradeCurrentSource, reply upgradeCurrentReply) bool {
	source.Fetch = nil
	return p.latest != "" && p.reply.Signature == nil && reply.Signature == nil && p.reply.digest() == p.latest && reply.digest() == p.latest &&
		reflect.DeepEqual(p.source, source) && reflect.DeepEqual(p.reply, reply)
}

type ins01ForwardRetirement struct {
	readback        INS01ReportReadback
	history         ins01RetirementHistory
	arm             INS01ReportArm
	journal         *upgradeJournalSnapshot
	intent          reservedUpgradeIntent
	pinned, started bool
}

func (p *ins01ForwardRetirement) pin(ctx context.Context, r *ins01ForwardReportReview, arm INS01ReportArm) error {
	if p == nil || p.pinned || p.started || p.readback == nil || r == nil || !r.fresh(ctx) || !machines.UpgradeReportObservation(arm).Valid() ||
		arm.Report != r.terminal || arm.Generation != r.owner.reg.Generation || arm.FirstSequence != r.owner.reg.Sequence {
		return ErrRecoveryRequired
	}
	d := r.session.timeline.draft
	if arm.Head != d.authorities.report || arm.Node != d.scope.node || r.session.timeline.record.Load() == nil {
		return ErrRecoveryRequired
	}
	history, err := ins01PinRetirementHistory(d.in.catalog, r.reply)
	if err != nil {
		return ErrRecoveryRequired
	}
	journal, err := scanUpgradeRecords(r.data)
	if err != nil || !r.fresh(ctx) {
		return ErrRecoveryRequired
	}
	p.history, p.arm, p.journal, p.intent = history, arm, journal, *r.session.timeline.record.Load()
	p.pinned = true
	return nil
}

func (p *ins01ForwardRetirement) intact(ctx context.Context, r *ins01ForwardReportReview, arm INS01ReportArm) bool {
	if p == nil || !p.pinned || r == nil || !r.guard(ctx) || p.arm != arm || r.terminal != arm.Report || p.journal == nil ||
		!p.history.matches(r.session.timeline.draft.in.catalog, r.reply) || r.session.timeline.record.Load() == nil || *r.session.timeline.record.Load() != p.intent {
		return false
	}
	current, err := scanUpgradeRecords(r.data)
	return err == nil && reflect.DeepEqual(p.journal, current) && r.guard(ctx)
}

type ins01RetirementAck struct {
	arm      INS01ReportArm
	ack      upgradegrant.SettlementAck
	received time.Time
	used     atomic.Bool
}

// The readback is requested exactly once after first settlement. Its wait
// is separate from the short filesystem mutation window.
func ins01AwaitRetirement(ctx context.Context, arm INS01ReportArm, readback INS01ReportReadback, intact func(context.Context) bool) (*ins01RetirementAck, error) {
	if upgradeReviewExpired(ctx) || readback == nil || intact == nil || !machines.UpgradeReportObservation(arm).Valid() || !intact(ctx) {
		return nil, ErrRecoveryRequired
	}
	wait, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	ack, err := readback(wait, arm)
	if err != nil || upgradeReviewExpired(wait) || !ack.Matches(arm.Node, arm.Report) || !intact(wait) {
		return nil, ErrRecoveryRequired
	}
	return &ins01RetirementAck{arm: arm, ack: ack, received: time.Now()}, nil
}

func (a *ins01RetirementAck) consume(ctx context.Context, arm INS01ReportArm) (upgradegrant.SettlementAck, error) {
	if a == nil || !a.used.CompareAndSwap(false, true) || upgradeReviewExpired(ctx) || a.arm != arm ||
		a.received.IsZero() || time.Now().Before(a.received) || time.Since(a.received) >= 15*time.Second || !a.ack.Matches(arm.Node, arm.Report) {
		return upgradegrant.SettlementAck{}, ErrRecoveryRequired
	}
	return a.ack, nil
}

func (p *ins01ForwardRetirement) finish(ctx context.Context, r *ins01ForwardReportReview, arm INS01ReportArm) (why string) {
	if p.started || !p.intact(ctx, r, arm) || !r.fresh(ctx) {
		return "retire-input"
	}
	p.started = true
	ack, err := ins01AwaitRetirement(ctx, arm, p.readback, func(step context.Context) bool { return p.intact(step, r, arm) && r.fresh(step) })
	if err != nil {
		return "retire-readback"
	}
	step, cancel := context.WithDeadline(ctx, ack.received.Add(15*time.Second))
	defer cancel()
	roots := r.session.timeline.draft.in.roots
	held, err := lockUpgradeServiceRoots(r.data, roots.units, roots.config, TeardownUnitDir, configRoot)
	if err != nil {
		return "retire-roots"
	}
	defer func() {
		ok := held.intact()
		a, b := held.config.held.Close(), held.units.held.Close()
		if !ok || a != nil || b != nil {
			why = "retire-roots-close"
		}
	}()
	fd, err := interruptedOpen(int(r.data.Fd()), terminalStageName, unix.O_DIRECTORY)
	if err != nil {
		return "retire-staging"
	}
	dir := os.NewFile(uintptr(fd), r.data.Name()+"/"+terminalStageName)
	defer func() {
		if dir.Close() != nil {
			why = "retire-staging-close"
		}
	}()
	stage, err := pinTerminalStage(r.data, dir)
	if err != nil {
		return "retire-staging-pin"
	}
	guard := func(current context.Context) bool { return held.intact() && p.intact(current, r, arm) }
	// Pin both live PIDs across the whole mutation. Procfs, systemd and
	// generation checks must retain the original qualified invocations.
	_, err = withRunningProcesses(step, r.owner.units.node.MainPID, r.owner.units.helper.MainPID, func() (runningUpgradeUnits, error) {
		if !r.fresh(step) || !p.live(step, r, guard) {
			why = "retire-live-before"
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		intent := func(current context.Context) bool {
			at, err := r.session.timeline.intent(current)
			return err == nil && at.Equal(p.intent.At) && *r.session.timeline.record.Load() == p.intent && guard(current)
		}
		why = ins01RetireChecked(step, stage, p.history, arm, ack, guard, intent, (*os.File).Sync)
		if why != "" {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		if !p.live(step, r, guard) {
			why = "retire-live-after"
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		return r.owner.units, nil
	})
	if err != nil || why != "" || !guard(step) || !stage.intact() || !upgradeAgentRecordAbsent(r.marker.state, upgradeReportMarkerName) {
		if why == "" {
			why = "retire-final"
		}
		return why
	}
	return ""
}

func (p *ins01ForwardRetirement) live(ctx context.Context, r *ins01ForwardReportReview, guard func(context.Context) bool) bool {
	var proof upgradeHistoricalProof
	var plan upgradeJournalPlan
	if !guard(ctx) || !canonicalUpgradeRecord(r.historical, &proof) || !canonicalUpgradeRecord(r.session.timeline.draft.next.Plan, &plan) {
		return false
	}
	live := runningReportReview{
		observe: func(step context.Context, installed Plan, digest string) (runningUpgradeUnits, error) {
			if !guard(step) {
				return runningUpgradeUnits{}, ErrRecoveryRequired
			}
			units, err := observeRunningUpgrade(step, installed, digest)
			if err != nil || units != r.owner.units || digest != ins01LaunchAgent || !guard(step) {
				return runningUpgradeUnits{}, ErrRecoveryRequired
			}
			return units, nil
		},
		generation: func(step context.Context, pid int) (hostruntime.GenerationObservation, error) {
			if pid != r.owner.units.process.pid || !guard(step) {
				return hostruntime.GenerationObservation{}, ErrRecoveryRequired
			}
			g, err := runningHelperGeneration(step, pid)
			if err != nil || !g.Valid() || !g.RestrictedNetwork || g.SHA256 != p.arm.Generation || !guard(step) {
				return hostruntime.GenerationObservation{}, ErrRecoveryRequired
			}
			return g, nil
		},
	}
	generation, err := live.compare(ctx, proof, plan, r.owner.units.process.executable)
	return err == nil && generation == p.arm.Generation && guard(ctx)
}

// Exactly two intent rereads bracket the authorized move. A late refusal
// remains a failure even if the verified marker was already retired.
func ins01RetireChecked(ctx context.Context, stage *terminalStage, history ins01RetirementHistory, arm INS01ReportArm, ack *ins01RetirementAck, guard, intent func(context.Context) bool, syncFile func(*os.File) error) string {
	if upgradeReviewExpired(ctx) || guard == nil || intent == nil || syncFile == nil || !guard(ctx) || !intent(ctx) || !guard(ctx) {
		return "retire-intent-before"
	}
	confirm := func(step context.Context) (upgradegrant.SettlementAck, error) {
		if !guard(step) {
			return upgradegrant.SettlementAck{}, ErrRecoveryRequired
		}
		return ack.consume(step, arm)
	}
	sync := func(f *os.File) error {
		if !guard(ctx) || syncFile(f) != nil || !guard(ctx) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if retireSignedUpgradeTerminal(ctx, stage, history.source, history.latest, history.reply, arm.Report, confirm, sync) != nil {
		return "retire-marker"
	}
	if !guard(ctx) || !intent(ctx) || !guard(ctx) {
		return "retire-intent-after"
	}
	return ""
}
