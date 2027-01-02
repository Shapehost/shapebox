//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && !ins01rollback && !ins01interrupt

package serviceinstall

import (
	"context"
	"encoding/hex"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Pins come from the supervisor's completed installation and independently
// witnessed first target heartbeat. A client report cannot select them.
type INS01ReportArm struct {
	Node, Fingerprint, Generation string
	Head                          machines.UpgradeIssuerHead
	Report                        upgradegrant.Terminal
	FirstSequence                 int64
}

type INS01ReportEvidence struct{ Envelope, Receipt []byte }
type INS01ReportInspection func(context.Context, []byte, func(context.Context, INS01ReportEvidence) error) error
type INS01ReportExchange func(context.Context, INS01ReportArm, INS01ReportInspection) error

// Only the separately tagged retirement entry point supplies this hook.
// Pin its independent history before any external report exchange.
type ins01ReportRetirement interface {
	pin(context.Context, *ins01ForwardReportReview, INS01ReportArm) error
	finish(context.Context, *ins01ForwardReportReview, INS01ReportArm) string
}

type ins01ForwardReporter struct {
	ins01ForwardFleet
	exchange   INS01ReportExchange
	retirement ins01ReportRetirement
	completed  bool
}

// INS01LaunchReporting leaves the terminal marker in place. The exchange
// must use the node's actual authenticated heartbeat and acknowledge only
// after its synchronous installation inspection and CP commit both finish.
func INS01LaunchReporting(ctx context.Context, in INS01LaunchInput, exchange INS01ReportExchange) (upgradegrant.Terminal, INS01ForwardRuntimeReport, string) {
	return ins01LaunchReporting(ctx, in, exchange, nil)
}

func ins01LaunchReporting(ctx context.Context, in INS01LaunchInput, exchange INS01ReportExchange, retirement ins01ReportRetirement) (upgradegrant.Terminal, INS01ForwardRuntimeReport, string) {
	var zero upgradegrant.Terminal
	var none INS01ForwardRuntimeReport
	if exchange == nil || in.recorder != nil || in.interruption != nil || INS01RollbackPair {
		return zero, none, "report-request"
	}
	f := &ins01ForwardReporter{exchange: exchange, retirement: retirement}
	in.recorder = f
	out, why := INS01Launch(ctx, in)
	if why != "" {
		return zero, none, why
	}
	if !f.completed || !out.Valid() || f.report.Version != 1 || f.report.PlanSHA256 != out.Plan || f.report.ReceiptSHA256 != out.Receipt ||
		f.report.Source.GenerationSHA256 != in.Enrolled.Generation || f.report.Target.GenerationSHA256 != f.reg.Generation || upgradeReviewExpired(ctx) {
		return zero, none, "report-result"
	}
	return out, f.report, ""
}

func (f *ins01ForwardReporter) complete(ctx context.Context, s *ins01LaunchSession, out upgradegrant.Terminal) (why string) {
	if f.completed || f.exchange == nil || s == nil || s.timeline == nil || s.timeline.draft == nil || !f.hasTarget() || !out.Valid() ||
		f.report.Version != 1 || f.report.PlanSHA256 != out.Plan || f.report.ReceiptSHA256 != out.Receipt {
		return "report-owner"
	}
	d := s.timeline.draft
	r := &ins01ForwardReportReview{owner: f, session: s, terminal: out, observed: time.Now().UTC()}
	if !r.reaped(ctx) {
		return "report-reaped"
	}
	if r.worker.acquire(ctx, d.in.state) != nil {
		return "report-worker"
	}
	defer func() {
		ok := r.worker.intact(ctx)
		if r.worker.hold.close() != nil || !ok {
			why = "report-worker-close"
		}
	}()
	var err error
	r.data, err = lockData(ins01InstallerData)
	if err != nil {
		return "report-data"
	}
	defer func() {
		if r.data.Close() != nil {
			why = "report-data-close"
		}
	}()
	r.dataStamp, err = lockedUpgradeDataStamp(r.data)
	if err != nil || r.dataStamp.Dev != d.scope.data.DataDevice || r.dataStamp.Ino != d.scope.data.DataInode {
		return "report-data-pin"
	}
	installed := s.timeline.stage.Load().evidence.Installed
	if installed.Config.Runtime == nil {
		return "report-runtime"
	}
	r.fleet, err = hostruntime.PinFleetHandoff(installed.Config.Runtime.Capacity)
	if err != nil {
		return "report-fleet"
	}
	defer func() {
		if r.fleet.Close() != nil {
			why = "report-fleet-close"
		}
	}()
	r.files, err = d.in.roots.openForms(r.data, out.Plan, false)
	if err != nil {
		return "report-forms"
	}
	defer func() {
		if r.files.backups.Close() != nil {
			why = "report-forms-close"
		}
	}()
	if why = r.prepare(ctx); why != "" {
		return why
	}
	defer r.marker.close()
	head, err := d.authorities.head(ctx)
	if err != nil || !r.fresh(ctx) {
		return "report-issuer"
	}
	arm := INS01ReportArm{Node: d.scope.node, Fingerprint: hex.EncodeToString(d.in.enrolled[:]), Generation: f.reg.Generation,
		Head: head, Report: out, FirstSequence: f.reg.Sequence}
	if f.retirement != nil && f.retirement.pin(ctx, r, arm) != nil {
		return "retire-pin"
	}
	if err := ins01ReportExchangeOnce(ctx, arm, f.exchange, r.inspect, r.fresh); err != nil {
		return "report-exchange"
	}
	if !r.fresh(ctx) {
		return "report-final"
	}
	if f.retirement != nil {
		if refusal := f.retirement.finish(ctx, r, arm); refusal != "" {
			return refusal
		}
	}
	f.completed = true
	return ""
}

// Join an in-flight inspection before returning. Late, repeated, unused or
// suppressed failures cannot turn an exchange response into acceptance.
func ins01ReportExchangeOnce(ctx context.Context, arm INS01ReportArm, exchange INS01ReportExchange, inspect INS01ReportInspection, intact func(context.Context) bool) error {
	if upgradeReviewExpired(ctx) || exchange == nil || inspect == nil || intact == nil || !intact(ctx) {
		return ErrRecoveryRequired
	}
	var mu sync.Mutex
	var used, rejected atomic.Bool
	closed, passed := false, false
	err := exchange(ctx, arm, func(step context.Context, raw []byte, commit func(context.Context, INS01ReportEvidence) error) error {
		if !used.CompareAndSwap(false, true) {
			rejected.Store(true)
			return ErrRecoveryRequired
		}
		mu.Lock()
		defer mu.Unlock()
		if upgradeReviewExpired(step) {
			rejected.Store(true)
			return ErrRecoveryRequired
		}
		until, ok := step.Deadline()
		if closed || !ok || time.Until(until) > 8*time.Second || commit == nil || !intact(step) {
			rejected.Store(true)
			return ErrRecoveryRequired
		}
		err := inspect(step, raw, commit)
		passed = err == nil && intact(step)
		if !passed {
			rejected.Store(true)
			return ErrRecoveryRequired
		}
		return nil
	})
	mu.Lock()
	closed = true
	ok := passed && used.Load() && !rejected.Load()
	mu.Unlock()
	if err != nil || !ok || !intact(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

type ins01ForwardReportReview struct {
	owner                         *ins01ForwardReporter
	session                       *ins01LaunchSession
	terminal                      upgradegrant.Terminal
	observed                      time.Time
	worker                        ins01SettlementWorker
	data                          *os.File
	dataStamp                     upgradeJournalStamp
	fleet                         *hostruntime.FleetHandoff
	files                         upgradeFormFiles
	marker                        *upgradeReportMarker
	journal                       *upgradeJournalSnapshot
	historical, receipt, envelope string
	reply                         upgradeCurrentReply
	lost                          atomic.Bool
}
