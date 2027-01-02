package serviceinstall

import (
	"context"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

type rebootReview struct {
	order             rebootDecision
	checkpoint        rebootCheckpoint
	proof             upgradeHistoricalProof
	plan              upgradeJournalPlan
	sourceManifest    string
	read              func(context.Context) (rebootHealthRow, error)
	connected         func(context.Context) bool
	pins              rebootHealthPins
	dirs              recoveryRoots
	roots             *upgradeServiceRoots
	stage             *terminalStage
	files             upgradeFormFiles
	journal           *upgradeJournalSnapshot
	initial           upgradeInitialInstall
	fleet             *hostruntime.FleetHandoff
	refs              *upgradeUnitRefs
	stopped           rebootStopped
	agent             *upgradeAgentLock
	held              func(context.Context) error
	recovered, intent time.Time
	forms             upgradeFormScan
}

func (r *rebootReview) withFiles(ctx context.Context, owned func() bool) (out []byte, why string) {
	closer := func(fn func() error) {
		if fn() != nil && why == "" {
			out, why = nil, "reboot-file-release"
		}
	}
	data, c := r.roots.data, r.checkpoint
	scratch := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	work, err := scratch.open(data, terminalStageName, true)
	if err != nil {
		return nil, "reboot-stage-directory"
	}
	defer closer(work.Close)
	r.stage, err = pinTerminalStage(data, work)
	if err != nil {
		return nil, "reboot-stage"
	}
	r.files, err = r.dirs.forms.openForms(data, r.order.Plan, false)
	if err != nil {
		return nil, "reboot-forms"
	}
	defer closer(r.files.backups.Close)
	// Keep an independent worker exclusion while the node lifetime lock
	// must pass to the source process. Both descriptors die on reboot.
	state := r.dirs.state
	var worker recoveryWorkerHold
	if unix.Flock(int(state.agent.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil || worker.retain(ctx, state, state.agent) != nil {
		return nil, "reboot-worker"
	}
	defer closer(worker.close)
	r.agent, err = pinUpgradeAgentLock(state.agent)
	if err != nil {
		return nil, "reboot-agent-lock"
	}
	defer closer(func() error {
		if r.agent.held != nil {
			return r.agent.close()
		}
		return nil
	})
	if !r.agent.matches(state.agent) || !r.identityIntact() || !owned() {
		return nil, "reboot-identity"
	}
	prior := func(step context.Context) error {
		if upgradeReviewExpired(step) || !owned() || r.connected == nil || !r.connected(step) || !worker.intact(step) || !r.stage.intact() ||
			!r.roots.intact() || !r.dirs.holds(r.proof.Installed) || !r.dirs.state.intact(r.proof) ||
			!rollbackSelectorClear(upgradegrant.ReadRollbackSelector) || r.refs.check(step) != nil ||
			r.agent.held != nil && (!r.agent.matches(state.agent) || !r.identityIntact()) {
			return ErrRecoveryRequired
		}
		return nil
	}
	// The lifetime lease is new on this boot. Retain the original locks
	// and unchanged, never-started unit observations across creation.
	r.held = prior
	if r.idle(ctx) != nil || r.drained(ctx) != nil {
		return nil, "reboot-preclaim"
	}
	r.fleet, err = hostruntime.ClaimRebootFleet(ctx, r.proof.Installed.Config.Runtime.Capacity,
		r.order.PreviousBootID, r.order.BootID, r.idle)
	if err != nil {
		return nil, "reboot-fleet-lock"
	}
	defer closer(r.fleet.Close)
	r.held = func(step context.Context) error {
		if !r.fleet.Intact() || prior(step) != nil || !r.fleet.Intact() {
			return ErrRecoveryRequired
		}
		return nil
	}
	if r.idle(ctx) != nil || r.drained(ctx) != nil {
		return nil, "reboot-drain"
	}
	r.recovered = time.Now().UTC()
	if r.recovered.Before(c.Times[6]) || !r.recovered.Before(r.proof.CertificateExpires) {
		return nil, "reboot-clock"
	}
	if why := r.restore(ctx); why != "" {
		return nil, why
	}
	return r.restart(ctx)
}

func (r *rebootReview) identityIntact() bool {
	id, err := r.dirs.state.identityPin()
	c := r.checkpoint
	return err == nil && id == (observerIdentity{c.Agent, c.Identity, c.IdentitySHA256})
}

func (r *rebootReview) idle(ctx context.Context) error {
	if r.agent.held == nil || r.held(ctx) != nil {
		return ErrRecoveryRequired
	}
	sample, err := observeRebootStopped(ctx, r.proof.Installed, r.order.BootID, r.dirs.root)
	if err != nil || !reflect.DeepEqual(sample, r.stopped) || r.held(ctx) != nil {
		return ErrRecoveryRequired
	}
	return nil
}

func (r *rebootReview) drained(ctx context.Context) error {
	if r.read == nil || !r.checkpoint.Baseline.valid(r.pins) || r.held(ctx) != nil {
		return ErrRecoveryRequired
	}
	row, err := r.read(ctx)
	if err != nil || !row.baseline(r.pins, r.checkpoint.Baseline) || r.held(ctx) != nil {
		return ErrRecoveryRequired
	}
	return nil
}
