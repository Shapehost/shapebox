package serviceinstall

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/rebootpeer"
)

func recoveryRefusal(stage string) error {
	return fmt.Errorf("installed recovery refused at %s: %w", stage, ErrRecoveryRequired)
}

func recoverReboot(ctx context.Context, req RebootRecovery, observer *os.File) (result []byte, failure error) {
	peer, err := rebootpeer.Inherit(observer)
	if err != nil {
		return nil, recoveryRefusal("supervisor")
	}
	var v rebootReadback
	var expire context.CancelFunc
	defer func() {
		if expire != nil {
			defer expire()
		}
		releaseErr := v.release()
		live := peer.Live()
		if peer.Close() != nil || releaseErr != nil || !live || upgradeReviewExpired(ctx) {
			if failure == nil {
				failure = recoveryRefusal("release")
			}
			result = nil
		}
	}()
	auth, cancel := context.WithTimeout(ctx, 10*time.Second)
	conn, err := peer.Authenticate(auth, req.ControlPlaneSHA256, false)
	cancel()
	if err != nil || !peer.Live() {
		return nil, recoveryRefusal("control-plane identity")
	}
	origin, owned, err := v.lockOrigin(ctx, req.PlanPath, req.RecoveryDir, rebootOriginPins{req.CheckpointSHA256, req.OperatorIntentSHA256})
	if err != nil {
		return nil, err
	}
	if origin.decision.Decision != req.DecisionSHA256 || !origin.decision.valid() {
		return nil, recoveryRefusal("operator decision")
	}
	p, c := origin.proof, origin.checkpoint
	pins := c.healthPins(p, req.Schema)
	if !c.Baseline.valid(pins) {
		return nil, recoveryRefusal("checkpoint baseline")
	}
	reader, err := machines.NewRebootObserver(conn, recoveryObservationScope(pins, c.Stop.Authorization))
	if err != nil {
		return nil, recoveryRefusal("observation scope")
	}
	data, err := v.lockInstallation(origin)
	if err != nil {
		return nil, err
	}
	journal, err := scanUpgradeRecords(data)
	if err != nil {
		return nil, recoveryRefusal("journal")
	}
	plan, ok := c.swappedJournal(journal, p)
	if !ok {
		return nil, recoveryRefusal("signed history")
	}
	full, err := scanUpgradeJournal(data, nil)
	if err != nil || !sameRecoveryJournal(full, journal, data.Name(), c.Agent) {
		return nil, recoveryRefusal("publication state")
	}
	ctx, expire = boundRecovery(ctx, plan.Authorization.Payload.ExpiresAt, p.CertificateExpires)
	if !recoveryWindow(ctx, plan.Authorization.Payload.ExpiresAt, p.CertificateExpires, time.Now()) {
		return nil, recoveryRefusal("remaining grant window")
	}
	if !owned() || !peer.Live() || !c.verifyRecoveryReleases(ctx, p, plan, req.ReleasesDir, req.PublisherSHA256, req.SourceManifestSHA256) {
		return nil, recoveryRefusal("signed releases")
	}
	r := &rebootReview{order: origin.decision, checkpoint: c, proof: p, plan: plan, sourceManifest: req.SourceManifestSHA256, pins: pins,
		journal: journal, initial: upgradeInitialInstall{Plan: c.InitialPlan, HelperPreflight: c.Preflight}}
	r.connected = func(step context.Context) bool {
		return !upgradeReviewExpired(step) && !upgradeReviewExpired(ctx) && time.Now().Before(plan.Authorization.Payload.ExpiresAt) && peer.Live()
	}
	r.read = func(step context.Context) (rebootHealthRow, error) {
		if !r.connected(step) {
			return rebootHealthRow{}, ErrRecoveryRequired
		}
		row, err := reader.Read(step)
		if err != nil || !r.connected(step) {
			return rebootHealthRow{}, ErrRecoveryRequired
		}
		return recoveryHealthRow(row), nil
	}
	if err = v.holdStoppedRecovery(ctx, data, r, owned); err != nil {
		return nil, err
	}
	raw, why := r.withFiles(ctx, owned)
	if why != "" {
		return nil, recoveryRefusal(why)
	}
	if !owned() || !r.connected(ctx) || !r.roots.intact() || r.refs.check(ctx) != nil {
		return nil, recoveryRefusal("final custody")
	}
	return raw, nil
}

// A shorter authenticated window may still fit the entire service budget.
// Never extend the supervisor's deadline.
func boundRecovery(ctx context.Context, grant, certificate time.Time) (context.Context, context.CancelFunc) {
	if certificate.Before(grant) {
		grant = certificate
	}
	return context.WithDeadline(ctx, grant)
}

// The signed grant is evidence of the original swap. It does not authorize
// a new candidate. The CP will cease observing at expiry, so the complete
// bounded recovery must fit before both expiries. Reserve the helper and
// node budgets before touching any journal entry.
func recoveryWindow(ctx context.Context, grant, certificate, now time.Time) bool {
	if ctx == nil || ctx.Err() != nil || now.IsZero() {
		return false
	}
	end, ok := ctx.Deadline()
	return ok && !end.After(grant) && !end.After(certificate) && end.Sub(now) >= helperBudgetUsec*time.Microsecond+180*time.Second
}

func (v *rebootReadback) holdStoppedRecovery(ctx context.Context, data *os.File, r *rebootReview, owned func() bool) error {
	p := r.proof.Installed
	dirs, err := openRecoveryRoots(ctx, p)
	if err != nil {
		return recoveryRefusal("installation roots")
	}
	v.close = append(v.close, dirs.close)
	r.dirs = dirs
	roots, err := lockUpgradeServiceRoots(data, dirs.forms.units, dirs.forms.config, TeardownUnitDir, configRoot)
	if err != nil {
		return recoveryRefusal("service locks")
	}
	v.close = append(v.close, roots.units.held.Close, roots.config.held.Close)
	r.roots = roots
	refs, err := holdUpgradeUnits(ctx, openUpgradeBus)
	if err != nil {
		return recoveryRefusal("unit references")
	}
	v.close = append(v.close, refs.release)
	r.refs = refs
	r.stopped, err = observeRebootStopped(ctx, p, r.order.BootID, dirs.root)
	if err != nil || !owned() || !r.connected(ctx) || !roots.intact() || refs.check(ctx) != nil ||
		!recoveryWindow(ctx, r.plan.Authorization.Payload.ExpiresAt, r.proof.CertificateExpires, time.Now()) {
		return recoveryRefusal("stopped services")
	}
	return nil
}

func recoveryObservationScope(p rebootHealthPins, authorization string) machines.RebootObservationScope {
	return machines.RebootObservationScope{Node: p.Node, Schema: p.Schema, InstallSHA256: p.InstallSHA256, IssuerHeadSHA256: p.IssuerHeadSHA256, AuthorizationSHA256: authorization, SourceGeneration: p.SourceGeneration, Certificate: p.Certificate, CertificateExpires: p.CertificateExpires}
}

func recoveryHealthRow(r machines.RebootObservation) rebootHealthRow {
	return rebootHealthRow{at: r.At, heartbeat: r.Heartbeat, sequence: r.Sequence, epoch: r.Epoch, generation: r.Generation, invocation: r.Invocation, capabilities: r.Capabilities, challenge: r.Challenge, digest: r.Digest, issued: r.Issued, expires: r.Expires, accepted: r.Accepted, valid: r.ValidUntil, receipt: r.Receipt}
}
