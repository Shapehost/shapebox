//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"maps"
	"math"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// INS01ObserveRollback watches a fresh eligible-pair attempt from the
// running source. restart waits for the independent stage observer's
// restored-helper release and returns its original rollback_intent time.
// Never substitute a filesystem timestamp, a proposed registration or
// the operator's readiness signal. No callback authorizes a service job.
func INS01ObserveRollback(ctx context.Context, in INS01ObservationInput, sourceManifestSHA256 string,
	restart func(context.Context) (time.Time, error), submit func(context.Context, machines.UpgradeHeartbeatEvidence) error) (result error) {
	return ins01ObserveRollback(ctx, in, sourceManifestSHA256, nil, restart, submit, nil, nil)
}

func ins01ObserveRollback(ctx context.Context, in INS01ObservationInput, sourceManifestSHA256 string,
	captured func(context.Context, restoredFleetSource) error, restart func(context.Context) (time.Time, error),
	submit func(context.Context, machines.UpgradeHeartbeatEvidence) error, restored *runningUpgradeUnits, comparison *ins01Comparison) (result error) {
	if upgradeReviewExpired(ctx) || restart == nil || submit == nil || in.Protected == nil || in.Issuer == nil || in.Intent == nil ||
		in.Data == nil || in.Agent == nil || in.Opt == nil || in.Units == nil || in.Config == nil ||
		len(in.Observation) > 128<<10 || len(in.NodeConfig) > maxJSON || len(in.HelperPreflight) > maxJSON ||
		len(in.NodeCA) > nodepki.MaxPEMBytes || len(in.Enrollment.LeafDER) > nodepki.MaxPEMBytes ||
		sourceManifestSHA256 == in.ManifestSHA256 {
		return ErrRecoveryRequired
	}
	until, ok := ctx.Deadline()
	if !ok || until.After(time.Now().Add(4*time.Minute)) {
		return ErrRecoveryRequired
	}
	for _, digest := range []string{in.PlanSHA256, in.InstallSHA256, in.ManifestSHA256, in.TargetSHA256, in.IssuerHeadSHA256, sourceManifestSHA256} {
		if !validHash(digest) {
			return ErrRecoveryRequired
		}
	}
	in.NodeCA = bytes.Clone(in.NodeCA)
	in.NodeConfig = bytes.Clone(in.NodeConfig)
	defer clear(in.NodeConfig)
	in.HelperPreflight = bytes.Clone(in.HelperPreflight)
	defer clear(in.HelperPreflight)
	in.Enrollment.LeafDER = bytes.Clone(in.Enrollment.LeafDER)
	o := ins01RollbackObserver{ins01ForwardObserver: ins01ForwardObserver{in: in, state: restoredObserverState{in.Data, in.Agent},
		roots: observationRoots{in.Opt, in.Units, in.Config}}, sourceManifest: sourceManifestSHA256}
	var original upgradePlanEvidence
	if decode([]byte(in.Observation), &original) != nil || original.Installed.Config.Runtime == nil ||
		original.Installed.Agent.SHA256 != ins01CycleAgent || original.NodeID != in.Enrollment.Node ||
		original.Generation.SHA256() != in.Enrollment.Generation || ValidatePlan(original.Installed) != nil ||
		in.Protected(ctx) != nil || !o.roots.intact() || !o.state.intactInstallation(original.Installed, original.Host, false) ||
		!rollbackSelectorClear(upgradegrant.ReadRollbackSelector) {
		return ErrRecoveryRequired
	}
	lease, err := hostruntime.PinFleetHandoff(original.Installed.Config.Runtime.Capacity)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if lease.Close() != nil {
			result = ErrRecoveryRequired
		}
	}()
	o.lease = lease
	o.comparison = comparison
	source, err := captureRestoredFleetSource(ctx, original.Installed, in.PlanSHA256, in.Enrollment.Generation,
		runningReportReview{observeRunningUpgrade, comparison.readSource}, o.owns, nodeHealthUsec)
	// Signal only after a real source capture. capture waits for admission
	// closure, which cannot occur while the first stage guard is held.
	if err != nil || captured != nil && (!INS01RollbackPair || !lease.Intact() || captured(ctx, source) != nil) ||
		!o.capture(ctx) || !lease.Intact() || !o.waitStage(ctx, "rollback_intent") {
		return ErrRecoveryRequired
	}
	at, err := restart(ctx)
	now := time.Now().UTC()
	review, end, ok := ins01ObservationTimes(now, in.ReviewUntil, until.UTC(), o.plan.Authorization.Payload.ExpiresAt)
	if err != nil || !ok || at.Location() != time.UTC || at.Before(o.proof.IntentTime) || at.After(now) ||
		upgradeReviewExpired(ctx) || !lease.Intact() {
		return ErrRecoveryRequired
	}
	step, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	o.at = at
	if !o.captureRestored(step, source) {
		return ErrRecoveryRequired
	}
	evidence, ok := o.rollbackEvidence(now, review)
	if !ok || !time.Now().Before(review) || !o.guarded(step) || !o.stopped(step) || !time.Now().Before(review) {
		return ErrRecoveryRequired
	}
	o.registration = evidence.Rollback.Registration
	if o.submit(step, evidence, submit) != nil {
		return ErrRecoveryRequired
	}
	if restored != nil {
		if !INS01RollbackPair || o.units == (runningUpgradeUnits{}) || !o.owns(step, o.units.process) {
			return ErrRecoveryRequired
		}
		*restored = o.units
	}
	return nil
}

type ins01RollbackObserver struct {
	ins01ForwardObserver
	comparison     *ins01Comparison
	sourceManifest string
	lease          *hostruntime.FleetHandoff
	helper         stoppedUpgradeUnits
	inode          uint64
	at             time.Time
	registration   upgradegrant.RollbackHeartbeatRegistration
	selector       *upgradegrant.RollbackSelector
	retired        bool
}

func (o *ins01RollbackObserver) owns(ctx context.Context, p upgradeHelperProcess) bool {
	return !upgradeReviewExpired(ctx) && o.lease != nil && o.lease.Intact() && p.holdsFleet(ctx, o.lease.HeldBy) && o.in.Protected(ctx) == nil
}

// First attempts have a verified install head and an explicitly empty
// settled history. Earlier attempts, compact prefixes and forward reopen
// evidence cannot be silently folded into this observation.
func (o *ins01RollbackObserver) rollbackPrefix(j *upgradeJournalSnapshot) (map[string]string, bool) {
	if !o.first(j) {
		return nil, false
	}
	d := j.attempts[0]
	r := j.records[d]
	if _, ok := r["receipt.json"]; ok {
		if !o.receiptMatches(r) {
			return nil, false
		}
		r = maps.Clone(r)
		delete(r, "receipt.json")
	}
	if len(r) != 8 && len(r) != 10 {
		return nil, false
	}
	prior := upgradeReplayHistory{InstallReceiptSHA256: o.in.InstallSHA256, Attempts: []upgradeReplayAttempt{}, PendingResolved: true}
	tail := upgradeInterruptedTail{NodeID: o.proof.NodeID, Reviewed: o.in.PlanSHA256, Directory: d, Proof: o.proof,
		Records: r, Exhaustive: true, Reopen: upgradeMarkerAbsent, Pending: upgradeMarkerAbsent}
	if checkUpgradeRollbackIntent(prior, tail) != nil || activeRollbackPredecessor(o.proof, len(r)-2) == "" {
		return nil, false
	}
	return r, true
}

// The signed release remains staged. Every service file, including the
// installed preflight, must have returned to its verified original form.
func (o *ins01RollbackObserver) files(ctx context.Context, first bool) bool {
	if !o.roots.intact() || !o.state.intact(o.proof) || !o.lease.Intact() || upgradeReviewExpired(ctx) {
		return false
	}
	j, err := scanUpgradeRecords(o.in.Data)
	if err != nil || !ins01ObservationExtends(o.in.Data.Name(), o.journal, j) {
		return false
	}
	records, ok := o.rollbackPrefix(j)
	if !ok {
		return false
	}
	p := o.proof.Installed
	releases, err := o.roots.scanRelease(ctx, p.Agent.SHA256, o.in.PlanSHA256, j, first)
	if err != nil || releases.installed[1].Size != installedUpgradeAgentSize(p) || releases.target[1].Size != o.plan.Binding.TargetAgentSize {
		return false
	}
	files, err := o.roots.openForms(o.in.Data, o.in.PlanSHA256, false)
	if err != nil {
		return false
	}
	forms, err := files.scan(ctx)
	if files.backups.Close() != nil || err != nil {
		return false
	}
	if first {
		raw, err := PlanFileBytes(p)
		if err != nil {
			return false
		}
		initial := upgradeInitialInstall{Plan: string(raw), HelperPreflight: string(o.in.HelperPreflight)}
		updated, err := compareUpgradeFileRecords(o.proof, records, initial, forms.files[0], forms.files[1], true)
		if err != nil || len(updated) != 3 {
			return false
		}
		for _, changed := range updated {
			if changed {
				return false
			}
		}
		o.forms, o.releases = forms, releases
	} else if releases != o.releases || !reflect.DeepEqual(forms, o.forms) {
		return false
	}
	o.journal = j
	return o.roots.intact() && o.state.intact(o.proof) && !upgradeReviewExpired(ctx)
}

func (o *ins01RollbackObserver) captureRestored(ctx context.Context, source restoredFleetSource) bool {
	if !o.guarded(ctx) || !o.files(ctx, true) || !rollbackSelectorClear(upgradegrant.ReadRollbackSelector) {
		return false
	}
	p := o.proof.Installed
	helper, err := observeStoppedUpgrade(ctx, p.Agent.SHA256, p)
	if err != nil || !source.matches(o.proof, o.in.PlanSHA256, helper) || helper.helper.started < o.closed ||
		helper.process.executable != o.releases.installed[1] || !o.owns(ctx, helper.process) {
		return false
	}
	dev, ino, err := runningUpgradeCgroup()
	if err != nil || dev != o.proof.Generation.CgroupDevice {
		return false
	}
	g, err := expectedUpgradeGeneration(o.plan, o.proof, true, ino)
	if err != nil || !g.ValidQualificationGeneration() {
		return false
	}
	o.helper, o.inode, o.generation = helper, ino, g.SHA256()
	return o.stopped(ctx)
}

func (o *ins01RollbackObserver) generationMatches(g hostruntime.GenerationObservation) bool {
	expected := o.proof.Generation
	if o.inode == 0 || o.inode == expected.CgroupInode {
		return false
	}
	expected.CgroupInode = o.inode
	return g.RestrictedNetwork && g.Valid() && g.Generation.ValidQualificationGeneration() && g.SHA256 == o.generation && reflect.DeepEqual(g.Generation, expected)
}

func (o *ins01RollbackObserver) sameHelper(ctx context.Context) bool {
	p := o.helper.process
	check := func() bool {
		dev, ino, err := runningUpgradeCgroup()
		return err == nil && dev == o.proof.Generation.CgroupDevice && ino == o.inode &&
			pinActiveHelper(ctx, o.helper.helper) == nil && o.owns(ctx, p)
	}
	if !check() {
		return false
	}
	g, err := runningHelperGeneration(ctx, p.pid)
	return err == nil && o.generationMatches(g) && check()
}

func (o *ins01RollbackObserver) stopped(ctx context.Context) bool {
	if !o.sameHelper(ctx) || !o.files(ctx, false) || !rollbackSelectorClear(upgradegrant.ReadRollbackSelector) {
		return false
	}
	p := o.proof.Installed
	after, err := observeStoppedUpgrade(ctx, p.Agent.SHA256, p)
	if err != nil || !o.helper.sameStoppedStart(after, o.proof.Host.MemoryTotalBytes) || !o.owns(ctx, after.process) {
		return false
	}
	identity, seq, err := o.identity()
	return err == nil && seq == o.sequence && identity == o.before && !upgradeReviewExpired(ctx)
}

func (o *ins01RollbackObserver) rollbackEvidence(now, review time.Time) (machines.UpgradeHeartbeatEvidence, bool) {
	var zero machines.UpgradeHeartbeatEvidence
	records, ok := o.rollbackPrefix(o.journal)
	if !ok || o.at.Location() != time.UTC || o.at.After(now) || o.at.Before(o.proof.IntentTime) ||
		!review.After(now) || review.After(now.Add(30*time.Second)) || !o.proof.CertificateExpires.After(now) ||
		o.sequence < 0 || o.sequence >= math.MaxInt64-1 || !o.issuerMatches() {
		return zero, false
	}
	g, err := expectedUpgradeGeneration(o.plan, o.proof, true, o.inode)
	if err != nil || !g.ValidQualificationGeneration() || g.SHA256() != o.generation ||
		o.proof.Generation.SHA256() != o.in.Enrollment.Generation || o.plan.Binding.ManifestSHA256 != o.in.ManifestSHA256 ||
		o.plan.Binding.TargetAgentSHA256 != o.in.TargetSHA256 {
		return zero, false
	}
	r := upgradegrant.RollbackHeartbeatRegistration{
		Node: o.proof.NodeID, Certificate: o.in.Enrollment.Fingerprint, Expires: o.proof.CertificateExpires.UTC(),
		Sequence: o.sequence + 1, Generation: o.generation, SourceGeneration: o.in.Enrollment.Generation,
		Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: o.in.InstallSHA256, PlanSHA256: o.in.PlanSHA256, AuthorizationSHA256: o.plan.Binding.AuthorizationSHA256},
		IssuerHeadSHA256: o.head.HeadSHA256, RollbackIntentSHA256: hash([]byte(records["rollback_intent.json"])),
		Intent: o.proof.IntentTime, RollbackIntent: o.at,
	}
	if !r.Valid() {
		return zero, false
	}
	b := &machines.UpgradeRollbackEvidence{
		Registration: r, IntentRecord: records["rollback_intent.json"], TargetManifest: o.in.ManifestSHA256, TargetHelper: o.in.TargetSHA256,
		Prior: machines.UpgradePriorJournal{NodeID: r.Node, InstallSHA256: o.in.InstallSHA256, HeadSHA256: o.in.InstallSHA256,
			PendingResolved: true, Attempts: []machines.UpgradePriorAttempt{}},
	}
	return machines.UpgradeHeartbeatEvidence{Head: o.head, ReviewUntil: review, Rollback: b}, true
}
