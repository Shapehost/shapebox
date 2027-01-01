//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// INS01ObservationInput belongs to the independent test supervisor. Borrow
// its original directory descriptors and approved observation, never those
// of the installer or operator. Protected checks owner exclusion, the live
// writer's DATA lock and agent lock handoff. The supervisor must cancel ctx
// on loss of its independent watch, including during a blocking callback.
type INS01ObservationInput struct {
	turn                                                                      *ins01StartTurn
	Data, Agent, Opt, Units, Config                                           *os.File
	Observation                                                               string
	PlanSHA256, InstallSHA256, ManifestSHA256, TargetSHA256, IssuerHeadSHA256 string
	NodeConfig, NodeCA, HelperPreflight                                       []byte
	Enrollment                                                                INS01VMEnrollment
	Intent                                                                    func(context.Context) (time.Time, error)
	Issuer                                                                    func(context.Context) (machines.UpgradeIssuerHead, error)
	Protected                                                                 func(context.Context) error
	ReviewUntil                                                               time.Time
}

type ins01ForwardObserver struct {
	in                    INS01ObservationInput
	state                 restoredObserverState
	roots                 observationRoots
	proof                 upgradeHistoricalProof
	plan                  upgradeJournalPlan
	head                  machines.UpgradeIssuerHead
	config                nodeclient.Config
	before                observerIdentity
	sequence              int64
	closed, started       uint64
	journal               *upgradeJournalSnapshot
	releases              interruptedReleaseStamps
	forms                 upgradeFormScan
	marker, terminalStamp upgradeJournalStamp
	terminal              upgradegrant.Terminal
	units                 runningUpgradeUnits
	generation            string
}

// INS01ObserveLaunch measures a fresh first forward attempt. Start before
// admission closes. Submit must use the supplied context through the actual
// operator confirmation, close its private channel on cancellation, and
// return only when finished. No observation or submission is retried.
func INS01ObserveLaunch(ctx context.Context, in INS01ObservationInput, submit func(context.Context, machines.UpgradeHeartbeatEvidence) error) error {
	if upgradeReviewExpired(ctx) || submit == nil || in.Protected == nil || in.Intent == nil || in.Issuer == nil ||
		in.Data == nil || in.Agent == nil || in.Opt == nil || in.Config == nil || in.Units == nil ||
		len(in.Observation) > 128<<10 || len(in.NodeConfig) > maxJSON || len(in.HelperPreflight) > maxJSON ||
		len(in.NodeCA) > nodepki.MaxPEMBytes || len(in.Enrollment.LeafDER) > nodepki.MaxPEMBytes {
		return ErrRecoveryRequired
	}
	until, ok := ctx.Deadline()
	if !ok || until.After(time.Now().Add(4*time.Minute)) {
		return ErrRecoveryRequired
	}
	for _, digest := range []string{in.PlanSHA256, in.InstallSHA256, in.ManifestSHA256, in.TargetSHA256, in.IssuerHeadSHA256} {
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
	o := ins01ForwardObserver{in: in, state: restoredObserverState{in.Data, in.Agent}, roots: observationRoots{in.Opt, in.Units, in.Config}}
	if !o.capture(ctx) {
		in.turn.reject("observer-capture")
		return ErrRecoveryRequired
	}
	if in.turn != nil {
		in.turn.captured.Store(true)
	}
	if !in.turn.wait(ctx, in.Protected) || !o.waitStage(ctx, "node_started") {
		in.turn.reject("observer-start")
		return ErrRecoveryRequired
	}
	now := time.Now().UTC()
	review, end, ok := ins01ObservationTimes(now, in.ReviewUntil, until.UTC(), o.plan.Authorization.Payload.ExpiresAt)
	if !ok {
		return ErrRecoveryRequired
	}
	step, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	evidence, err := o.measure(step, review)
	if err != nil || !time.Now().Before(review) || upgradeReviewExpired(step) {
		in.turn.reject("observer-measure")
		return ErrRecoveryRequired
	}
	if err := ins01SubmitObserved(step, evidence, submit, o.check); err != nil {
		in.turn.reject("observer-confirm")
		return ErrRecoveryRequired
	}
	// The confirmation check above remeasured both processes and the
	// generation. Retain the observer's own copy, before qualification.
	if in.turn != nil && in.turn.recorder != nil && evidence.Forward != nil && evidence.Forward.Generation == o.generation {
		in.turn.recorder.confirmed(o.units, *evidence.Forward)
	}
	return nil
}

func ins01ObservationTimes(now, approved, deadline, grant time.Time) (time.Time, time.Time, bool) {
	end := now.Add(180 * time.Second)
	for _, cap := range []time.Time{deadline, grant} {
		if cap.Before(end) {
			end = cap
		}
	}
	review := now.Add(30 * time.Second)
	if end.Before(review) {
		review = end
	}
	if !approved.IsZero() && approved.Before(review) {
		review = approved
	}
	return review.UTC(), end.UTC(), review.After(now)
}

// Probe only the fixed stage name under the independently reviewed digest.
// ENOENT is expected until the writer publishes the record. The full journal
// scan below still authenticates the complete prefix and rejects extras.
func (o *ins01ForwardObserver) waitStage(ctx context.Context, name string) bool {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	path := "service-upgrade/0001-" + o.in.PlanSHA256 + "/" + name + ".json"
	for !upgradeReviewExpired(ctx) {
		if o.in.Protected(ctx) != nil {
			return false
		}
		fd, err := unix.Openat2(int(o.in.Data.Fd()), path, &unix.OpenHow{
			Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: drainResolve | unix.RESOLVE_NO_XDEV,
		})
		if err == nil {
			return unix.Close(fd) == nil && !upgradeReviewExpired(ctx)
		}
		if err != unix.ENOENT {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
	return false
}

// Pin the sequence while the original node is stopped. Keep only the
// descriptor identity and digest across callbacks. Publishing the pending
// marker later changes the parent ctime but must not replace the identity.
func (o *ins01ForwardObserver) capture(ctx context.Context) bool {
	in := o.in
	e := &o.proof.upgradePlanEvidence
	if decode([]byte(in.Observation), e) != nil || e.InstalledRelease != ins01R1 || e.Installed.Agent.SHA256 != ins01CycleAgent ||
		e.Manifest.Version != ins01R2 || e.Compat == nil || !ins01ExpectedRelease(ins01R2, e.Compat.Record.NodeRollbackFloor, e.Compat.Record.HelperStartWritesState) ||
		e.NodeID != in.Enrollment.Node || e.HeadReceiptSHA256 != in.InstallSHA256 || e.Consumed == nil || len(e.Consumed) != 0 ||
		e.Installed.Forwarding != nil || e.Installed.Config.ResourceEnvelope || e.Generation.ResourceEnvelope != nil ||
		e.Installed.Config.ResourcePolicy == nil || hash(in.NodeCA) != e.Installed.NodeCA.SHA256 ||
		hash(in.NodeConfig) != e.Installed.NodeConfig.SHA256 || hash(in.HelperPreflight) != e.Installed.HelperPreflight.SHA256 ||
		decode(in.NodeConfig, &o.config) != nil || o.config.ExpectedNodeID != e.NodeID ||
		o.config.ServerCAFile != e.Installed.ServerCA.Path || o.config.NodeCAFile != e.Installed.NodeCA.Path {
		return false
	}
	expires, err := genesisCertificateExpiry(e.NodeID, in.Enrollment.Fingerprint, in.NodeCA, in.Enrollment.LeafDER)
	if err != nil || !expires.Equal(e.CertificateExpires) || !o.roots.intact() || !o.waitStage(ctx, "admission_closed") {
		return false
	}
	o.closed, err = nodeHealthUsec()
	if err != nil || o.closed == 0 || !o.state.intact(o.proof) {
		return false
	}
	j, err := scanUpgradeRecords(in.Data)
	if err != nil || !o.first(j) {
		return false
	}
	records := j.records[j.attempts[0]]
	if records["admission_closed.json"] == "" || records["admission_reopen_intent.json"] != "" || records["rollback_intent.json"] != "" {
		return false
	}
	next := upgradeProposal{Plan: records["plan.json"], Observation: in.Observation}
	if !next.canonicalRecords(&o.plan, e) || hash([]byte(next.Plan)) != in.PlanSHA256 {
		return false
	}
	b := o.plan.Binding
	if b.GenerationSHA256 != in.Enrollment.Generation || b.ManifestSHA256 != in.ManifestSHA256 ||
		b.TargetAgentSHA256 != in.TargetSHA256 || b.AcknowledgeNoAutomaticRollback || b.AcknowledgeDowngrade || b.AcknowledgeStopped {
		return false
	}
	o.before, o.sequence, err = o.identity()
	if err != nil || !o.state.intact(o.proof) || in.Protected(ctx) != nil {
		return false
	}
	at, err := in.Intent(ctx)
	if err != nil || at.Location() != time.UTC || at.Before(o.plan.Authorization.Payload.IssuedAt) || at.After(time.Now()) {
		return false
	}
	o.proof.IntentTime = at
	o.head, err = in.Issuer(ctx)
	if err != nil || !o.issuerMatches() || !o.validateJournal(j, false) || !o.state.intact(o.proof) ||
		in.Protected(ctx) != nil || upgradeReviewExpired(ctx) {
		return false
	}
	o.journal = j
	return true
}

func (o *ins01ForwardObserver) identity() (observerIdentity, int64, error) {
	id, err := openUpgradeAgentRecord(o.in.Data, upgradeIdentityName)
	if err != nil {
		return observerIdentity{}, 0, ErrRecoveryRequired
	}
	defer id.close()
	p := o.proof
	seq, cert, expires, ok := nodeclient.ReviewUpgradeIdentity(id.raw, o.in.NodeCA, p.NodeID, o.config.ServerURL, p.Installed.ServerCA.SHA256)
	if !ok || cert != o.in.Enrollment.Fingerprint || !expires.Equal(p.CertificateExpires) || !expires.After(time.Now()) ||
		!upgradeAgentRecordAbsent(id.state, "revoked.json") {
		return observerIdentity{}, 0, ErrRecoveryRequired
	}
	return observerIdentity{id.stateStamp, id.fileStamp, hash(id.raw)}, seq, nil
}

func (o *ins01ForwardObserver) issuerMatches() bool {
	h := o.head
	var keys runtimeTrustDocument
	return h.InstallSHA256 == o.in.InstallSHA256 && h.HeadSHA256 == o.in.IssuerHeadSHA256 &&
		h.Sequence == 1 && h.CanonicalBytes > 0 && h.CanonicalBytes <= 16384 && h.KeyID == o.plan.Authorization.Payload.KeyID &&
		decode(o.proof.RuntimeTrust, &keys) == nil && keys.NodeID == o.proof.NodeID && h.PublicKey == keys.PublicKey
}

func (o *ins01ForwardObserver) first(j *upgradeJournalSnapshot) bool {
	return j != nil && len(j.attempts) == 1 && j.attempts[0] == "0001-"+o.in.PlanSHA256 &&
		hash([]byte(j.install["complete.json"])) == o.in.InstallSHA256 &&
		j.install["intent.json"] == string(installIntentBytes(o.proof.Installed))
}

// Use the same signed authority and linkage checks as the interruption
// reader. That reader's classification grants no service authority.
func (o *ins01ForwardObserver) validateJournal(j *upgradeJournalSnapshot, reopened bool) bool {
	if !o.first(j) {
		return false
	}
	d := j.attempts[0]
	r := j.records[d]
	s := upgradeMarkerAbsent
	if reopened {
		s = upgradeMarkerPresent
	}
	tail := upgradeInterruptedTail{NodeID: o.proof.NodeID, Reviewed: o.in.PlanSHA256, Directory: d, Proof: o.proof,
		Records: r, Exhaustive: true, Reopen: s, Pending: s}
	prior := upgradeReplayHistory{InstallReceiptSHA256: o.in.InstallSHA256, Attempts: []upgradeReplayAttempt{}, PendingResolved: true}
	if _, exists := r["receipt.json"]; exists {
		return reopened && o.matchesCompletion(j, time.Now().UTC())
	}
	if o.terminal.Valid() {
		return false
	}
	disposition, err := classifyUpgradeInterruption(prior, tail)
	return err == nil && (reopened && disposition == upgradeRetainReopened && r["node_started.json"] != "" ||
		!reopened && (disposition == upgradeInspectAdmission || disposition == upgradeInspectBackups))
}

// Keep the caller outside the observer's mutable state. A retained request
// cannot change the measured registration during the callback.
func ins01SubmitObserved(ctx context.Context, e machines.UpgradeHeartbeatEvidence, submit func(context.Context, machines.UpgradeHeartbeatEvidence) error, check func(context.Context, bool) bool) error {
	if upgradeReviewExpired(ctx) || submit == nil || check == nil || e.Forward == nil || e.Rollback != nil ||
		!e.Forward.Valid() || !time.Now().Before(e.ReviewUntil) {
		return ErrRecoveryRequired
	}
	step, cancel := context.WithCancel(ctx)
	defer cancel()
	registered := *e.Forward
	e.Forward = &registered
	result := make(chan error, 1)
	go func() { result <- submit(step, e) }()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-result:
			if err != nil || upgradeReviewExpired(step) || !check(step, true) || upgradeReviewExpired(step) {
				return ErrRecoveryRequired
			}
			return nil
		case <-step.Done():
			<-result
			return ErrRecoveryRequired
		case <-ticker.C:
			if !check(step, false) {
				cancel()
				<-result
				return ErrRecoveryRequired
			}
		}
	}
}
