package serviceinstall

import (
	"context"
	"reflect"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Captured by the supervisor at admission closure, before any replacement.
// Never retain the node's private identity bytes across a witness call.
type observerIdentity struct {
	state, file upgradeJournalStamp
	digest      string
}

func (s restoredObserverState) identityPin() (observerIdentity, error) {
	id, err := openUpgradeAgentRecord(s.data, upgradeIdentityName)
	if err != nil {
		return observerIdentity{}, ErrRecoveryRequired
	}
	defer id.close()
	return observerIdentity{id.stateStamp, id.fileStamp, hash(id.raw)}, nil
}

// Independent observations only. The supervisor must guard the stopped
// node, writer ownership, fleet, and replacement files for the whole call.
type restoredCapture struct {
	fleet       restoredFleetSource
	certificate [32]byte
	nodeCA      []byte
	stoppedEvidence
}

// Only fields that become available after source capture cross the wait.
type stoppedEvidence struct {
	observedRollbackStages
	target upgradeJournalStamp
	forms  upgradeFormFiles
}

func (s restoredObserverState) prepareObserver(ctx context.Context, c restoredCapture, w upgradeIssuerWitness, catalog upgradeCurrentSource, prior upgradeIssuerHead, rows []string, healthFor func(restoredPrefix) helperHealthReview, protected func(context.Context) error) (modernRestartObserver, error) {
	var zero modernRestartObserver
	n := len(c.times)
	if upgradeReviewExpired(ctx) || healthFor == nil || protected == nil || s.data == nil || s.agent == nil || n != 7 && n != 9 || len(c.nodeCA) > nodepki.MaxPEMBytes || c.certificate == [32]byte{} || c.helperFrom <= c.fleet.captured || c.journal == nil || !validHash(c.identity.digest) {
		return zero, ErrRecoveryRequired
	}
	c.nodeCA = slices.Clone(c.nodeCA)
	c.times = slices.Clone(c.times)
	for i, at := range c.times {
		if at.IsZero() || at.Location() != time.UTC || i > 0 && at.Before(c.times[i-1]) || at.After(time.Now()) {
			return zero, ErrRecoveryRequired
		}
	}
	if c.target.Dev == 0 || c.target.Ino == 0 {
		return zero, ErrRecoveryRequired
	}
	forms, err := c.forms.scan(ctx)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	held := func(step context.Context) error {
		if upgradeReviewExpired(step) || protected(step) != nil || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		current, err := s.identityPin()
		if err != nil || current != c.identity {
			return ErrRecoveryRequired
		}
		return nil
	}
	sameJournal := func() bool {
		if held(ctx) != nil {
			return false
		}
		current, err := scanUpgradeRecords(s.data)
		return err == nil && reflect.DeepEqual(current, c.journal) && held(ctx) == nil
	}
	if !sameJournal() {
		return zero, ErrRecoveryRequired
	}
	prefix, err := s.reviewPrefix(ctx, w, catalog, prior, rows, c.fleet.reviewed, c.historical, held)
	if err != nil || len(prefix.records) != n+1 || !sameJournal() {
		return zero, ErrRecoveryRequired
	}
	p, plan := prefix.proof, prefix.plan
	if !p.IntentTime.Equal(c.times[0]) || prefix.head.Count <= len(p.Consumed) || hash(c.nodeCA) != p.Installed.NodeCA.SHA256 || hash([]byte(catalog.Initial.NodeConfig)) != p.Installed.NodeConfig.SHA256 {
		return zero, ErrRecoveryRequired
	}
	var cfg nodeclient.Config
	if decode([]byte(catalog.Initial.NodeConfig), &cfg) != nil || cfg.ExpectedNodeID != p.NodeID || cfg.ServerCAFile != p.Installed.ServerCA.Path || cfg.NodeCAFile != p.Installed.NodeCA.Path {
		return zero, ErrRecoveryRequired
	}
	check := func(step context.Context) error {
		if held(step) != nil || !s.intact(p) {
			return ErrRecoveryRequired
		}
		return nil
	}
	health := healthFor(prefix)
	helper, generation, err := health.verifyRestored(ctx, p, plan, c.fleet.process, c.helperFrom, check)
	if err != nil || helper.helper.started < c.helperFrom || !c.fleet.matches(p, c.fleet.reviewed, helper) || check(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	dev, ino, err := health.cgroup()
	if err != nil || dev != p.Generation.CgroupDevice {
		return zero, ErrRecoveryRequired
	}
	expected, err := expectedUpgradeGeneration(plan, p, true, ino)
	if err != nil || !expected.ValidQualificationGeneration() || expected.SHA256() != generation || check(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	id, err := openUpgradeAgentRecord(s.data, upgradeIdentityName)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	sequence, cert, expires, ok := nodeclient.ReviewUpgradeIdentity(id.raw, c.nodeCA, p.NodeID, cfg.ServerURL, p.Installed.ServerCA.SHA256)
	seen := observerIdentity{id.stateStamp, id.fileStamp, hash(id.raw)}
	id.close()
	if !ok || seen != c.identity || cert != c.certificate || !expires.Equal(p.CertificateExpires) {
		return zero, ErrRecoveryRequired
	}
	reg := upgradegrant.RollbackHeartbeatRegistration{
		Node: p.NodeID, Certificate: cert, Expires: expires.UTC(), Sequence: sequence + 1,
		Generation: generation, SourceGeneration: p.Generation.SHA256(),
		Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: p.HeadReceiptSHA256, PlanSHA256: c.fleet.reviewed, AuthorizationSHA256: plan.Binding.AuthorizationSHA256},
		IssuerHeadSHA256: prefix.head.SHA256, RollbackIntentSHA256: hash([]byte(prefix.records["rollback_intent.json"])),
		Intent: p.IntentTime, RollbackIntent: c.times[n-1],
	}
	evidence := upgradeCompletionEvidence{proof: p, pins: prefix.pins, initial: catalog.Initial, target: c.target, forms: forms, times: c.times, generation: generation}
	if !reg.Valid() || c.target.Size != plan.Binding.TargetAgentSize {
		return zero, ErrRecoveryRequired
	}
	if _, err := evidence.replacementEvidence(prefix.records, plan.Binding, true); err != nil || health.recheckStoppedRestore(ctx, p, helper, dev, ino, check) != nil {
		return zero, ErrRecoveryRequired
	}
	if _, _, err := c.forms.confirm(ctx, forms); err != nil {
		return zero, ErrRecoveryRequired
	}
	after, err := scanInterruptedJournal(s.data)
	if err != nil || !reflect.DeepEqual(after, prefix.journal) || check(ctx) != nil || !expires.After(time.Now()) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return modernRestartObserver{state: s, source: prefix.source, registration: reg, helper: helper, evidence: evidence, records: prefix.records}, nil
}
