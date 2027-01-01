//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"time"
)

// The supervisor owns these descriptors and signers through the last
// observation. They do not refer to a temporary receipt reader or its
// canceled 25-second context.
type ins01LaunchDraft struct {
	in               installedObservationInput
	authorities      *ins01LaunchAuthorities
	next             upgradeProposal
	approval         upgradeProjectionApproval
	reviewed, sealed string
	source           runningUpgradeUnits
	scope            upgradeLaunchScope
}

func (r ins01LaunchRequest) prepare(owner context.Context, forward time.Time, input installedObservationInput) (*ins01LaunchDraft, string) {
	until, ok := owner.Deadline()
	if !ok || upgradeReviewExpired(owner) || !r.authorized() || !time.Now().Before(forward) ||
		!forward.Add(upgradeCleanupGrace).Before(until) || until.After(time.Now().Add(6*time.Minute)) ||
		!input.roots.intact() || input.state.data == nil || input.state.agent == nil || input.protected == nil || input.protected(owner) != nil {
		return nil, "launch-approval"
	}
	trial := &ins01LaunchDraft{in: installedObservationInput{state: input.state, root: input.root, roots: input.roots, protected: input.protected}}
	step, cancel := context.WithTimeout(owner, 25*time.Second)
	defer cancel()
	why := withINS01VMInstallation(step, r.installation, r.path, r.pair, r.completion, r.enrolled, func(ctx context.Context, first ins01VMFirst, initial upgradeInitialInstall, source upgradeReleaseArchive) (why string) {
		if first.in.protected(ctx) != nil || trial.in.protected(ctx) != nil || !trial.in.roots.intact() ||
			!trial.in.state.intactInstallation(first.plan, first.plan.Snapshot, false) {
			return "launch-source"
		}
		data, err := lockData(first.plan.Snapshot.DataDir)
		if err != nil {
			return "launch-data"
		}
		defer func() {
			if data.Close() != nil {
				why = "launch-unlock"
			}
		}()
		issued, row, err := r.issued(ctx, first, initial, until)
		if err != nil || requireNoUpgradeJournal(data) != nil {
			return "launch-receipt"
		}
		trial.source = first.live
		in := &trial.in
		in.ca = bytes.Clone(first.in.ca)
		in.enrolled = first.in.enrolled
		in.prior = first.pin.Head
		in.rows = []string{row}
		pair := first.review
		base := ins01PairDir + "/" + ins01PairBase(ins01R2)
		target := upgradeReleaseArchive{Manifest: base + ".manifest.json", Signature: base + ".manifest.sig", Archive: base + ".tar.gz", Key: source.Key}
		in.catalog = upgradeCurrentSource{Initial: initial, NodeID: first.pin.NodeID, modernSources: map[string]string{pair.R1.Manifest: pair.R1.Agent},
			Releases: map[string]upgradeReleaseArchive{pair.R1.Manifest: source, pair.R2.Manifest: target}}
		trial.authorities, err = ins01LaunchWitness(owner, *in, issued.Actor, issued.KeySHA256, issued.Reply, issued.Read)
		if err != nil || trial.authorities == nil || trial.authorities.fill(in) != nil || in.trustDigest(first.plan.NodeCA.SHA256) == "" {
			return "launch-authorities"
		}
		return trial.project(ctx, data, first, issued, forward.UTC())
	})
	if why != "" || upgradeReviewExpired(step) || trial.in.protected(step) != nil || !trial.in.roots.intact() {
		if trial.authorities != nil && trial.authorities.close() != nil {
			return nil, "launch-revoke"
		}
		if why == "" {
			why = "launch-guard"
		}
		return nil, why
	}
	return trial, ""
}

// Compare a fresh reconstruction against the grant recipient and the
// independently derived projection. Neither the approver nor the journal
// can select the observation, target binary or signing keys.
func (d *ins01LaunchDraft) project(ctx context.Context, data *os.File, first ins01VMFirst, issued INS01VMReceipt, forward time.Time) string {
	in, p, r, q := d.in, first.plan, first.review, issued.Proposal
	s, w := in.catalog, in.witness
	initial := s.Initial
	prior := upgradeIssuerStatement{first.pin.NodeID, first.pin.InstallReceiptSHA256, hash([]byte(initial.RuntimeTrust)), 0, first.pin.Head.SHA256}
	want := upgradeAuthorizationExpectation{adminID: issued.Actor, requestKeySHA256: issued.KeySHA256, class: "ii", nodeID: q.NodeID,
		installSHA256: q.InstallSHA256, generationSHA256: q.GenerationSHA256, manifestSHA256: q.ManifestSHA256, policyID: q.PolicyID, validitySeconds: q.ValiditySeconds}
	if w.compareAuthorizationReceiptLocked(ctx, data, s, prior, in.rows, want, issued.Reply, time.Now) != nil {
		return "launch-history"
	}
	candidate, ok := r.verify(ctx, s.Releases[r.R2.Manifest].Key, ins01R2, r.R2)
	if !ok || candidate.compat == nil || candidate.compat.Record.HelperStartWritesState || candidate.compat.Record.NodeRollbackFloor != ins01R1 {
		return "launch-release"
	}
	observe := func(step context.Context) (upgradeGenesisObservation, error) {
		live, err := runningGenesis(step, p)
		if err != nil || !live.Helper.Valid() || !live.Helper.RestrictedNetwork || live.Helper.SHA256 != first.enrolled.Generation ||
			live.RuntimeTrustSHA256 != hash([]byte(initial.RuntimeTrust)) || live.Helper.Generation.ResourceEnvelope != nil ||
			!in.state.intactInstallation(p, live.Host, false) || first.in.protected(step) != nil || in.protected(step) != nil {
			return upgradeGenesisObservation{}, ErrRecoveryRequired
		}
		live.NodeID, live.CertificateExpires = first.pin.NodeID, first.expiry
		return live, nil
	}
	live, err := observe(ctx)
	if err != nil {
		return "launch-live"
	}
	evidence := upgradePlanEvidence{Manifest: candidate.manifest, Compat: candidate.compat, Installed: p, Host: live.Host, Generation: live.Helper.Generation,
		NodeID: first.pin.NodeID, RuntimeTrust: []byte(initial.RuntimeTrust), CertificateExpires: first.expiry,
		HeadReceiptSHA256: first.pin.InstallReceiptSHA256, InstalledRelease: ins01R1, DataFloor: ins01SourceFloor,
		SecurityFloor: &r.MinSecurityEpoch, Consumed: upgradeConsumption{}}
	raw, err := json.Marshal(evidence)
	if err != nil {
		return "launch-evidence"
	}
	release := upgradeReleasePin{r.R2.Manifest, ins01R2, r.Publisher}
	var created time.Time
	calls := 0
	clock := func() time.Time {
		now := time.Now().UTC()
		calls++
		if calls == 2 {
			created = now
		}
		return now
	}
	d.next, err = w.projectNext(ctx, s, release, issued.Reply, string(raw), upgradeAcknowledgements{}, clock)
	if err != nil || calls != 2 || d.next.Observation != string(raw) || d.next.history != nil {
		return "launch-projection"
	}
	d.next.Clock = func() time.Time { return time.Now().UTC() }
	d.reviewed, d.sealed, d.approval, ok = first.proposalPins(initial, issued, candidate, created, d.next)
	if !ok || d.approval.Acknowledgements != (upgradeAcknowledgements{}) || hash([]byte(d.next.Review)) != d.sealed {
		return "launch-pins"
	}
	if w.withLockedProposal(ctx, data, in.roots.opt, s, in.prior, in.rows, d.next, d.reviewed, &d.approval, observe, nil) != nil ||
		requireNoUpgradeJournal(data) != nil || first.in.protected(ctx) != nil || in.protected(ctx) != nil || upgradeReviewExpired(ctx) {
		return "launch-locked"
	}
	d.scope, err = installedLaunchScope(d.reviewed, d.next.Plan, d.next.Observation, forward)
	if err != nil || d.scope.intent != (writerIntentPermit{}) || d.scope.node != first.pin.NodeID || d.scope.installation != p.Digest ||
		d.scope.generation != q.GenerationSHA256 || d.scope.boot != first.live.bootID || d.scope.data != live.Host.DataIdentity() ||
		d.scope.units != ([3]string{helperUnitName, nodeUnitName}) || d.scope.forward != forward {
		return "launch-scope"
	}
	return ""
}
