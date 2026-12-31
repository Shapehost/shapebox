//go:build linux && integration && ins01vm && ins01cycle

package serviceinstall

import (
	"context"
	"encoding/json"
	"os"
	"time"
)

const ins01ProposalOrder = "ijji"

// Build the two comparison values independently of the returning proposal.
// This fixture has two units, no forwarding, no stack or resource change,
// and one reviewed binary change. Never derive one digest from the other.
func (first ins01VMFirst) proposalPins(initial upgradeInitialInstall, issued INS01VMReceipt, candidate ins01VerifiedRelease, created time.Time, next upgradeProposal) (string, string, upgradeProjectionApproval, bool) {
	p, pair := first.plan, first.review
	var zero upgradeProjectionApproval
	var grant upgradeAuthorization
	if !canonicalUpgradeRecord(issued.Reply, &grant) || created.IsZero() || created.Location() != time.UTC ||
		p.Forwarding != nil || candidate.compat == nil || candidate.compat.Record.HelperStartWritesState == INS01EligiblePair ||
		grant.Payload.Class != "ii" || grant.Payload.StoppedMachines != 0 || !created.Before(grant.Payload.ExpiresAt) {
		return "", "", zero, false
	}
	b := upgradePlanBinding{
		FromPlanSHA256: p.Digest, FromReceiptSHA256: first.pin.InstallReceiptSHA256,
		AuthorizationSHA256: hash([]byte(issued.Reply)), ManifestSHA256: pair.R2.Manifest,
		GenerationSHA256: first.enrolled.Generation, TargetAgentSHA256: pair.R2.Agent,
		TargetAgentSize: candidate.agent.Size, AcknowledgeNoAutomaticRollback: !INS01EligiblePair,
	}
	raw, err := json.Marshal(upgradeJournalPlan{Version: 1, Binding: b, Authorization: grant})
	target, ok := upgradedPlan(p, candidate.manifest)
	if err != nil || string(raw) != next.Plan || !ok || target.Agent.SHA256 != pair.R2.Agent || target.Forwarding != nil {
		return "", "", zero, false
	}
	before, after, ok := upgradedPreflights(p, target, initial)
	if !ok {
		return "", "", zero, false
	}
	doc := upgradeReviewProjection{Version: 1, CreatedAt: created, Class: "ii", Target: target, Acknowledgements: []string{}}
	if !INS01EligiblePair {
		doc.Acknowledgements = []string{"no_automatic_rollback"}
	}
	doc.From.PlanSHA256, doc.From.ReceiptSHA256 = p.Digest, first.pin.InstallReceiptSHA256
	doc.From.Release, doc.From.HelperSHA256, doc.From.GenerationSHA256 = ins01R1, pair.R1.Agent, first.enrolled.Generation
	doc.Release.ManifestSHA256, doc.Release.SignatureSHA256 = pair.R2.Manifest, pair.R2.Signature
	doc.Release.KeyID, doc.Release.Version, doc.Release.OS, doc.Release.Arch = pair.Publisher, ins01R2, "linux", "amd64"
	doc.Release.NodeAgent.Size, doc.Release.NodeAgent.SHA256 = candidate.agent.Size, pair.R2.Agent
	doc.Release.CompatSHA256, doc.Release.Compat = pair.R2.Compat, candidate.compat.Record
	doc.Authorization.SHA256, doc.Authorization.NodeID, doc.Authorization.Class = b.AuthorizationSHA256, first.pin.NodeID, "ii"
	doc.Authorization.ExpiresAt, doc.Authorization.CPSchemaVersion = grant.Payload.ExpiresAt, 118
	doc.Changes = []upgradeFileChange{
		{Path: releaseRoot + "/releases/" + pair.R2.Agent + "/node-agent", ToSHA256: pair.R2.Agent, Kind: "release"},
		{unitPath(helperUnitName), hash([]byte(p.HelperUnit)), hash([]byte(target.HelperUnit)), "unit"},
		{unitPath(nodeUnitName), hash([]byte(p.NodeUnit)), hash([]byte(target.NodeUnit)), "unit"},
		{configRoot + "/preflight.json", hash(before), hash(after), "preflight"},
	}
	for _, change := range doc.Changes[1:] {
		if change.FromSHA256 == change.ToSHA256 {
			return "", "", zero, false
		}
		if _, err := readPinned(Pin{change.Path, change.FromSHA256}, maxJSON); err != nil {
			return "", "", zero, false
		}
	}
	empty, err := json.Marshal(doc)
	if err != nil {
		return "", "", zero, false
	}
	doc.Digest = hash(empty)
	sealed, err := json.Marshal(doc)
	if err != nil || string(sealed) != next.Review {
		return "", "", zero, false
	}
	return hash(raw), hash(sealed), upgradeProjectionApproval{
		Release:          upgradeReleasePin{pair.R2.Manifest, ins01R2, pair.Publisher},
		Acknowledgements: upgradeAcknowledgements{NoAutomaticRollback: !INS01EligiblePair},
		DocumentSHA256:   doc.Digest,
	}, true
}

// The receipt reader owns DATA, the process watches and the observer lock.
// This diagnostic supplies no continuation, so it cannot reach admission.
func (first ins01VMFirst) compareProposal(ctx context.Context, data *os.File, s upgradeCurrentSource, w upgradeIssuerWitness, row string, issued INS01VMReceipt) string {
	p, r := first.plan, first.review
	if !first.cycleApproved() || first.in.protected(ctx) != nil || requireNoUpgradeJournal(data) != nil {
		return "proposal-observer"
	}
	opt, err := os.Open("/opt")
	if err != nil {
		return "proposal-root"
	}
	defer opt.Close()
	if !rollbackRootMatches(opt, "/opt") {
		return "proposal-opt"
	}
	s = s.clonePins()
	key := s.Releases[r.R1.Manifest].Key
	candidate, ok := r.verify(ctx, key, ins01R2, r.R2)
	if !ok || candidate.compat.Record.NodeRollbackFloor != ins01R1 {
		return "proposal-target"
	}
	base := ins01PairDir + "/" + ins01PairBase(ins01R2)
	s.Releases[r.R2.Manifest] = upgradeReleaseArchive{Manifest: base + ".manifest.json", Signature: base + ".manifest.sig", Archive: base + ".tar.gz", Key: key}
	observe := func(step context.Context) (upgradeGenesisObservation, error) {
		live, err := runningGenesis(step, p)
		if err != nil || !live.Helper.Valid() || !live.Helper.RestrictedNetwork || live.Helper.SHA256 != first.enrolled.Generation ||
			live.RuntimeTrustSHA256 != hash([]byte(s.Initial.RuntimeTrust)) || live.Helper.Generation.ResourceEnvelope != nil ||
			!first.in.state.intactInstallation(p, live.Host, false) || first.in.protected(step) != nil {
			return upgradeGenesisObservation{}, ErrRecoveryRequired
		}
		live.NodeID, live.CertificateExpires = first.pin.NodeID, first.expiry
		return live, nil
	}
	live, err := observe(ctx)
	if err != nil {
		return "proposal-sample"
	}
	e := upgradePlanEvidence{
		Manifest: candidate.manifest, Compat: candidate.compat, Installed: p, Host: live.Host, Generation: live.Helper.Generation,
		NodeID: first.pin.NodeID, RuntimeTrust: []byte(s.Initial.RuntimeTrust), CertificateExpires: first.expiry,
		HeadReceiptSHA256: first.pin.InstallReceiptSHA256, InstalledRelease: ins01R1, DataFloor: ins01SourceFloor,
		SecurityFloor: &r.MinSecurityEpoch, Consumed: upgradeConsumption{},
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return "proposal-input"
	}
	pin := upgradeReleasePin{r.R2.Manifest, ins01R2, r.Publisher}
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
	next, err := w.projectNext(ctx, s, pin, issued.Reply, string(raw), upgradeAcknowledgements{NoAutomaticRollback: !INS01EligiblePair}, clock)
	if err != nil || calls != 2 || next.Observation != string(raw) || next.history != nil {
		return "proposal-project"
	}
	reviewed, sealed, approval, ok := first.proposalPins(s.Initial, issued, candidate, created, next)
	if !ok {
		return "proposal-pins"
	}
	probes := 0
	probe := func(step context.Context) (upgradeGenesisObservation, error) {
		probes++
		return observe(step)
	}
	check := func(digest string, a upgradeProjectionApproval) error {
		return w.withLockedProposal(ctx, data, opt, s, first.pin.Head, []string{row}, next, digest, &a, probe, nil)
	}
	bad := approval
	bad.DocumentSHA256 = hash([]byte(approval.DocumentSHA256))
	if check(hash([]byte(reviewed)), approval) != ErrRecoveryRequired || check(reviewed, bad) != ErrRecoveryRequired ||
		calls != 2 || probes != 0 || upgradeReviewExpired(ctx) {
		return "proposal-negative"
	}
	if check(reviewed, approval) != nil || probes != 1 || !rollbackRootMatches(opt, "/opt") ||
		first.in.protected(ctx) != nil || requireNoUpgradeJournal(data) != nil {
		return "proposal-locked"
	}
	forward := time.Now().UTC().Add(time.Minute)
	scope, err := installedLaunchScope(reviewed, next.Plan, next.Observation, forward)
	if INS01EligiblePair {
		if issued.owner != nil || err != nil || scope.intent != (writerIntentPermit{}) || scope.reviewed != reviewed ||
			scope.observation != hash(raw) || scope.installation != p.Digest || scope.node != first.pin.NodeID ||
			scope.generation != first.enrolled.Generation || scope.boot != first.live.bootID ||
			scope.data != live.Host.DataIdentity() || scope.dataDir != p.Snapshot.DataDir ||
			scope.units != ([3]string{helperUnitName, nodeUnitName}) ||
			scope.forward != forward || scope.until != forward.Add(upgradeCleanupGrace) {
			return "proposal-scope"
		}
		return ""
	}
	if err != ErrRecoveryRequired || scope != (upgradeLaunchScope{}) {
		return "proposal-launch"
	}
	if issued.owner != nil {
		// Independently selected bytes and identities, before handing off
		// the receipt lock. The owner never signs a caller-supplied hash.
		in := first.in
		in.catalog, in.witness, in.rows = s, w, []string{row}
		in = in.cloneTrust()
		a := writerIntentApproval{
			intentOnly: true, source: upgradeReleasePin{r.R1.Manifest, ins01R1, r.Publisher},
			sourceAgent: r.R1.Agent, targetAgent: r.R2.Agent, operator: approval, signature: r.R2.Signature,
			journal: reviewed, sealed: sealed, observation: hash(raw), trust: in.trustDigest(p.NodeCA.SHA256),
			prior: first.pin.Head, head: upgradeIssuerHead{1, hash([]byte(row))}, forward: created.Add(30 * time.Second),
		}
		return first.compareOwner(ctx, opt, s, w, row, issued, next, in, a, observe)
	}
	return ""
}
