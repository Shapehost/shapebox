package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/release"
)

// Private offline protocol. The independent witness must select its own
// current snapshot and ordered observations, never sign a caller's proposal.
const upgradeCurrentDomain = "linux_node_service_upgrade_current/v2\x00"

const upgradeFirstReportDomain = "linux_node_service_upgrade_first_report/v1\x00"

// Planning retains its original transcript. First delivery also binds the
// exact capability bytes, even if a different encoding parses identically.
func upgradeCurrentMessage(nonce [32]byte, reportDigest, head string) []byte {
	domain := upgradeCurrentDomain
	if reportDigest != "" {
		domain = upgradeFirstReportDomain
	}
	msg := append([]byte(domain), nonce[:]...)
	msg = append(msg, reportDigest...)
	return append(msg, head...)
}

// These paths and release signing keys come from a trusted archive catalog
// outside the scanned journal and the witness response. Index by the digest
// of the exact signed manifest, including its terminating newline.
type upgradeReleaseArchive struct {
	Manifest, Signature, Archive string
	Key                          ed25519.PublicKey
}

func (a upgradeReleaseArchive) matches(ctx context.Context, proof upgradePlanEvidence) bool {
	if proof.SecurityFloor == nil || proof.Compat == nil {
		return false
	}
	want := release.Expectation{Version: proof.Manifest.Version, OS: "linux", Arch: "amd64", MinSecurityEpoch: *proof.SecurityFloor}
	m, compat, err := release.VerifyWithCompat(ctx, a.Manifest, a.Signature, a.Archive, a.Key, want)
	return err == nil && reflect.DeepEqual(m, proof.Manifest) && reflect.DeepEqual(compat, proof.Compat)
}

type upgradeCurrentSource struct {
	// Provisioned separately from the journal, inventory and release catalog.
	rollbackSource legacyNodeSource
	// Trusted source manifest to agent digest. Each completed upgrade can
	// change the current source, so retain pins for earlier restarts too.
	modernSources map[string]string
	Initial       upgradeInitialInstall
	Releases      map[string]upgradeReleaseArchive
	NodeID        string
	Witness       ed25519.PublicKey
	// Fetch must honor the review context on both witness reads.
	Fetch func(ctx context.Context, node string, challenge [32]byte) (upgradeCurrentReply, error)
	// Set only on the first-delivery reader's private copy.
	firstReportSHA256 string
}

type upgradeCurrentReply struct {
	Envelope  string
	Proofs    []string
	Signature []byte
}

// Fixed-width lowercase SHA-256 values bind the signed snapshot and each
// exact proof in journal order, including the empty history.
func (r upgradeCurrentReply) digest() string {
	h := hash([]byte(r.Envelope))
	b := make([]byte, 0, 64*(1+len(r.Proofs)))
	b = append(b, h...)
	for _, raw := range r.Proofs {
		b = append(b, hash([]byte(raw))...)
	}
	return hash(b)
}

func (r upgradeCurrentReply) bounded() bool {
	return len(r.Envelope) > 0 && len(r.Envelope) <= maxJSON && boundedUpgradeProofs(r.Proofs)
}

func boundedUpgradeProofs(proofs []string) bool {
	if proofs == nil || len(proofs) > 1024 {
		return false
	}
	remaining := 16 << 20
	for _, raw := range proofs {
		if len(raw) == 0 || len(raw) > 128<<10 || len(raw) > remaining {
			return false
		}
		remaining -= len(raw)
	}
	return true
}

// A timer callback can lag the deadline during a busy history scan.
func upgradeReviewExpired(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return true
	}
	deadline, ok := ctx.Deadline()
	return ok && !time.Now().Before(deadline)
}

func (s upgradeCurrentSource) current(ctx context.Context) (upgradeCurrentReply, string, error) {
	var zero upgradeCurrentReply
	if upgradeReviewExpired(ctx) || s.Fetch == nil || len(s.Witness) != ed25519.PublicKeySize {
		return zero, "", ErrRecoveryRequired
	}
	var challenge [32]byte
	rand.Read(challenge[:])
	r, err := s.Fetch(ctx, s.NodeID, challenge)
	if err != nil || upgradeReviewExpired(ctx) || !r.bounded() {
		return zero, "", ErrRecoveryRequired
	}
	// Own the ordered proof references through the scan. The fetcher may
	// reuse its slice after returning.
	r.Proofs = slices.Clone(r.Proofs)
	digest := r.digest()
	msg := upgradeCurrentMessage(challenge, s.firstReportSHA256, digest)
	if !ed25519.Verify(s.Witness, msg, r.Signature) || upgradeReviewExpired(ctx) {
		return zero, "", ErrRecoveryRequired
	}
	return r, digest, nil
}

// A valid signature on each observation cannot make contradictory
// transitions valid. This projection covers only class (ii) binary changes.
// Neither runtime trust rotation nor a security floor override is encoded.
type upgradeHistoryPins struct {
	sourceWithoutCompat bool
	// Only meaningful with signed compatibility metadata. A missing
	// declaration cannot establish that the source starts without writes.
	sourceHelperStartWritesState bool
	// A verified source restart pins the resulting generation and health
	// time. Older compact receipts only establish an intent time floor.
	restoredGeneration       string
	lastObservationFloor     time.Time
	nonPublishers            map[string]bool
	plan, release, dataFloor string
	manifestSHA256           string
	securityFloor            int
	artifacts                hostruntime.RuntimeArtifacts
	preflight                string
	installedPreflightSHA256 string
	retainedAgents           []string
}

// A completed binary-only transition changes the installed self pin and
// size plus the units and actions derived from them. Preserve all original
// source paths, host identity and configuration. Never edit a witnessed plan.
func upgradedPlan(p Plan, manifest release.Manifest) (Plan, bool) {
	i := slices.IndexFunc(manifest.Files, func(entry release.Entry) bool { return entry.Path == "bin/node-agent" })
	if i < 0 {
		return Plan{}, false
	}
	agent := manifest.Files[i]
	p.Config.Installer.Artifacts = slices.Clone(p.Config.Installer.Artifacts)
	p.Snapshot.Artifacts = slices.Clone(p.Snapshot.Artifacts)
	if p.Forwarding != nil {
		forwarding := *p.Forwarding
		p.Forwarding = &forwarding
	}
	for i, a := range p.Config.Installer.Artifacts {
		if a == p.Agent {
			p.Config.Installer.Artifacts[i].SHA256 = agent.SHA256
		}
	}
	for i, a := range p.Snapshot.Artifacts {
		if a.Kind == p.Agent.Kind {
			p.Snapshot.Artifacts[i].SHA256 = agent.SHA256
			p.Snapshot.Artifacts[i].SizeBytes = agent.Size
		}
	}
	p.Agent.SHA256 = agent.SHA256
	p = SealPlan(p)
	// Replay and fresh projections must fit the exact protected file format.
	_, err := PlanFileBytes(p)
	return p, err == nil
}

// HelperPreflight pins the original operator input throughout the history.
// Derive each installed preflight independently from those bytes, which may
// differ from Config.Installer. Only the helper self pin and its installed
// path follow the release. Never reopen or change a historical input file.
func upgradedPreflights(p, target Plan, initial upgradeInitialInstall) (from, to []byte, ok bool) {
	if len(initial.Plan) > maxJSON || len(initial.HelperPreflight) > maxJSON {
		return nil, nil, false
	}
	original, err := ParsePlan([]byte(initial.Plan))
	if err != nil || p.HelperPreflight != original.HelperPreflight || target.HelperPreflight != original.HelperPreflight {
		return nil, nil, false
	}
	raw := []byte(initial.HelperPreflight)
	var cfg installer.Config
	if hash(raw) != original.HelperPreflight.SHA256 || decode(raw, &cfg) != nil {
		return nil, nil, false
	}
	self := -1
	for i, a := range cfg.Artifacts {
		if a.Kind == "node-agent" {
			if self >= 0 || a.SHA256 != original.Agent.SHA256 {
				return nil, nil, false
			}
			self = i
		}
	}
	if self < 0 {
		return nil, nil, false
	}
	render := func(plan Plan) ([]byte, error) {
		c := cfg
		c.Artifacts = slices.Clone(cfg.Artifacts)
		c.Artifacts[self].SHA256 = plan.Agent.SHA256
		return installedPreflight(plan, c)
	}
	from, err = render(p)
	if err != nil || len(from) > maxJSON {
		return nil, nil, false
	}
	to, err = render(target)
	if err != nil || len(to) > maxJSON {
		return nil, nil, false
	}
	return from, to, true
}

// Check the agents derived from the installation and signed manifest.
// The destination must also be absent on disk at staging time.
func (pins upgradeHistoryPins) permitsAgents(installed, target string) bool {
	return slices.Contains(pins.retainedAgents, installed) && !slices.Contains(pins.retainedAgents, target)
}

// The first attempt starts at the completion checked by initialPins.
// After that, require the exact installed bytes left by the preceding attempt.
func (pins upgradeHistoryPins) target(e upgradePlanEvidence, initial upgradeInitialInstall) (Plan, string, bool) {
	target, ok := upgradedPlan(e.Installed, e.Manifest)
	// The installed plan digest identifies the current agent. A later
	// staged rollback can also occupy a release directory (§§3.4, 3.6).
	// Live staging must check for unrecorded leftovers as well.
	if !ok || !pins.permitsAgents(e.Installed.Agent.SHA256, target.Agent.SHA256) {
		return Plan{}, "", false
	}
	from, to, ok := upgradedPreflights(e.Installed, target, initial)
	if !ok || hash(from) != pins.installedPreflightSHA256 {
		return Plan{}, "", false
	}
	if pins.sourceWithoutCompat && (!matchesSourcePolicy(e, from) || e.Compat == nil || e.Compat.Record.PreflightDigestVersion != 2) {
		return Plan{}, "", false
	}
	return target, hash(to), true
}

// Reconstruct the expected v2 policy preimage from the receipt-checked
// installed configuration and the witnessed host. The installer observes
// the source path, while the helper observes the installed release path.
// This projection is only for comparing the signed generation. It cannot
// replace live executable verification or establish acknowledgement support.
func matchesSourcePolicy(e upgradePlanEvidence, installed []byte) bool {
	var cfg installer.Config
	p := e.Installed
	if installer.PreflightPolicyVersion != 2 || decode(installed, &cfg) != nil || e.Generation.HelperSHA256 != p.Agent.SHA256 ||
		!upgradeArtifactsMatch(p.Snapshot.Artifacts, e.Host.Artifacts) || installedUpgradeAgentSize(p) == 0 {
		return false
	}
	expected := e.Host
	expected.Artifacts = slices.Clone(e.Host.Artifacts)
	for i, a := range expected.Artifacts {
		if a.Kind == "node-agent" {
			expected.Artifacts[i].Path = installer.SelfNodeAgentPath(p.Agent.SHA256)
		}
	}
	digest, err := installer.PreflightPolicyDigest(cfg, expected, p.Agent.SHA256)
	return err == nil && digest == e.Generation.PreflightPolicySHA256
}

// A current proposal must continue exactly the same installation as a
// witnessed historical attempt. A separate local floor can only raise
// the minimum derived from that history.
func (pins upgradeHistoryPins) matches(e upgradePlanEvidence) bool {
	order, err := release.CompareVersions(e.DataFloor, pins.dataFloor)
	g := e.Generation
	return (pins.restoredGeneration == "" || g.SHA256() == pins.restoredGeneration) && !e.Host.ObservedAt.Before(pins.lastObservationFloor) && err == nil && order >= 0 && e.SecurityFloor != nil && *e.SecurityFloor >= pins.securityFloor &&
		e.InstalledRelease == pins.release && e.Installed.Digest == pins.plan &&
		(pins.preflight == "" || (g.Artifacts != nil && pins.preflight == g.PreflightPolicySHA256 && pins.artifacts == *g.Artifacts))
}

// advance follows a verified terminal receipt and its authenticated target.
// The first proof starts from the independent install. Each later proof must
// continue the full expected plan, including after a rollback.
func (pins *upgradeHistoryPins) advance(proof upgradeHistoricalProof, a upgradeReplayAttempt, initial upgradeInitialInstall, targetManifestSHA256 string) bool {
	if !pins.matches(proof.upgradePlanEvidence) {
		return false
	}
	// A rollback preserves the old installation, but its intent still
	// required a valid target plan. Apply the same check as proposal
	// and interruption review before accepting either outcome.
	target, to, ok := pins.target(proof.upgradePlanEvidence, initial)
	if !ok {
		return false
	}
	g := proof.Generation
	next := *pins
	next.lastObservationFloor = proof.IntentTime
	if completion := a.Completion; completion != nil {
		// verifyRecords checks the ordered stages and file inventory.
		// Only the installation history supplies the predecessor manifest
		// and the original helper input needed to derive the new preflight.
		if completion.FromManifestSHA256 != pins.manifestSHA256 || len(completion.Files) == 0 ||
			completion.Files[0].SHA256 != to || len(completion.StageTimes) == 0 {
			return false
		}
		next.lastObservationFloor = completion.StageTimes[len(completion.StageTimes)-1]
	}
	next.dataFloor, next.securityFloor = proof.DataFloor, *proof.SecurityFloor
	next.artifacts, next.preflight = *g.Artifacts, g.PreflightPolicySHA256
	c := proof.Compat.Record
	// Match classifyUpgradeInterruption. The old helper may have stopped
	// after helper_quiescent but before helper_stopped was recorded. A
	// rollback receipt alone does not resolve that uncertainty.
	if a.Outcome == "rolled_back" && c.HelperStartWritesState && slices.Contains(a.Stages, "helper_quiescent") {
		return false
	}
	// After the swap, startup can fail or be interrupted before its
	// success record. The target may already have touched persistent data.
	if slices.Contains(a.Stages, "swapped") {
		order, err := release.CompareVersions(c.NodeRollbackFloor, next.dataFloor)
		if err != nil {
			return false
		}
		if order > 0 {
			next.dataFloor = c.NodeRollbackFloor
		}
	}
	// A staged release survives rollback, even when no swap followed.
	if slices.Contains(a.Stages, "staged") {
		next.retainedAgents = append(slices.Clip(pins.retainedAgents), target.Agent.SHA256)
	}
	if a.Outcome == "completed" {
		next.sourceWithoutCompat = false
		next.sourceHelperStartWritesState = c.HelperStartWritesState
		next.release = proof.Manifest.Version
		next.manifestSHA256 = targetManifestSHA256
		next.securityFloor = c.Epoch()
		next.plan = target.Digest
		next.installedPreflightSHA256 = to
		next.artifacts.Helper = target.Agent.SHA256
	} else if order, err := release.CompareVersions(next.release, next.dataFloor); err != nil || order < 0 {
		return false
	}
	*pins = next
	return true
}

type verifyUpgradeRecords func(map[string]string) (upgradeReplayAttempt, error)
type upgradeScanner func(upgradeSnapshot, verifyUpgradeRecords) (upgradeConsumption, error)

// The reviewed plan and independently collected observations must be
// immutable across both witness calls. Neither supplies a publisher key.
// A proposal is never appended to the journal by this offline check.
type upgradeProposal struct {
	// Private output owned by the locked reviewer. It cannot be used
	// until both independent issuer challenges also succeed.
	history     *upgradeHistoryPins
	Plan        string
	Observation string
	Clock       func() time.Time
	Review      string // Canonical offline class (ii) review. Separate from the journal Plan.
}

func (next upgradeProposal) canonicalRecords(plan *upgradeJournalPlan, e *upgradePlanEvidence) bool {
	if !canonicalUpgradeRecord(next.Plan, plan) || plan.Version != 1 || len(next.Observation) > 128<<10 ||
		decode([]byte(next.Observation), e) != nil {
		return false
	}
	canonical, err := json.Marshal(e)
	return err == nil && string(canonical) == next.Observation
}

// verifyScan requires an exhaustive scanner operating under the installation
// lock. Rechallenge after scanning so a changed inventory yields no result.
func (s upgradeCurrentSource) verifyScan(ctx context.Context, scan upgradeScanner) (upgradeConsumption, error) {
	return s.verifyHistory(ctx, scan, nil)
}

func (s upgradeCurrentSource) verifyHistory(ctx context.Context, scan upgradeScanner, next *upgradeProposal) (upgradeConsumption, error) {
	return s.verifyHistoryAfterPin(ctx, scan, next, nil)
}

// A locked journal proposal takes its first clock sample only after
// the mutable witness and publisher pins belong to this review.
func (s upgradeCurrentSource) verifyHistoryAfterPin(ctx context.Context, scan upgradeScanner, next *upgradeProposal, afterPin func() bool) (upgradeConsumption, error) {
	// This journal-only layer has no independent operator review pins.
	// Only verifyProjectedNext can remove Review after reconstructing it.
	if (next != nil && next.Review != "") || upgradeReviewExpired(ctx) || s.Fetch == nil || scan == nil || !upgradeID.MatchString(s.NodeID) || len(s.Witness) != ed25519.PublicKeySize {
		return nil, ErrRecoveryRequired
	}
	if !s.boundedPins() {
		return nil, ErrRecoveryRequired
	}
	s = s.clonePins()
	if afterPin != nil && !afterPin() {
		return nil, ErrRecoveryRequired
	}
	r, digest, err := s.current(ctx)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	history, err := s.verifySnapshotHistory(ctx, r, scan)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	snapshot, pins, used := history.snapshot, history.pins, history.used
	var plan upgradeJournalPlan
	var observed upgradePlanEvidence
	var auth []byte
	if next != nil {
		if next.Clock == nil || !next.canonicalRecords(&plan, &observed) ||
			observed.NodeID != snapshot.NodeID || observed.HeadReceiptSHA256 != snapshot.HeadSHA256 ||
			!pins.matches(observed) || observed.Consumed == nil || !maps.Equal(observed.Consumed, used) {
			return nil, ErrRecoveryRequired
		}
		archive := s.Releases[plan.Binding.ManifestSHA256]
		if !archive.independent(pins.nonPublishers) || !archive.matches(ctx, observed) {
			return nil, errUpgradeTarget
		}
		auth, err = json.Marshal(plan.Authorization)
		if err != nil {
			return nil, errUpgradeAuthority
		}
	}
	if _, after, err := s.current(ctx); err != nil || after != digest || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	if next != nil {
		// Archive verification and either challenge can outlast the grant.
		now := next.Clock()
		if now.IsZero() || upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		if err := validateUpgradePlanAuthority(plan.Binding, auth, observed, now); err != nil {
			return nil, err
		}
		// Refuse a transition whose completed plan would be invalid.
		// For example, a retirement policy can pin the old helper path.
		if _, _, ok := pins.target(observed, s.Initial); !ok {
			return nil, errUpgradeTarget
		}
		// The final authorization check and plan reconstruction can also
		// outlast the review, even when both witness reads finished in time.
		if upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		if next.history != nil {
			*next.history = pins
		}
	}
	return used, nil
}

func (s upgradeCurrentSource) modernSource(manifest string) modernNodeSource {
	return modernNodeSource{manifest: manifest, agent: s.modernSources[manifest]}
}

func (s upgradeCurrentSource) boundedPins() bool {
	if len(s.modernSources) > maxUpgradeCatalogEntries {
		return false
	}
	for manifest, agent := range s.modernSources {
		if len(manifest) != 64 || len(agent) != 64 || !validHash(manifest) || !validHash(agent) || manifest == s.rollbackSource.manifest {
			return false
		}
	}
	if len(s.Witness) != ed25519.PublicKeySize || len(s.Releases) > maxUpgradeCatalogEntries {
		return false
	}
	for _, archive := range s.Releases {
		if len(archive.Key) != ed25519.PublicKeySize {
			return false
		}
	}
	return true
}

func (s upgradeCurrentSource) clonePins() upgradeCurrentSource {
	s.Witness = slices.Clone(s.Witness)
	s.modernSources = maps.Clone(s.modernSources)
	s.Releases = maps.Clone(s.Releases)
	for digest, archive := range s.Releases {
		archive.Key = slices.Clone(archive.Key)
		s.Releases[digest] = archive
	}
	return s
}

type verifiedUpgradeHistory struct {
	snapshot upgradeSnapshot
	pins     upgradeHistoryPins
	used     upgradeConsumption
}

// The reader and responder independently check the bounded history against
// their own installation pins, release archives and exhaustive scanners.
func (s upgradeCurrentSource) verifySnapshotHistory(ctx context.Context, r upgradeCurrentReply, scan upgradeScanner) (verifiedUpgradeHistory, error) {
	var zero verifiedUpgradeHistory
	inv := upgradeInventory{NodeID: s.NodeID, Witness: s.Witness, LatestSHA256: hash([]byte(r.Envelope))}
	snapshot, err := inv.authenticate([]byte(r.Envelope))
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	return s.replaySnapshot(ctx, snapshot, r.Proofs, scan)
}

// Replay does not authenticate a head. Use only after signature verification
// or to validate an unsigned candidate before independent review.
func (s upgradeCurrentSource) replaySnapshot(ctx context.Context, snapshot upgradeSnapshot, proofs []string, scan upgradeScanner) (verifiedUpgradeHistory, error) {
	var zero verifiedUpgradeHistory
	if !s.boundedPins() {
		return zero, ErrRecoveryRequired
	}
	inv := upgradeInventory{NodeID: s.NodeID}
	used := make(upgradeConsumption)
	pins, err := s.initialPins(ctx, snapshot)
	if err != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	// Bind the challenged head to the receipts actually verified here,
	// including when an empty scan supplies no receipt at all.
	head := snapshot.InstallReceiptSHA256
	// A scanner may discard a callback error and still return the expected
	// consumption map. Only a fully verified record can clear its own flag.
	failed := false
	verify := func(records map[string]string) (upgradeReplayAttempt, error) {
		if failed {
			return upgradeReplayAttempt{}, ErrRecoveryRequired
		}
		failed = true
		var proof upgradeHistoricalProof
		if upgradeReviewExpired(ctx) || len(used) >= len(proofs) {
			return upgradeReplayAttempt{}, ErrRecoveryRequired
		}
		raw := proofs[len(used)]
		if decode([]byte(raw), &proof) != nil || proof.HeadReceiptSHA256 != head {
			return upgradeReplayAttempt{}, ErrRecoveryRequired
		}
		canonical, err := json.Marshal(proof)
		if err != nil || string(canonical) != raw || proof.Consumed == nil || !maps.Equal(proof.Consumed, used) {
			return upgradeReplayAttempt{}, ErrRecoveryRequired
		}
		inv.History = map[string]upgradeHistoricalProof{proof.HeadReceiptSHA256: proof}
		receipt, rollback, ok := decodeSettledReceipt(records["receipt.json"])
		if !ok {
			return upgradeReplayAttempt{}, ErrRecoveryRequired
		}
		a, err := inv.verifyLinkedRecords(records, receipt)
		if err != nil {
			return upgradeReplayAttempt{}, ErrRecoveryRequired
		}
		// verifyRecords has bound the canonical manifest digest to the CP
		// authorization. Require the exact independently authenticated outputs.
		manifest, err := release.Canonical(proof.Manifest)
		targetManifestSHA256 := hash(manifest)
		archive := s.Releases[targetManifestSHA256]
		if err != nil || !archive.independent(pins.nonPublishers) || !archive.matches(ctx, proof.upgradePlanEvidence) || !pins.advancePinnedHistory(proof, a, s.Initial, targetManifestSHA256, s.rollbackSource, s.modernSource(pins.manifestSHA256), rollback, records["plan.json"]) {
			return upgradeReplayAttempt{}, ErrRecoveryRequired
		}
		used[a.Intent.AuthorizationSHA256] = a.AuthorizationID
		head = hash([]byte(records["receipt.json"]))
		failed = false
		return a, nil
	}
	got, err := scan(snapshot, verify)
	if err != nil || failed || upgradeReviewExpired(ctx) || got == nil || head != snapshot.HeadSHA256 || len(used) != len(proofs) || !maps.Equal(got, used) {
		return zero, ErrRecoveryRequired
	}
	return verifiedUpgradeHistory{snapshot, pins, used}, nil
}
