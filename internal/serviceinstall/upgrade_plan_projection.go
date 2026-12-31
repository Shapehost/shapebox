package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/release"
)

// These are explicit operator choices, never inferred from the grant or
// SemVer order. Both unnecessary and missing acknowledgements refuse.
type upgradeAcknowledgements struct {
	Downgrade           bool
	Stopped             bool
	NoAutomaticRollback bool `json:",omitempty"`
}

// projectNext constructs a private class (ii) journal projection and
// a separate operator review. Only Plan participates in the existing
// journal protocol. Review cannot authorize an upgrade.
// The caller supplies canonical, independently collected evidence and the
// operator's target pin outside the grant. Keep archives protected across
// review. This does not fetch a witness, approve the proposal, or advance
// any checkpoint. An independent review of the exact Plan bytes and the
// locked history and host checks must still follow.
func (w upgradeIssuerWitness) projectNext(ctx context.Context, s upgradeCurrentSource, pin upgradeReleasePin, grant, observation string, ack upgradeAcknowledgements, clock func() time.Time) (upgradeProposal, error) {
	return w.buildUpgradeProjection(ctx, s, pin, grant, observation, ack, clock, time.Time{})
}

// A live projection must finish within both authority windows. Historical
// reconstruction checks the recorded instant only and returns no live clock.
func (w upgradeIssuerWitness) buildUpgradeProjection(ctx context.Context, s upgradeCurrentSource, pin upgradeReleasePin, grant, observation string, ack upgradeAcknowledgements, clock func() time.Time, recorded time.Time) (upgradeProposal, error) {
	var zero upgradeProposal
	if (clock == nil && recorded.IsZero()) || (clock != nil && !recorded.IsZero()) {
		return zero, ErrRecoveryRequired
	}
	if upgradeReviewExpired(ctx) || len(grant) > maxJSON || len(observation) > 128<<10 ||
		len(s.Initial.RuntimeTrust) > maxJSON || !upgradeID.MatchString(s.NodeID) || len(s.Witness) != ed25519.PublicKeySize || len(w.Key) != ed25519.PublicKeySize ||
		len(pin.ManifestSHA256) != 64 || !validHash(pin.ManifestSHA256) || len(pin.PublisherID) != 64 || !validHash(pin.PublisherID) {
		return zero, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var e upgradePlanEvidence
	if decode([]byte(observation), &e) != nil || e.NodeID != s.NodeID || string(e.RuntimeTrust) != s.Initial.RuntimeTrust || e.SecurityFloor == nil || e.Interrupted || e.Consumed == nil {
		return zero, ErrRecoveryRequired
	}
	canonical, err := json.Marshal(e)
	if err != nil || string(canonical) != observation {
		return zero, ErrRecoveryRequired
	}
	archive, ok := s.Releases[pin.ManifestSHA256]
	if !ok || len(archive.Key) != ed25519.PublicKeySize || release.KeyID(archive.Key) != pin.PublisherID || pin.Version != e.Manifest.Version {
		return zero, ErrRecoveryRequired
	}
	// Own all mutable key material before calling the external clock.
	archive.Key = bytes.Clone(archive.Key)
	roles := upgradeIssuerResponder{
		prior: upgradeIssuerStatement{NodeID: s.NodeID, Trust: hash(e.RuntimeTrust)}, trust: s.Initial.RuntimeTrust,
		key: [32]byte(w.Key), journal: [32]byte(s.Witness), publishers: [][32]byte{[32]byte(archive.Key)},
	}
	if !roles.independent(ctx) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	timer := upgradeReviewClock{clock: clock}
	start := recorded
	if clock != nil {
		start = timer.sample()
	}
	raw := []byte(grant)
	a, err := verifyUpgradeAuthorization(raw, e.RuntimeTrust, s.NodeID, start)
	if err != nil || a.ManifestSHA256 != pin.ManifestSHA256 || e.Host.ObservedAt.After(start) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	m, compat, digests, err := release.VerifyWithDigests(ctx, archive.Manifest, archive.Signature, archive.Archive, archive.Key,
		release.Expectation{Version: pin.Version, OS: "linux", Arch: "amd64", MinSecurityEpoch: *e.SecurityFloor})
	if err != nil || digests.ManifestSHA256 != pin.ManifestSHA256 || compat == nil || !reflect.DeepEqual(m, e.Manifest) || !reflect.DeepEqual(compat, e.Compat) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	if ack.NoAutomaticRollback != compat.Record.HelperStartWritesState {
		return zero, ErrRecoveryRequired
	}
	b := upgradePlanBinding{
		AuthorizationSHA256: hash(raw), ManifestSHA256: pin.ManifestSHA256,
		FromPlanSHA256: e.Installed.Digest, FromReceiptSHA256: e.HeadReceiptSHA256,
		GenerationSHA256:     e.Generation.SHA256(),
		AcknowledgeDowngrade: ack.Downgrade, AcknowledgeStopped: ack.Stopped,
		AcknowledgeNoAutomaticRollback: ack.NoAutomaticRollback,
	}
	for _, file := range m.Files {
		if file.Path == "bin/node-agent" {
			b.TargetAgentSHA256, b.TargetAgentSize = file.SHA256, file.Size
		}
	}
	var envelope upgradeAuthorization
	if !canonicalUpgradeRecord(grant, &envelope) {
		return zero, ErrRecoveryRequired
	}
	plan, err := json.Marshal(upgradeJournalPlan{Version: 1, Binding: b, Authorization: envelope})
	if err != nil || len(plan) > maxJSON || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	if validateUpgradePlanAuthority(b, raw, e, start) != nil {
		return zero, ErrRecoveryRequired
	}
	doc, err := projectUpgradeReview(e, b, a, digests, s.Initial)
	if err != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	end := recorded
	if clock != nil {
		end = timer.sample()
	}
	if end.Before(start) || upgradeReviewExpired(ctx) || validateUpgradePlanAuthority(b, raw, e, end) != nil {
		return zero, ErrRecoveryRequired
	}
	// Bind the last validated sample into the reviewed digest. Otherwise
	// a fresh verifier can accept a rollback between start and end.
	review, err := doc.seal(end.UTC())
	if err != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	proposal := upgradeProposal{Plan: string(plan), Observation: observation, Clock: clock, Review: review}
	// Include archive verification, both clock calls and sealing even
	// when the supplied wall clock stalls. Keep CreatedAt reproducible.
	if clock != nil && timer.check(ctx, a.ExpiresAt, e.CertificateExpires) != nil {
		return zero, ErrRecoveryRequired
	}
	return proposal, nil
}

const maxUpgradeReview = 128 << 10

// The operator's class (ii) review is a projection of the authenticated
// inputs in §3.3 of docs/design/node-service-upgrade.md. It has no stack
// transition, ticket, or execution credentials.
type upgradeReviewProjection struct {
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	Class     string    `json:"class"`
	From      struct {
		PlanSHA256       string `json:"plan_sha256"`
		ReceiptSHA256    string `json:"receipt_sha256"`
		Release          string `json:"release"`
		HelperSHA256     string `json:"helper_sha256"`
		GenerationSHA256 string `json:"generation_sha256"`
	} `json:"from"`
	Target  Plan `json:"target"`
	Release struct {
		ManifestSHA256  string `json:"manifest_sha256"`
		SignatureSHA256 string `json:"signature_sha256"`
		KeyID           string `json:"key_id"`
		Version         string `json:"version"`
		OS              string `json:"os"`
		Arch            string `json:"arch"`
		NodeAgent       struct {
			Size   int64  `json:"size"`
			SHA256 string `json:"sha256"`
		} `json:"node_agent"`
		CompatSHA256 string         `json:"compat_sha256"`
		Compat       release.Compat `json:"compat"`
	} `json:"release"`
	Authorization struct {
		SHA256          string    `json:"sha256"`
		NodeID          string    `json:"node_id"`
		Class           string    `json:"class"`
		ExpiresAt       time.Time `json:"expires_at"`
		CPSchemaVersion int       `json:"cp_schema_version"`
	} `json:"authorization"`
	Stack            *struct{}           `json:"stack"`
	Acknowledgements []string            `json:"acknowledgements"`
	Changes          []upgradeFileChange `json:"changes"`
	Digest           string              `json:"plan_sha256"`
}

type upgradeFileChange struct {
	Path       string `json:"path"`
	FromSHA256 string `json:"from_sha256"`
	ToSHA256   string `json:"to_sha256"`
	Kind       string `json:"kind"`
}

// Build the complete diff by construction. Callers verify the class,
// grant, release and starting plan. No caller-supplied target, path
// list or replacement file can expand the class (ii) allowlist.
func projectUpgradeReview(e upgradePlanEvidence, b upgradePlanBinding, a upgradeAuthorizationPayload, digests release.Digests, initial upgradeInitialInstall) (upgradeReviewProjection, error) {
	r, _, err := deriveUpgradeReview(e, b, a, digests, initial)
	return r, err
}

// Return the original preflight digest used in this exact diff so a
// writer can check its history pins without deriving the target twice.
// Never take the digest or target from the supplied review document.
func deriveUpgradeReview(e upgradePlanEvidence, b upgradePlanBinding, a upgradeAuthorizationPayload, digests release.Digests, initial upgradeInitialInstall) (upgradeReviewProjection, string, error) {
	p, m := e.Installed, e.Manifest
	target, ok := upgradedPlan(p, m)
	if !ok {
		return upgradeReviewProjection{}, "", ErrRecoveryRequired
	}
	before, after, ok := upgradedPreflights(p, target, initial)
	if !ok || bytes.Equal(before, after) {
		return upgradeReviewProjection{}, "", ErrRecoveryRequired
	}
	r := upgradeReviewProjection{Version: 1, Class: "ii", Target: target, Acknowledgements: []string{}}
	r.From.PlanSHA256, r.From.ReceiptSHA256 = b.FromPlanSHA256, b.FromReceiptSHA256
	r.From.Release, r.From.HelperSHA256, r.From.GenerationSHA256 = e.InstalledRelease, p.Agent.SHA256, b.GenerationSHA256
	r.Release.ManifestSHA256, r.Release.SignatureSHA256 = digests.ManifestSHA256, digests.SignatureSHA256
	r.Release.KeyID, r.Release.Version, r.Release.OS, r.Release.Arch = m.KeyID, m.Version, m.OS, m.Arch
	r.Release.NodeAgent.Size, r.Release.NodeAgent.SHA256 = b.TargetAgentSize, b.TargetAgentSHA256
	r.Release.CompatSHA256, r.Release.Compat = e.Compat.SHA256, e.Compat.Record
	r.Authorization.SHA256, r.Authorization.NodeID, r.Authorization.Class = b.AuthorizationSHA256, a.NodeID, a.Class
	r.Authorization.ExpiresAt, r.Authorization.CPSchemaVersion = a.ExpiresAt, a.CPSchemaVersion
	if b.AcknowledgeStopped {
		r.Acknowledgements = append(r.Acknowledgements, "stopped_restart_refused")
	}
	if b.AcknowledgeDowngrade {
		r.Acknowledgements = append(r.Acknowledgements, "downgrade")
	}
	if b.AcknowledgeNoAutomaticRollback {
		r.Acknowledgements = append(r.Acknowledgements, "no_automatic_rollback")
	}

	// Stage 3 creates a new digest path exclusively. Empty from_sha256
	// means the destination must be absent. The old release stays intact.
	r.Changes = []upgradeFileChange{{
		Path:     releaseRoot + "/releases/" + target.Agent.SHA256 + "/node-agent",
		ToSHA256: target.Agent.SHA256, Kind: "release",
	}}
	// Stage 8 replaces units and installed preflight only. In particular,
	// the existing network.json retains its fresh installation binding
	// (§3.8) even when the forwarding unit points to the new executable.
	for _, unit := range installationUnits(p) {
		path := unitPath(unit)
		from, oldOK := InstalledFileBytes(p, path)
		to, newOK := InstalledFileBytes(target, path)
		if !oldOK || !newOK || bytes.Equal(from, to) {
			return upgradeReviewProjection{}, "", ErrRecoveryRequired
		}
		r.Changes = append(r.Changes, upgradeFileChange{path, hash(from), hash(to), "unit"})
	}
	from := hash(before)
	r.Changes = append(r.Changes, upgradeFileChange{configRoot + "/preflight.json", from, hash(after), "preflight"})

	return r, from, nil
}

func (r upgradeReviewProjection) seal(created time.Time) (string, error) {
	r.CreatedAt = created
	r.Digest = ""
	// Like planHash, hash canonical JSON with only the outer digest empty.
	body, err := json.Marshal(r)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	r.Digest = hash(body)
	sealed, err := json.Marshal(r)
	if err != nil || len(sealed) > maxUpgradeReview {
		return "", ErrRecoveryRequired
	}
	return string(sealed), nil
}
