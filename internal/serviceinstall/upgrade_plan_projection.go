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
	Downgrade bool
	Stopped   bool
}

// projectNext constructs only the private class (ii) journal projection.
// The caller supplies canonical, independently collected evidence and the
// operator's target pin outside the grant. Keep archives protected across
// review. This does not fetch a witness, approve the proposal, or advance
// any checkpoint. An independent review of the exact Plan bytes and the
// locked history and host checks must still follow.
func (w upgradeIssuerWitness) projectNext(ctx context.Context, s upgradeCurrentSource, pin upgradeReleasePin, grant, observation string, ack upgradeAcknowledgements, clock func() time.Time) (upgradeProposal, error) {
	var zero upgradeProposal
	if upgradeReviewExpired(ctx) || clock == nil || len(grant) > maxJSON || len(observation) > 128<<10 ||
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
	start := clock().Round(0)
	raw := []byte(grant)
	a, err := verifyUpgradeAuthorization(raw, e.RuntimeTrust, s.NodeID, start)
	if err != nil || a.ManifestSHA256 != pin.ManifestSHA256 || e.Host.ObservedAt.After(start) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	m, compat, err := release.VerifyWithCompat(ctx, archive.Manifest, archive.Signature, archive.Archive, archive.Key,
		release.Expectation{Version: pin.Version, OS: "linux", Arch: "amd64", MinSecurityEpoch: *e.SecurityFloor})
	if err != nil || compat == nil || !reflect.DeepEqual(m, e.Manifest) || !reflect.DeepEqual(compat, e.Compat) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	b := upgradePlanBinding{
		AuthorizationSHA256: hash(raw), ManifestSHA256: pin.ManifestSHA256,
		FromPlanSHA256: e.Installed.Digest, FromReceiptSHA256: e.HeadReceiptSHA256,
		GenerationSHA256:     e.Generation.SHA256(),
		AcknowledgeDowngrade: ack.Downgrade, AcknowledgeStopped: ack.Stopped,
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
	end := clock().Round(0)
	if end.Before(start) || upgradeReviewExpired(ctx) || validateUpgradePlanAuthority(b, raw, e, end) != nil {
		return zero, ErrRecoveryRequired
	}
	if _, ok := upgradedPlan(e.Installed, m); !ok || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return upgradeProposal{Plan: string(plan), Observation: observation, Clock: clock}, nil
}
