//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/release"
)

// One disposable supervisor retains both private keys. Child processes
// only receive public trust and the two scoped challenge operations. This
// is a fixed first installation, not authority to advance either history.
type ins01LaunchAuthorities struct {
	in                            installedObservationInput
	life                          context.Context
	cancel                        context.CancelFunc
	read                          func(context.Context) ([]string, error)
	start, until                  time.Time
	report                        machines.UpgradeIssuerHead
	statement, envelope           string
	inventoryPublic, issuerPublic ed25519.PublicKey

	mu                      sync.Mutex
	inventoryKey, issuerKey ed25519.PrivateKey
	seen                    map[[32]byte]bool
	lost, closed            bool
}

func ins01LaunchWitness(ctx context.Context, in installedObservationInput, actor, keySHA256, reply string,
	read func(context.Context) ([]string, error)) (*ins01LaunchAuthorities, error) {
	if upgradeReviewExpired(ctx) || read == nil || !INS01EligiblePair || !ins01WitnessInputs(in) ||
		in.catalog.Initial.Version != ins01R1 || in.catalog.Initial.ManifestSHA256 != ins01CycleManifest ||
		in.catalog.modernSources[ins01CycleManifest] != ins01CycleAgent {
		return nil, ErrRecoveryRequired
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, ErrRecoveryRequired
	}
	// Own all mutable pins before any external callback. The first grant
	// was already issued. Never derive an expectation from the SQL result.
	a := &ins01LaunchAuthorities{in: in.cloneTrust(), read: read}
	if _, ok := a.prepare(ctx, actor, keySHA256, reply); !ok {
		_ = a.close()
		return nil, ErrRecoveryRequired
	}
	return a, nil
}

func ins01WitnessInputs(in installedObservationInput) bool {
	s := in.catalog
	i := s.Initial
	if in.protected == nil || in.enrolled == ([32]byte{}) || len(in.ca) == 0 || len(in.ca) > nodepki.MaxPEMBytes ||
		!upgradeID.MatchString(s.NodeID) || !validHash(i.ManifestSHA256) || len(s.Releases) != 2 ||
		len(s.modernSources) != 1 || s.rollbackSource != (legacyNodeSource{}) || s.firstReportSHA256 != "" ||
		in.witness.Key != nil || in.witness.Fetch != nil || s.Witness != nil || s.Fetch != nil ||
		len(in.rows) != 1 || len(in.rows[0]) == 0 || len(in.rows[0]) > 16384 {
		return false
	}
	for _, v := range []string{i.Completion, i.Plan, i.NodeConfig, i.HelperPreflight, i.RuntimeTrust} {
		if len(v) == 0 || len(v) > maxJSON {
			return false
		}
	}
	for digest, r := range s.Releases {
		if !validHash(digest) || len(r.Key) != ed25519.PublicKeySize {
			return false
		}
	}
	return in.prior == initialUpgradeIssuerHead(s.NodeID, hash([]byte(i.Completion)))
}

// Verify the signed grant, both publisher archives and the original install
// forms, then sign exactly the installation head and an empty proof list.
// Only the eligible source can enter this helper from ins01LaunchWitness.
func (a *ins01LaunchAuthorities) prepare(ctx context.Context, actor, keySHA256, reply string) (upgradeAuthorizationPayload, bool) {
	var zero upgradeAuthorizationPayload
	if a == nil || a.life != nil || a.read == nil || upgradeReviewExpired(ctx) || !ins01WitnessInputs(a.in) ||
		!upgradeID.MatchString(actor) || !validHash(keySHA256) || keySHA256 == hash(nil) || len(reply) == 0 || len(reply) > 16384 {
		return zero, false
	}
	in := a.in
	s := in.catalog
	i := s.Initial
	trust := []byte(i.RuntimeTrust)
	var keys runtimeTrustDocument
	g, err := verifyUpgradeAuthorization([]byte(reply), trust, s.NodeID, time.Now())
	if err != nil || g.IssuedAt.After(time.Now()) || g.PreviousRelease != i.Version || g.StoppedMachines != 0 ||
		g.ManifestSHA256 == i.ManifestSHA256 || !validHash(g.GenerationSHA256) || decode(trust, &keys) != nil {
		return zero, false
	}
	if i.Version == ins01R1 && (g.CPRelease != ins01R2 || g.CPSchemaVersion != 118 || g.ExpiresAt.Sub(g.IssuedAt) != 600*time.Second) {
		return zero, false
	}
	installed := hash([]byte(i.Completion))
	raw, err := json.Marshal(upgradeIssuerEntry{1, in.prior.SHA256, actor, keySHA256, json.RawMessage(reply)})
	if err != nil || len(raw) > 16384 || string(raw) != in.rows[0] {
		return zero, false
	}
	head := upgradeIssuerHead{1, hash(raw)}
	if verifyUpgradeIssuerHistory(s.NodeID, installed, trust, in.prior, head, in.rows, upgradeConsumption{}) != nil {
		return zero, false
	}
	statement, err := json.Marshal(upgradeIssuerStatement{s.NodeID, installed, hash(trust), head.Count, head.SHA256})
	if err != nil {
		return zero, false
	}
	p, err := ParsePlan([]byte(i.Plan))
	if err != nil || !p.AutomaticQualification || p.Config.ResourceEnvelope || p.Forwarding != nil ||
		p.Agent.SHA256 != s.modernSources[i.ManifestSHA256] || p.Agent.SHA256 == g.Artifacts.Helper ||
		hash(in.ca) != p.NodeCA.SHA256 || p.RuntimeTrust == nil || p.RuntimeTrust.SHA256 != hash(trust) {
		return zero, false
	}
	a.start, a.until = g.IssuedAt, g.ExpiresAt
	a.life, a.cancel = context.WithDeadline(ctx, a.until)
	a.statement = string(statement)
	a.report = machines.UpgradeIssuerHead{InstallSHA256: installed, HeadSHA256: head.SHA256, KeyID: g.KeyID,
		PublicKey: keys.PublicKey, Sequence: 1, CanonicalBytes: len(raw)}
	a.seen = make(map[[32]byte]bool)
	if !a.refresh(a.life) {
		return zero, false
	}
	a.inventoryPublic, a.inventoryKey, err = ed25519.GenerateKey(nil)
	if err != nil {
		return zero, false
	}
	a.issuerPublic, a.issuerKey, err = ed25519.GenerateKey(nil)
	if err != nil {
		return zero, false
	}
	s.Witness = a.inventoryPublic
	independent := upgradeCurrentResponder{catalog: s, issuer: a.issuerPublic}
	snap := upgradeSnapshot{1, s.NodeID, hash(installIntentBytes(p)), installed, installed}
	if !independent.independent(a.life) || !a.protected(a.life) {
		return zero, false
	}
	pins, err := s.initialPins(a.life, snap)
	if err != nil || pins.sourceWithoutCompat || pins.sourceHelperStartWritesState != ins01SourceWritesState || !a.protected(a.life) {
		return zero, false
	}
	target, exists := s.Releases[g.ManifestSHA256]
	if !exists || !bytes.Equal(target.Key, s.Releases[i.ManifestSHA256].Key) {
		return zero, false
	}
	m, c, err := release.VerifyWithCompat(a.life, target.Manifest, target.Signature, target.Archive, target.Key,
		release.Expectation{Version: g.CPRelease, OS: "linux", Arch: "amd64", MinSecurityEpoch: pins.securityFloor})
	if err != nil || c == nil || c.Record.HelperStartWritesState || c.Record.NodeRollbackFloor != i.Version ||
		c.Record.PreflightDigestVersion != 2 || !a.protected(a.life) {
		return zero, false
	}
	if i.Version == ins01R1 && (pins.dataFloor != ins01SourceFloor || pins.securityFloor != 0 ||
		i.ManifestSHA256 != ins01CycleManifest || g.ManifestSHA256 != ins01LaunchTarget || g.Artifacts.Helper != ins01LaunchAgent ||
		c.Record.Version != 2 || c.Record.CPMinSchemaVersion != 118 || c.Epoch() != 0 || m.SourceCommit != ins01LaunchSource) {
		return zero, false
	}
	canonical, err := release.Canonical(m)
	agent, ok := release.UpgradeNodeAgent(m, c, g.CPSchemaVersion)
	if err != nil || hash(canonical) != g.ManifestSHA256 || !ok || agent.SHA256 != g.Artifacts.Helper {
		return zero, false
	}
	body, err := json.Marshal(snap)
	if err != nil || !a.protected(a.life) {
		return zero, false
	}
	sig := ed25519.Sign(a.inventoryKey, append([]byte(upgradeSnapshotDomain), body...))
	envelope, err := json.Marshal(signedUpgradeSnapshot{snap, base64.RawURLEncoding.EncodeToString(sig)})
	if err != nil || !a.refresh(a.life) {
		return zero, false
	}
	a.envelope = string(envelope)
	return g, true
}

// Every consumer gets its own copy. Never replace a consumer's independently
// retained state, custody guards, release paths or execution authority.
func (a *ins01LaunchAuthorities) fill(dst *installedObservationInput) error {
	if a == nil {
		return ErrRecoveryRequired
	}
	if dst == nil || !ins01WitnessInputs(*dst) || !reflect.DeepEqual(dst.catalog, a.in.catalog) ||
		dst.prior != a.in.prior || dst.enrolled != a.in.enrolled || !slices.Equal(dst.rows, a.in.rows) ||
		!bytes.Equal(dst.ca, a.in.ca) || !a.protected(a.life) {
		return a.fail()
	}
	next := dst.cloneTrust()
	next.catalog.Witness = bytes.Clone(a.inventoryPublic)
	next.catalog.Fetch = a.inventory
	next.witness = a.issuerWitness()
	if next.trustDigest(hash(next.ca)) == "" || !a.protected(a.life) {
		return a.fail()
	}
	*dst = next
	return nil
}
