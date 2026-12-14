package serviceinstall

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/release"
)

// A test-only CP snapshot for one administrator. The idempotency map models
// committed responses, including a commit whose reply the caller lost.
type upgradeIssuerFixture struct {
	admin             bool
	maintenance       machines.NodeMaintenancePlan
	policy            enrollment.ArtifactPolicy
	current, previous string
	schema            int
	committed         map[string]issuedUpgrade
}

type upgradeRequestFixture struct {
	node, class, generation, manifest string
	artifacts                         hostruntime.RuntimeArtifacts
}

type issuedUpgrade struct {
	request  upgradeRequestFixture
	envelope []byte
}

func newUpgradeIssuer(t *testing.T, f *upgradeFixture) (*upgradeIssuerFixture, upgradeRequestFixture) {
	t.Helper()
	m := machines.NodeMaintenancePlan{
		NodeID: f.e.NodeID, Pool: "fixture", Cordoned: true, MaintenanceMode: machines.NodeModeCordoned,
		HeartbeatCurrent: true, ReportedGenerationSHA256: f.e.Generation.SHA256(), RuntimeDrained: true,
		Upgrade: machines.NodeUpgradePreflight{Allowed: true},
	}
	p := enrollment.ArtifactPolicy{ID: f.a.PolicyID, Pool: m.Pool, Artifacts: f.a.Artifacts,
		ManifestSHA256: hash(upgradeJSON(t, f.a.Artifacts))}
	i := &upgradeIssuerFixture{admin: true, maintenance: m, policy: p, current: f.a.CPRelease, previous: f.a.PreviousRelease,
		schema: f.a.CPSchemaVersion, committed: make(map[string]issuedUpgrade)}
	return i, upgradeRequestFixture{m.NodeID, "ii", m.ReportedGenerationSHA256, f.b.ManifestSHA256, p.Artifacts}
}

func (i *upgradeIssuerFixture) issue(t *testing.T, f *upgradeFixture, key string, r upgradeRequestFixture) []byte {
	t.Helper()
	if !i.admin || key == "" {
		return nil
	}
	if old, ok := i.committed[key]; ok {
		if old.request != r {
			return nil
		}
		return bytes.Clone(old.envelope)
	}
	m, p := i.maintenance, i.policy
	if r.class != "ii" || !upgradeID.MatchString(r.node) || r.node != m.NodeID ||
		!validHash(r.generation) || r.generation != m.ReportedGenerationSHA256 ||
		!m.Cordoned || m.MaintenanceMode != machines.NodeModeCordoned || !m.HeartbeatCurrent ||
		!m.RuntimeDrained || !m.Upgrade.Allowed || len(m.Upgrade.Blockers)+len(m.Upgrade.Reasons) != 0 || m.RetainedDisks < 0 ||
		m.Pool == "" || m.Pool != p.Pool || !upgradeID.MatchString(p.ID) || p.RevokedAt != nil ||
		!r.artifacts.Valid() || p.Artifacts != r.artifacts || p.ManifestSHA256 != hash(upgradeJSON(t, p.Artifacts)) {
		return nil
	}
	// The paired outputs are synthetic, just as in newUpgradeFixture.
	manifest, err := release.Canonical(f.e.Manifest)
	if err != nil || hash(manifest) != r.manifest || f.e.Compat == nil ||
		i.schema < f.e.Compat.Record.CPMinSchemaVersion || i.schema > 9999 ||
		(f.e.Manifest.Version != i.current && f.e.Manifest.Version != i.previous) {
		return nil
	}
	if i.previous != "" {
		if order, err := release.CompareVersions(i.previous, i.current); err != nil || order >= 0 {
			return nil
		}
	}
	target := *f.e.Generation.Artifacts
	for _, file := range f.e.Manifest.Files {
		if file.Path == "bin/node-agent" {
			target.Helper = file.SHA256
		}
	}
	if target.Helper == f.e.Generation.HelperSHA256 || target != p.Artifacts || f.e.Generation.SHA256() != r.generation {
		return nil
	}

	var id [16]byte
	rand.Read(id[:])
	public := base64.RawURLEncoding.EncodeToString(f.key.Public().(ed25519.PublicKey))
	a := upgradeAuthorizationPayload{
		Version: 1, ID: hex.EncodeToString(id[:]), KeyID: executiongrant.KeyIDFor(public), Class: r.class,
		NodeID: m.NodeID, GenerationSHA256: m.ReportedGenerationSHA256, ManifestSHA256: r.manifest,
		PolicyID: p.ID, Artifacts: p.Artifacts, MaintenanceMode: m.MaintenanceMode, UpgradeAllowed: m.Upgrade.Allowed,
		StoppedMachines: m.RetainedDisks, CPSchemaVersion: i.schema, CPRelease: i.current, PreviousRelease: i.previous,
		IssuedAt: f.now, ExpiresAt: f.now.Add(30 * time.Minute),
	}
	sig := ed25519.Sign(f.key, append([]byte("linux_node_service_upgrade/v1\x00"), upgradeJSON(t, a)...))
	raw := upgradeJSON(t, upgradeAuthorization{Payload: a, Signature: base64.RawURLEncoding.EncodeToString(sig)})
	i.committed[key] = issuedUpgrade{request: r, envelope: bytes.Clone(raw)}
	return raw
}

func TestUpgradePlanIssuerRetry(t *testing.T) {
	f := newUpgradeFixture(t)
	i, r := newUpgradeIssuer(t, f)
	i.maintenance.RetainedDisks = 1
	raw := i.issue(t, f, "first", r)
	f.b.AuthorizationSHA256 = hash(raw)
	f.check(t, raw, errUpgradeAuthority)
	f.b.AcknowledgeStopped = true
	f.check(t, raw, nil)
	f.now = f.now.Add(time.Minute)
	for name, change := range map[string]func(*upgradeRequestFixture){
		"node":       func(r *upgradeRequestFixture) { r.node = f.a.ID },
		"class":      func(r *upgradeRequestFixture) { r.class = "iii" },
		"generation": func(r *upgradeRequestFixture) { r.generation = hash(nil) },
		"manifest":   func(r *upgradeRequestFixture) { r.manifest = hash(nil) },
		"artifacts":  func(r *upgradeRequestFixture) { r.artifacts.Helper = hash(nil) },
	} {
		other := r
		change(&other)
		if i.issue(t, f, "first", other) != nil {
			t.Fatalf("replayed changed %s", name)
		}
	}
	i.admin = false
	if i.issue(t, f, "first", r) != nil {
		t.Fatal("returned committed authorization without admin access")
	}
	i.admin = true
	if retry := i.issue(t, f, "first", r); !bytes.Equal(raw, retry) || len(i.committed) != 1 {
		t.Fatal("lost response changed on retry")
	}
	f.now = f.now.Add(29 * time.Minute)
	retry := i.issue(t, f, "first", r)
	if !bytes.Equal(raw, retry) {
		t.Fatal("retry renewed expired authorization")
	}
	f.check(t, retry, errUpgradeAuthority)
	next := i.issue(t, f, "second", r)
	f.b.AuthorizationSHA256 = hash(next)
	f.check(t, next, nil)
}

func TestUpgradePlanIssuerRefusals(t *testing.T) {
	for name, mutate := range map[string]func(*upgradeIssuerFixture, *upgradeRequestFixture){
		"no admin": func(i *upgradeIssuerFixture, _ *upgradeRequestFixture) { i.admin = false },
		"draining despite cordon": func(i *upgradeIssuerFixture, _ *upgradeRequestFixture) {
			i.maintenance.MaintenanceMode = machines.NodeModeDraining
		},
		"stale heartbeat":     func(i *upgradeIssuerFixture, _ *upgradeRequestFixture) { i.maintenance.HeartbeatCurrent = false },
		"runtime present":     func(i *upgradeIssuerFixture, _ *upgradeRequestFixture) { i.maintenance.RuntimeDrained = false },
		"maintenance blocked": func(i *upgradeIssuerFixture, _ *upgradeRequestFixture) { i.maintenance.Upgrade.Allowed = false },
		"generation moved": func(i *upgradeIssuerFixture, _ *upgradeRequestFixture) {
			i.maintenance.ReportedGenerationSHA256 = hash(nil)
		},
		"wrong pool":              func(i *upgradeIssuerFixture, _ *upgradeRequestFixture) { i.policy.Pool = "other" },
		"revoked policy":          func(i *upgradeIssuerFixture, _ *upgradeRequestFixture) { i.policy.RevokedAt = new(time.Time) },
		"policy substitution":     func(i *upgradeIssuerFixture, _ *upgradeRequestFixture) { i.policy.ManifestSHA256 = hash(nil) },
		"wrong helper":            func(_ *upgradeIssuerFixture, r *upgradeRequestFixture) { r.artifacts.Helper = hash(nil) },
		"wrong manifest":          func(_ *upgradeIssuerFixture, r *upgradeRequestFixture) { r.manifest = hash(nil) },
		"unsupported schema":      func(i *upgradeIssuerFixture, _ *upgradeRequestFixture) { i.schema-- },
		"unsupported predecessor": func(i *upgradeIssuerFixture, _ *upgradeRequestFixture) { i.previous = i.current },
	} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			i, r := newUpgradeIssuer(t, f)
			mutate(i, &r)
			if i.issue(t, f, "key", r) != nil || len(i.committed) != 0 {
				t.Fatal("issued or retained a refused request")
			}
		})
	}
}

func TestUpgradePlanIssuerGrantSeparation(t *testing.T) {
	f := newUpgradeFixture(t)
	i, r := newUpgradeIssuer(t, f)
	raw := i.issue(t, f, "key", r)
	f.b.AuthorizationSHA256 = hash(raw)
	f.check(t, raw, nil)
	der, err := x509.MarshalPKCS8PrivateKey(f.key)
	if err != nil {
		t.Fatal(err)
	}
	s, err := executiongrant.NewSigner(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.Sign(r.manifest, r.node, r.generation, f.a.ID, f.now)
	if err != nil || executiongrant.Verify(s.PublicKey(), g, f.now) != nil {
		t.Fatalf("invalid execution grant fixture: %v", err)
	}
	grant := upgradeJSON(t, g)
	f.b.AuthorizationSHA256 = hash(grant)
	f.check(t, grant, errUpgradeAuthority)
	var auth upgradeAuthorization
	if err := decode(raw, &auth); err != nil {
		t.Fatal(err)
	}
	signed, err := s.SignUpgrade(auth.Payload)
	if err != nil || !bytes.Equal(upgradeJSON(t, signed), raw) {
		t.Fatal("typed upgrade signer differs from the accepted fixture", err)
	}
	g.Signature, auth.Signature = auth.Signature, g.Signature
	if executiongrant.Verify(s.PublicKey(), g, f.now) == nil {
		t.Fatal("upgrade signature accepted for execution")
	}
	swapped := upgradeJSON(t, auth)
	f.b.AuthorizationSHA256 = hash(swapped)
	f.check(t, swapped, errUpgradeAuthority)
}
