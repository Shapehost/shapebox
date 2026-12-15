package serviceinstall

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/release"
)

type upgradeFixture struct {
	initial upgradeInitialInstall
	b       upgradePlanBinding
	e       upgradePlanEvidence
	a       upgradeAuthorizationPayload
	now     time.Time
	key     ed25519.PrivateKey
	domain  string
}

func upgradeJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Model the paired outputs of release.VerifyWithCompat. Archive signature,
// SBOM and compressed-byte verification belong to internal/release.
func newUpgradeFixture(t *testing.T) *upgradeFixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	public := base64.RawURLEncoding.EncodeToString(pub)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	node := strings.Repeat("a", 32)
	trust := upgradeJSON(t, runtimeTrustDocument{NodeID: node, PublicKey: public})
	p := envelopeFixture()
	p.Agent.SHA256 = hash([]byte("old"))
	p.Config.Installer.Artifacts[0] = p.Agent
	p.Snapshot.Artifacts[0].SHA256 = p.Agent.SHA256
	p.Snapshot.Artifacts[0].SizeBytes = 3
	p = sealFixture(p)
	p.RuntimeTrust.SHA256 = hash(trust)
	p.NodeConfig.SHA256 = hash(upgradeNodeSource(t, p, node))
	p.HelperPreflight.SHA256 = hash(upgradeJSON(t, p.Config.Installer))
	p.Snapshot.BootID, p.Snapshot.FilesystemUUID, p.Snapshot.Architecture = hiBootA, hiUUIDA, "amd64"
	p.Digest = planHash(p)
	h := hash([]byte("fixture"))
	g := hostruntime.HostGeneration{
		Version: 1, BootID: hiBootA, MachineIDHash: p.Snapshot.MachineIDHash, Architecture: "amd64",
		Kernel: "6.8", CPUIdentitySHA256: h, HelperSHA256: p.Agent.SHA256, ProfileSHA256: h,
		WorkspaceInode: 12, FilesystemType: 1, PreflightPolicySHA256: h,
		Artifacts: &hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: p.Agent.SHA256,
			Firecracker: h, Jailer: h, Kernel: h, RootFS: h, DataDisk: h},
	}
	g.CgroupDevice, g.CgroupInode = 9, 42
	g.ResourceEnvelope = &hostruntime.ResourceEnvelope{
		Version: 1, Policy: *p.Config.ResourcePolicy, HostTotalBytes: p.Snapshot.MemoryTotalBytes,
		Fleet: p.Config.Runtime.Capacity, QualificationReserve: p.Config.Runtime.QualificationReserve,
		NodeExecutableSHA256: g.HelperSHA256,
	}
	const helper = "/system.slice/shapebox-helper.service"
	for _, path := range []string{"/", "/system.slice", helper, helper + "/persistent", helper + "/smoke", helper + "/supervisor"} {
		g.ResourceEnvelope.Cgroups = append(g.ResourceEnvelope.Cgroups, hostruntime.ResourceCgroup{Path: path, MemoryMax: "max", MemorySwapMax: "max"})
	}
	g.ResourceEnvelope.Cgroups = append(g.ResourceEnvelope.Cgroups, hostruntime.ResourceCgroup{Path: "/system.slice/shapebox-node.service", MemoryMax: "268435456", MemorySwapMax: "0"})
	target := *g.Artifacts
	target.Helper = hash([]byte("new"))
	epoch, floor := 2, 2
	c := release.Compat{Version: 2, Release: "v1.4.0", SourceCommit: strings.Repeat("f", 40),
		CPMinSchemaVersion: 91, NodeRollbackFloor: "v1.3.0", SecurityEpoch: &epoch,
		PreflightDigestVersion: 2, SnapshotFormat: "v1", TransitionFrom: []string{}}
	compat, err := release.CanonicalCompat(c)
	if err != nil {
		t.Fatal(err)
	}
	m := release.Manifest{Format: release.Format, Product: release.Product, Version: c.Release, SourceCommit: c.SourceCommit,
		GoVersion: "go1.27.3", OS: "linux", Arch: "amd64", KeyID: h,
		Archive: release.Archive{Name: "release.tar.gz", Size: 80, SHA256: h},
		Files: []release.Entry{
			{Path: release.LicensePath, Mode: 0644, Size: 1, SHA256: h},
			{Path: release.NoticePath, Mode: 0644, Size: 1, SHA256: h},
			{Path: release.ThirdPartyNoticesPath, Mode: 0644, Size: 1, SHA256: h},
			{Path: "bin/node-agent", Mode: 0755, Size: 3, SHA256: target.Helper},
			{Path: "sbom/node-agent.spdx.json", Mode: 0644, Size: 1, SHA256: h},
			{Path: release.CompatPath, Mode: 0644, Size: int64(len(compat)), SHA256: hash(compat)},
		}}
	manifest, err := release.Canonical(m)
	if err != nil {
		t.Fatal(err)
	}
	b := upgradePlanBinding{ManifestSHA256: hash(manifest), FromPlanSHA256: p.Digest, FromReceiptSHA256: h, GenerationSHA256: g.SHA256(),
		TargetAgentSHA256: target.Helper, TargetAgentSize: 3}
	a := upgradeAuthorizationPayload{Version: 1, ID: strings.Repeat("b", 32), PolicyID: strings.Repeat("c", 32),
		KeyID: executiongrant.KeyIDFor(public), Class: "ii", NodeID: node, GenerationSHA256: b.GenerationSHA256,
		ManifestSHA256: b.ManifestSHA256, Artifacts: target, MaintenanceMode: "cordoned", UpgradeAllowed: true,
		CPSchemaVersion: 91, CPRelease: m.Version, PreviousRelease: "v1.3.0", IssuedAt: now, ExpiresAt: now.Add(30 * time.Minute)}
	e := upgradePlanEvidence{Manifest: m, Compat: &release.CompatRecord{SHA256: hash(compat), Record: c},
		Installed: p, Host: p.Snapshot, Generation: g, NodeID: node, CertificateExpires: now.Add(time.Hour),
		RuntimeTrust:      trust,
		HeadReceiptSHA256: h, InstalledRelease: "v1.3.0", DataFloor: "v1.2.0", SecurityFloor: &floor, Consumed: upgradeConsumption{}}
	e.Host.ObservedAt = now
	return &upgradeFixture{b: b, a: a, e: e, now: now, key: key, domain: "linux_node_service_upgrade/v1\x00"}
}

func (f *upgradeFixture) sign(t *testing.T) []byte {
	t.Helper()
	sig := ed25519.Sign(f.key, append([]byte(f.domain), upgradeJSON(t, f.a)...))
	raw := upgradeJSON(t, upgradeAuthorization{Payload: f.a, Signature: base64.RawURLEncoding.EncodeToString(sig)})
	f.b.AuthorizationSHA256 = hash(raw)
	return raw
}

func (f *upgradeFixture) check(t *testing.T, raw []byte, want error) {
	t.Helper()
	if got := validateUpgradePlanAuthority(f.b, raw, f.e, f.now); !errors.Is(got, want) {
		t.Fatalf("validation returned %v, want %v", got, want)
	}
}

func TestUpgradePlanAuthority(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*upgradeFixture)
		want   error
	}{
		{"forward", func(f *upgradeFixture) {}, nil},
		{"wrong domain", func(f *upgradeFixture) { f.domain = "agents-cloud/execution-grant/v1\x00" }, errUpgradeAuthority},
		{"wrong signer", func(f *upgradeFixture) { f.key = ed25519.NewKeyFromSeed(make([]byte, 32)) }, errUpgradeAuthority},
		{"missing trust pin", func(f *upgradeFixture) {
			f.e.Installed.RuntimeTrust = nil
			f.e.Installed = sealFixture(f.e.Installed)
			f.b.FromPlanSHA256 = f.e.Installed.Digest
		}, errUpgradeAuthority},
		{"no runtime", func(f *upgradeFixture) {
			p := fixturePlan()
			p.Snapshot = f.e.Host
			f.e.Installed = sealFixture(p)
			f.b.FromPlanSHA256 = f.e.Installed.Digest
		}, errUpgradeAuthority},
		{"wrong source plan", func(f *upgradeFixture) { f.b.FromPlanSHA256 = f.b.GenerationSHA256 }, errUpgradeAuthority},
		{"invalid runtime plan", func(f *upgradeFixture) {
			f.e.Installed.Config.Runtime.Capacity.VCPUs = 0
			f.e.Installed = sealFixture(f.e.Installed)
			f.b.FromPlanSHA256 = f.e.Installed.Digest
		}, errUpgradeAuthority},
		{"replacement trust with matching signature", func(f *upgradeFixture) {
			f.key = ed25519.NewKeyFromSeed(make([]byte, 32))
			public := base64.RawURLEncoding.EncodeToString(f.key.Public().(ed25519.PublicKey))
			f.e.RuntimeTrust = upgradeJSON(t, runtimeTrustDocument{NodeID: f.e.NodeID, PublicKey: public})
			f.a.KeyID = executiongrant.KeyIDFor(public)
		}, errUpgradeAuthority},
		{"retired signer", func(f *upgradeFixture) {
			old := base64.RawURLEncoding.EncodeToString(f.key.Public().(ed25519.PublicKey))
			f.e.RuntimeTrust = upgradeJSON(t, runtimeTrustDocument{NodeID: f.e.NodeID, PublicKey: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), RetiredPublicKeys: []string{old}})
			f.e.Installed.RuntimeTrust.SHA256 = hash(f.e.RuntimeTrust)
			f.e.Installed = sealFixture(f.e.Installed)
			f.b.FromPlanSHA256 = f.e.Installed.Digest
		}, errUpgradeAuthority},
		{"wrong key ID", func(f *upgradeFixture) { f.a.KeyID = f.b.GenerationSHA256 }, errUpgradeAuthority},
		{"wrong node", func(f *upgradeFixture) { f.a.NodeID = f.a.ID }, errUpgradeAuthority},
		{"wrong generation", func(f *upgradeFixture) { f.a.GenerationSHA256 = f.b.ManifestSHA256 }, errUpgradeAuthority},
		{"wrong release", func(f *upgradeFixture) { f.a.ManifestSHA256 = f.b.GenerationSHA256 }, errUpgradeAuthority},
		{"wrong policy", func(f *upgradeFixture) { f.a.Artifacts.Helper = f.e.Installed.Agent.SHA256 }, errUpgradeTarget},
		{"missing policy", func(f *upgradeFixture) { f.a.PolicyID = "" }, errUpgradeAuthority},
		{"suspended carry", func(f *upgradeFixture) { f.a.Class = "iii" }, errUpgradeAuthority},
		{"host stack change", func(f *upgradeFixture) { f.a.Artifacts.Jailer = f.b.GenerationSHA256 }, errUpgradeTarget},
		{"draining", func(f *upgradeFixture) { f.a.MaintenanceMode = "draining" }, errUpgradeAuthority},
		{"blocked", func(f *upgradeFixture) { f.a.UpgradeAllowed = false }, errUpgradeAuthority},
		{"stopped", func(f *upgradeFixture) { f.a.StoppedMachines = 1 }, errUpgradeAuthority},
		{"stopped acknowledged", func(f *upgradeFixture) { f.a.StoppedMachines = 1; f.b.AcknowledgeStopped = true }, nil},
		{"expired", func(f *upgradeFixture) { f.now = f.a.ExpiresAt }, errUpgradeAuthority},
		{"future", func(f *upgradeFixture) { f.now = f.now.Add(-5*time.Minute - time.Second) }, errUpgradeAuthority},
		{"lifetime", func(f *upgradeFixture) { f.a.ExpiresAt = f.a.ExpiresAt.Add(time.Nanosecond) }, errUpgradeAuthority},
		{"schema", func(f *upgradeFixture) { f.a.CPSchemaVersion-- }, errUpgradeTarget},
		{"outside skew", func(f *upgradeFixture) { f.a.CPRelease = "v1.6.0"; f.a.PreviousRelease = "v1.5.0" }, errUpgradeTarget},
		{"newer than CP", func(f *upgradeFixture) { f.a.CPRelease, f.a.PreviousRelease = "v1.3.0", "v1.4.0" }, errUpgradeTarget},
		{"observation before install plan", func(f *upgradeFixture) { f.e.Host.ObservedAt = f.e.Installed.CreatedAt.Add(-time.Nanosecond) }, errUpgradeHost},
		{"observation after intent", func(f *upgradeFixture) { f.e.Host.ObservedAt = f.now.Add(time.Nanosecond) }, errUpgradeHost},
		{"missing observation time", func(f *upgradeFixture) { f.e.Host.ObservedAt = time.Time{} }, errUpgradeHost},
		{"missing host artifacts", func(f *upgradeFixture) { f.e.Host.Artifacts = nil }, errUpgradeHost},
		{"stale observed helper", func(f *upgradeFixture) {
			f.e.Host.Artifacts = slices.Clone(f.e.Host.Artifacts)
			f.e.Host.Artifacts[0].SHA256 = f.b.TargetAgentSHA256
		}, errUpgradeHost},
		{"wrong observed size", func(f *upgradeFixture) {
			f.e.Host.Artifacts = slices.Clone(f.e.Host.Artifacts)
			f.e.Host.Artifacts[0].SizeBytes++
		}, errUpgradeHost},
		{"architecture", func(f *upgradeFixture) { f.e.Host.Architecture = "arm64" }, errUpgradeHost},
		{"mount", func(f *upgradeFixture) { f.e.Host.MountID = "58" }, errUpgradeHost},
		{"boot", func(f *upgradeFixture) { f.e.Host.BootID = hiBootB }, errUpgradeHost},
		{"helper restarted", func(f *upgradeFixture) { f.e.Generation.CgroupDevice, f.e.Generation.CgroupInode = 1, 2 }, errUpgradeHost},
		{"certificate", func(f *upgradeFixture) { f.e.CertificateExpires = f.now.Add(29 * time.Minute) }, errUpgradeHost},
		{"manifest substitution", func(f *upgradeFixture) { f.e.Manifest.Archive.Size++ }, errUpgradeTarget},
		{"agent size", func(f *upgradeFixture) { f.b.TargetAgentSize++ }, errUpgradeTarget},
		{"missing compat", func(f *upgradeFixture) { f.e.Compat = nil }, errUpgradeTarget},
		{"compat substitution", func(f *upgradeFixture) { f.e.Compat.Record.CPMinSchemaVersion-- }, errUpgradeTarget},
		{"unreadable floor", func(f *upgradeFixture) { f.e.SecurityFloor = nil }, errUpgradeRollback},
		{"version tie", func(f *upgradeFixture) { f.e.InstalledRelease = "v1.4.0+other" }, errUpgradeRollback},
		{"downgrade", func(f *upgradeFixture) { f.e.InstalledRelease = "v1.5.0" }, errUpgradeRollback},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			tc.mutate(f)
			f.check(t, f.sign(t), tc.want)
		})
	}
}

func TestUpgradePlanAcknowledgementCannotBypassFloors(t *testing.T) {
	f := newUpgradeFixture(t)
	f.e.InstalledRelease = "v1.5.0"
	f.a.CPRelease, f.a.PreviousRelease = f.e.InstalledRelease, f.e.Manifest.Version
	f.b.AcknowledgeDowngrade = true
	raw := f.sign(t)
	f.check(t, raw, nil)
	f.e.DataFloor = "v1.4.1"
	f.check(t, raw, errUpgradeRollback)
	f.e.DataFloor = "v1.4.0"
	*f.e.SecurityFloor = 3
	f.check(t, raw, release.ErrBelowSecurityFloor)
}

func TestUpgradePlanSingleUseAndInterruptedReplay(t *testing.T) {
	f := newUpgradeFixture(t)
	raw := f.sign(t)
	f.check(t, raw, nil)
	f.check(t, raw, nil) // read-only recheck before intent
	f.e.Interrupted = true
	f.check(t, raw, ErrRecoveryRequired)
	f.e.Interrupted = false
	f.e.Consumed[f.b.AuthorizationSHA256] = f.a.ID // includes rolled back attempts
	f.check(t, raw, errUpgradeReplay)
	f.a.ID = strings.Repeat("d", 32)
	next := f.sign(t)
	f.check(t, next, nil)
	f.e.HeadReceiptSHA256 = hash([]byte("different head"))
	f.check(t, next, ErrRecoveryRequired)
	f.e.HeadReceiptSHA256 = f.b.FromReceiptSHA256
	f.e.Consumed = nil
	f.check(t, next, ErrRecoveryRequired)
}

func TestUpgradePlanConsumedIdentities(t *testing.T) {
	f := newUpgradeFixture(t)
	raw := f.sign(t)
	id := strings.Repeat("d", 32)
	for _, prior := range []upgradeConsumption{
		{"": id},
		{hash(nil): ""},
		{hash(nil): id, hash([]byte("other")): id},
	} {
		f.e.Consumed = prior
		f.check(t, raw, ErrRecoveryRequired)
	}
}

func TestUpgradePlanCanonicalEnvelope(t *testing.T) {
	f := newUpgradeFixture(t)
	raw := f.sign(t)
	f.b.AuthorizationSHA256 = hash(nil)
	f.check(t, raw, errUpgradeAuthority)
	for _, bad := range [][]byte{
		append(bytes.Clone(raw), '\n'),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"extra":false`), 1),
		bytes.Replace(raw, []byte(`"cp_schema_version":91`), []byte(`"cp_schema_version":92`), 1),
	} {
		f.b.AuthorizationSHA256 = hash(bad)
		f.check(t, bad, errUpgradeAuthority)
	}
}

func TestUpgradePlanGenerationContinuity(t *testing.T) {
	for name, change := range map[string]func(*hostruntime.HostGeneration){
		"no helper identity":       func(g *hostruntime.HostGeneration) { g.CgroupDevice, g.CgroupInode = 0, 0 },
		"no envelope":              func(g *hostruntime.HostGeneration) { g.ResourceEnvelope = nil },
		"different valid capacity": func(g *hostruntime.HostGeneration) { g.ResourceEnvelope.Fleet.MemoryMiB-- },
		"different host memory":    func(g *hostruntime.HostGeneration) { g.ResourceEnvelope.HostTotalBytes++ },
		"no reserve":               func(g *hostruntime.HostGeneration) { g.ResourceEnvelope.QualificationReserve = nil },
	} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			change(&f.e.Generation)
			if !f.e.Generation.ValidQualificationGeneration() {
				t.Fatal("fixture should be valid in isolation")
			}
			f.b.GenerationSHA256 = f.e.Generation.SHA256()
			f.a.GenerationSHA256 = f.b.GenerationSHA256
			raw := f.sign(t)
			f.check(t, raw, errUpgradeHost)
		})
	}
}

func TestUpgradePlanHostMemoryContinuity(t *testing.T) {
	for _, tc := range []struct {
		name             string
		policy, envelope bool
		total            uint64
		want             error
	}{
		{"matching envelope", true, true, 8 << 30, nil},
		{"matching policy only", true, false, 8 << 30, nil},
		{"changed total with matching helper", true, true, 9 << 30, errUpgradeHost},
		{"changed total without envelope", true, false, 9 << 30, errUpgradeHost},
		{"insufficient memory without envelope", true, false, 1 << 30, errUpgradeHost},
		{"missing total without envelope", true, false, 0, errUpgradeHost},
		{"no memory policy", false, false, 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			p := f.e.Installed
			p.Config.ResourceEnvelope = tc.envelope
			if !tc.policy {
				p.Config.ResourcePolicy = nil
			}
			f.e.Installed = sealFixture(p)
			f.b.FromPlanSHA256 = f.e.Installed.Digest
			// A fresh signed generation can agree with the new observation
			// even when both differ from the installed plan.
			f.e.Host.MemoryTotalBytes = tc.total
			if tc.envelope {
				f.e.Generation.ResourceEnvelope.HostTotalBytes = tc.total
			} else {
				f.e.Generation.ResourceEnvelope = nil
			}
			if err := ValidatePlan(f.e.Installed); err != nil {
				t.Fatal(err)
			}
			if !f.e.Generation.ValidQualificationGeneration() {
				t.Fatal("invalid fixture generation")
			}
			f.b.GenerationSHA256 = f.e.Generation.SHA256()
			f.a.GenerationSHA256 = f.b.GenerationSHA256
			raw := f.sign(t)
			f.check(t, raw, tc.want)

			// A terminal receipt must not make an invalid observation
			// acceptable during historical replay.
			inv := upgradeInventory{NodeID: f.a.NodeID, History: map[string]upgradeHistoricalProof{
				f.b.FromReceiptSHA256: {f.e, f.now},
			}}
			want := tc.want
			if want != nil {
				want = ErrRecoveryRequired
			}
			for _, attempt := range upgradeReplayFixture().Attempts {
				if _, err := inv.verifyRecords(upgradeRecords(t, f, attempt)); !errors.Is(err, want) {
					t.Fatalf("%s replay returned %v, want %v", attempt.Outcome, err, want)
				}
			}
		})
	}
}
