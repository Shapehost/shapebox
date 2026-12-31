package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"reflect"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/release"
)

// Independent, immutable copies from the original installation review.
// Neither the DATA scanner nor the challenged witness supplies these.
type upgradeInitialInstall struct {
	Plan, Completion, RuntimeTrust string
	NodeConfig, HelperPreflight    string
	Version, ManifestSHA256        string
}

func (s upgradeCurrentSource) initialPins(ctx context.Context, snapshot upgradeSnapshot) (upgradeHistoryPins, error) {
	var zero upgradeHistoryPins
	i := s.Initial
	if len(i.NodeConfig) > maxJSON || len(i.HelperPreflight) > maxJSON || len(i.Plan) > maxJSON || len(i.Completion) > maxJSON || len(i.RuntimeTrust) > maxJSON ||
		!validHash(i.ManifestSHA256) || i.Version == "" || hash([]byte(i.Completion)) != snapshot.InstallReceiptSHA256 {
		return zero, ErrRecoveryRequired
	}
	p, err := ParsePlan([]byte(i.Plan))
	if err != nil || p.Snapshot.Architecture != "amd64" || p.RuntimeTrust == nil || p.Config.Runtime == nil ||
		hash(installIntentBytes(p)) != snapshot.InstallIntentSHA256 || hash([]byte(i.RuntimeTrust)) != p.RuntimeTrust.SHA256 {
		return zero, ErrRecoveryRequired
	}
	// Require the original WritePlan encoding, including its final newline.
	plan, err := PlanFileBytes(p)
	if err != nil || string(plan) != i.Plan {
		return zero, ErrRecoveryRequired
	}
	// Derived files have no fixed installed digest in the plan. Match their
	// original sources, then reproduce Apply's rewrites without accessing
	// historical paths on the reviewing machine.
	var nc nodeclient.Config
	if decode([]byte(i.NodeConfig), &nc) != nil || nc.ExpectedNodeID != s.NodeID || validatePublicationNode(p, nc) != nil ||
		nc.ServerCAFile != p.ServerCA.Path || nc.NodeCAFile != p.NodeCA.Path || nc.AutoQualification != p.AutomaticQualification {
		return zero, ErrRecoveryRequired
	}
	// Apply checks the preview profile on the original host. Recheck the
	// required reconcilers here without opening that historical path.
	if nc.PreviewRelay && (!nc.LifecycleReconciliation || !nc.RuntimeReconciliation) {
		return zero, ErrRecoveryRequired
	}
	nc.PreviewRelay = false
	if validateRuntimeNode(p, nc) != nil {
		return zero, ErrRecoveryRequired
	}
	var trust runtimeTrustDocument
	if validateRuntimeTrust([]byte(i.RuntimeTrust)) != nil || decode([]byte(i.RuntimeTrust), &trust) != nil || trust.NodeID != s.NodeID {
		return zero, ErrRecoveryRequired
	}
	// Publisher and inventory witness keys must be independent of all
	// execution keys in the pinned trust document, including retired ones.
	nonPublishers := map[string]bool{trust.PublicKey: true}
	for _, k := range trust.RetiredPublicKeys {
		nonPublishers[k] = true
	}
	witness := base64.RawURLEncoding.EncodeToString(s.Witness)
	if nonPublishers[witness] {
		return zero, ErrRecoveryRequired
	}
	nonPublishers[witness] = true
	done, err := DecodeInstallCompletion(p, []byte(i.Completion))
	if err != nil || !reflect.DeepEqual(done.ResumeRetirementPolicy, p.Config.ResumeRetirementPolicy) {
		return zero, ErrRecoveryRequired
	}
	// A single Apply cannot span boots or observe two filesystem identities
	// on one device. Share the ticket review's stamp and alias checks.
	if done.State.SHA256 != "" || done.MountTarget.SHA256 != "" ||
		done.State.Device == 0 || done.MountTarget.Device == 0 ||
		!ticketRecordsCoherent("", done.Files, done.State, done.MountTarget) {
		return zero, ErrRecoveryRequired
	}
	var installedPreflightSHA256 string
	for _, r := range done.Files {
		if r.Device == 0 {
			return zero, ErrRecoveryRequired
		}
		if _, derived := TeardownSourcePin(p, r.Path); derived {
			source := i.NodeConfig
			if r.Path == configRoot+"/preflight.json" {
				source = i.HelperPreflight
				installedPreflightSHA256 = r.SHA256
			}
			installed, err := DeriveTeardownFile(p, r.Path, []byte(source))
			if err != nil || hash(installed) != r.SHA256 {
				return zero, ErrRecoveryRequired
			}
		}
		if b, ok := InstalledFileBytes(p, r.Path); ok && r.SHA256 != hash(b) {
			return zero, ErrRecoveryRequired
		}
		if r.Path == configRoot+"/smoke-profile.json" && r.SHA256 != p.SmokeProfile.SHA256 {
			return zero, ErrRecoveryRequired
		}
	}
	raw, err := json.Marshal(done)
	if err != nil || string(raw) != i.Completion || installedPreflightSHA256 == "" {
		return zero, ErrRecoveryRequired
	}

	archive, ok := s.Releases[i.ManifestSHA256]
	if !ok || !archive.independent(nonPublishers) {
		return zero, ErrRecoveryRequired
	}
	m, c, err := release.VerifyWithCompat(ctx, archive.Manifest, archive.Signature, archive.Archive, archive.Key,
		release.Expectation{Version: i.Version, OS: "linux", Arch: "amd64"})
	if err != nil || (c != nil && c.Record.PreflightDigestVersion != 2) {
		return zero, ErrRecoveryRequired
	}
	manifest, err := release.Canonical(m)
	if err != nil || hash(manifest) != i.ManifestSHA256 {
		return zero, ErrRecoveryRequired
	}
	// Without a signed rollback floor the source can read its own
	// installation. Do not infer support for any earlier version.
	floor := m.Version
	if c != nil {
		floor = c.Record.NodeRollbackFloor
	}
	size := installedUpgradeAgentSize(p)
	for _, entry := range m.Files {
		if entry.Path == "bin/node-agent" && entry.Mode == 0755 && size > 0 && entry.Size == size && entry.SHA256 == p.Agent.SHA256 {
			return upgradeHistoryPins{release: m.Version, manifestSHA256: i.ManifestSHA256, dataFloor: floor, securityFloor: c.Epoch(), plan: p.Digest,
				sourceWithoutCompat: c == nil, sourceHelperStartWritesState: c != nil && c.Record.HelperStartWritesState,
				retainedAgents: []string{p.Agent.SHA256}, installedPreflightSHA256: installedPreflightSHA256, nonPublishers: nonPublishers}, nil
		}
	}
	return zero, ErrRecoveryRequired
}

func (a upgradeReleaseArchive) independent(nonPublishers map[string]bool) bool {
	return nonPublishers != nil && len(a.Key) == ed25519.PublicKeySize && !nonPublishers[base64.RawURLEncoding.EncodeToString(a.Key)]
}

// The installed snapshot must identify exactly one agent matching the plan.
func installedUpgradeAgentSize(p Plan) int64 {
	var size int64
	for _, a := range p.Snapshot.Artifacts {
		if a.Kind == p.Agent.Kind {
			if size != 0 || a.SHA256 != p.Agent.SHA256 || a.Path != p.Agent.Path || a.SizeBytes <= 0 {
				return 0
			}
			size = a.SizeBytes
		}
	}
	return size
}
