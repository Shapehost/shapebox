package serviceinstall

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/release"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// A distinct signing domain, never an executiongrant scope. The CP signs the
// canonical JSON payload. The plan and the journal pin the entire envelope.
const upgradeAuthorizationDomain = upgradegrant.Domain

var (
	errUpgradeAuthority = errors.New("invalid or expired node upgrade authorization")
	errUpgradeReplay    = errors.New("node upgrade authorization already used")
	errUpgradeTarget    = errors.New("incompatible node upgrade target")
	errUpgradeHost      = errors.New("node upgrade host or generation changed")
	errUpgradeRollback  = errors.New("node upgrade violates rollback policy")
	upgradeID           = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

type upgradeAuthorization = upgradegrant.Envelope
type upgradeAuthorizationPayload = upgradegrant.Payload

// upgradePlanBinding is the projection of the reviewed class (ii) plan used
// before intent. It is not a new service-install plan or an on-disk format.
type upgradePlanBinding struct {
	AuthorizationSHA256, ManifestSHA256      string
	FromPlanSHA256, FromReceiptSHA256        string
	GenerationSHA256, TargetAgentSHA256      string
	TargetAgentSize                          int64
	AcknowledgeDowngrade, AcknowledgeStopped bool
	// Omit the new field to preserve the canonical bytes of older plans.
	AcknowledgeNoAutomaticRollback bool `json:",omitempty"`
}

// upgradeConsumption maps each consumed envelope digest to its signed ID.
// A reissued envelope may differ in bytes but still name the same grant.
type upgradeConsumption map[string]string

// All evidence is independent of the plan. Manifest and Compat must be the
// paired outputs of release.VerifyWithCompat against the pinned release key.
// The chain reader supplies the head, maximum data floor of helpers run,
// effective security floor (chain and file), and every consumed authorization.
// A missing or interrupted history must never appear as an empty history.
type upgradePlanEvidence struct {
	Manifest                                       release.Manifest
	Compat                                         *release.CompatRecord
	Installed                                      Plan
	Host                                           installer.Snapshot
	Generation                                     hostruntime.HostGeneration
	NodeID                                         string
	RuntimeTrust                                   []byte
	CertificateExpires                             time.Time
	HeadReceiptSHA256, InstalledRelease, DataFloor string
	SecurityFloor                                  *int
	Consumed                                       upgradeConsumption
	Interrupted                                    bool
}

// validateUpgradePlanAuthority only gates a new attempt. Even a matching
// interrupted intent must go through recovery, never a second apply.
func validateUpgradePlanAuthority(b upgradePlanBinding, raw []byte, e upgradePlanEvidence, now time.Time) error {
	if e.Interrupted || e.Consumed == nil || !validHash(e.HeadReceiptSHA256) || e.HeadReceiptSHA256 != b.FromReceiptSHA256 {
		return ErrRecoveryRequired
	}
	if _, used := e.Consumed[b.AuthorizationSHA256]; used {
		return errUpgradeReplay
	}
	if e.Installed.Config.Runtime == nil || e.Installed.RuntimeTrust == nil ||
		ValidatePlan(e.Installed) != nil || e.Installed.Digest != b.FromPlanSHA256 ||
		len(e.RuntimeTrust) > maxJSON || hash(e.RuntimeTrust) != e.Installed.RuntimeTrust.SHA256 {
		return errUpgradeAuthority
	}
	a, err := verifyUpgradeAuthorization(raw, e.RuntimeTrust, e.NodeID, now)
	if err != nil || b.AuthorizationSHA256 != hash(raw) || a.ManifestSHA256 != b.ManifestSHA256 ||
		a.GenerationSHA256 != b.GenerationSHA256 || (a.StoppedMachines > 0) != b.AcknowledgeStopped {
		return errUpgradeAuthority
	}

	seen := make(map[string]bool, len(e.Consumed))
	for digest, id := range e.Consumed {
		if !validHash(digest) || !upgradeID.MatchString(id) || seen[id] {
			return ErrRecoveryRequired
		}
		seen[id] = true
	}
	if seen[a.ID] {
		return errUpgradeReplay
	}

	g := e.Generation
	if e.Host.Architecture != e.Manifest.Arch || g.SHA256() != b.GenerationSHA256 {
		return errUpgradeHost
	}
	if err := checkUpgradeHost(e.Installed, e.Host, g, e.CertificateExpires, now); err != nil {
		return err
	}
	// The initial class (ii) subset changes only the shared executable.
	want := *g.Artifacts
	want.Helper = b.TargetAgentSHA256
	if want.Helper == g.HelperSHA256 || want != a.Artifacts {
		return errUpgradeTarget
	}
	return checkUpgradeRelease(b, a, e)
}

// The authenticated installation and the independent observation must
// describe the same running helper. This check grants no authority.
func checkUpgradeHost(installed Plan, host installer.Snapshot, g hostruntime.HostGeneration, certificateExpires, now time.Time) error {
	if installed.Config.Runtime == nil || !sameHost(installed, host) || host.Architecture != g.Architecture ||
		host.ObservedAt.IsZero() || host.ObservedAt.Before(installed.CreatedAt) || host.ObservedAt.After(now) ||
		validateObservedHostMemory(installed, host.MemoryTotalBytes) != nil ||
		!upgradeArtifactsMatch(installed.Snapshot.Artifacts, host.Artifacts) ||
		!g.ValidQualificationGeneration() || g.CgroupDevice == 0 || g.CgroupInode == 0 || g.MachineIDHash != host.MachineIDHash ||
		g.BootID != host.BootID || g.HelperSHA256 != installed.Agent.SHA256 ||
		certificateExpires.Before(now.Add(30*time.Minute)) {
		return errUpgradeHost
	}
	// An independently valid generation can still describe a different
	// deployment. Check the observed node while it is running, before intent.
	cfg := installed.Config
	if cfg.ResourceEnvelope != (g.ResourceEnvelope != nil) {
		return errUpgradeHost
	}
	if env := g.ResourceEnvelope; env != nil {
		if cfg.ResourcePolicy == nil || env.Policy != *cfg.ResourcePolicy || env.HostTotalBytes != host.MemoryTotalBytes ||
			env.Fleet != cfg.Runtime.Capacity || !reflect.DeepEqual(env.QualificationReserve, cfg.Runtime.QualificationReserve) {
			return errUpgradeHost
		}
	}
	return nil
}

// The DATA identity check allows a reboot. The installer observation
// must still cover the same binary and pinned inputs, in any order.
func upgradeArtifactsMatch(installed, observed []installer.ArtifactObservation) bool {
	if len(installed) == 0 || len(installed) != len(observed) {
		return false
	}
	remaining := make(map[installer.ArtifactObservation]bool, len(installed))
	for _, a := range installed {
		remaining[a] = true
	}
	for _, a := range observed {
		if !remaining[a] {
			return false
		}
		delete(remaining, a)
	}
	return true
}

func verifyUpgradeAuthorization(raw, trust []byte, node string, now time.Time) (upgradeAuthorizationPayload, error) {
	var zero upgradeAuthorizationPayload
	var envelope upgradeAuthorization
	var keys runtimeTrustDocument
	if len(raw) == 0 || len(raw) > maxJSON || decode(raw, &envelope) != nil ||
		len(trust) > maxJSON || validateRuntimeTrust(trust) != nil || decode(trust, &keys) != nil || keys.NodeID != node {
		return zero, errUpgradeAuthority
	}
	// Alternate encodings of one signature must not acquire new replay IDs.
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, errUpgradeAuthority
	}
	a := envelope.Payload
	sig, err := base64.RawURLEncoding.DecodeString(envelope.Signature)
	if err != nil || base64.RawURLEncoding.EncodeToString(sig) != envelope.Signature ||
		a.KeyID != executiongrant.KeyIDFor(keys.PublicKey) {
		return zero, errUpgradeAuthority
	}
	key, _ := base64.RawURLEncoding.DecodeString(keys.PublicKey) // validated above, active only
	payload, err := json.Marshal(a)
	if err != nil || !ed25519.Verify(key, append([]byte(upgradeAuthorizationDomain), payload...), sig) {
		return zero, errUpgradeAuthority
	}
	// Match the issuer's integer ValiditySeconds and PostgreSQL timestamptz
	// precision even for a historical grant the node never consumed.
	lifetime := a.ExpiresAt.Sub(a.IssuedAt)
	if a.Version != 1 || !upgradeID.MatchString(a.ID) || !upgradeID.MatchString(a.PolicyID) ||
		a.Class != "ii" || a.NodeID != node || !upgradeID.MatchString(node) ||
		a.MaintenanceMode != "cordoned" || !a.UpgradeAllowed || a.StoppedMachines < 0 || a.StoppedMachines > machines.MaxMaintenancePlanMachines ||
		a.CPSchemaVersion < 1 || a.CPSchemaVersion > 9999 || !a.Artifacts.Valid() ||
		a.IssuedAt.IsZero() || a.IssuedAt.Year() < 1 || a.IssuedAt.Location() != time.UTC || a.ExpiresAt.Location() != time.UTC ||
		a.IssuedAt.Nanosecond()%1000 != 0 || a.ExpiresAt.Nanosecond()%1000 != 0 ||
		lifetime < time.Second || lifetime > 30*time.Minute || lifetime%time.Second != 0 ||
		now.IsZero() || a.IssuedAt.After(now.Add(5*time.Minute)) || !now.Before(a.ExpiresAt) {
		return zero, errUpgradeAuthority
	}
	return a, nil
}

func checkUpgradeRelease(b upgradePlanBinding, a upgradeAuthorizationPayload, e upgradePlanEvidence) error {
	m := e.Manifest
	manifest, err := release.Canonical(m)
	if err != nil || hash(manifest) != b.ManifestSHA256 || e.Compat == nil {
		return errUpgradeTarget
	}
	c := e.Compat.Record
	compat, err := release.CanonicalCompat(c)
	if err != nil || hash(compat) != e.Compat.SHA256 || c.Release != m.Version || c.SourceCommit != m.SourceCommit ||
		c.CPMinSchemaVersion > a.CPSchemaVersion || c.PreflightDigestVersion != 2 {
		return errUpgradeTarget
	}
	var agentOK, compatOK bool
	for _, f := range m.Files {
		switch f.Path {
		case "bin/node-agent":
			agentOK = f.Mode == 0755 && f.Size > 0 && f.Size == b.TargetAgentSize && f.SHA256 == b.TargetAgentSHA256
		case release.CompatPath:
			compatOK = f.Mode == 0644 && f.Size == int64(len(compat)) && f.SHA256 == e.Compat.SHA256
		}
	}
	// N-1 is the actual predecessor named by the issuer, never inferred
	// by subtracting one from a version component.
	if !agentOK || !compatOK || (m.Version != a.CPRelease && m.Version != a.PreviousRelease) {
		return errUpgradeTarget
	}
	if a.PreviousRelease != "" {
		if order, err := release.CompareVersions(a.PreviousRelease, a.CPRelease); err != nil || order >= 0 {
			return errUpgradeTarget
		}
	}
	relative, err := release.CompareVersions(m.Version, e.InstalledRelease)
	if err != nil || relative == 0 || (relative < 0) != b.AcknowledgeDowngrade {
		return errUpgradeRollback
	}
	if order, err := release.CompareVersions(m.Version, e.DataFloor); err != nil || order < 0 ||
		e.SecurityFloor == nil || *e.SecurityFloor < 0 || *e.SecurityFloor > release.MaxSecurityEpoch {
		return errUpgradeRollback
	}
	if c.Epoch() < *e.SecurityFloor {
		return &release.SecurityFloorError{Epoch: c.Epoch(), Floor: *e.SecurityFloor}
	}
	// Historical state writers can lack the new acknowledgement. A new
	// projection requires it, and it can never waive either rollback floor.
	if b.AcknowledgeNoAutomaticRollback {
		ok, err := satisfiesRollbackFloors(e, 7)
		if !c.HelperStartWritesState || err != nil || !ok {
			return errUpgradeRollback
		}
	}
	return nil
}
