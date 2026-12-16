package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

// Read-only view of an installation for the CKP-02 teardown planner
// (docs/design/failed-installation-teardown.md §3.2, slice T1). Nothing here
// writes, starts or reads a secret: the planner derives the path set and the
// expected bytes from the reviewed plan, and checks the journal with the
// same validators replay uses.

// Fixed installation paths (plan constants, design §3.5).
const (
	TeardownConfigRoot  = configRoot
	TeardownReleaseRoot = releaseRoot
	TeardownUnitDir     = "/etc/systemd/system"
	TeardownWantsDir    = "/etc/systemd/system/multi-user.target.wants"
	TeardownMountTarget = "/var/lib/shapebox-node"
	TeardownRuntimeDir  = "/run/shapebox-helper"
	NodeUnitName        = nodeUnitName
	HelperUnitName      = helperUnitName
	NetworkUnitName     = networkUnitName
)

// TeardownReinstallPaths are the paths whose presence makes a fresh Apply of
// p refuse or replay instead of installing: the install journal (Apply
// replays it, and replay refuses another plan's digest with
// ErrRecoveryRequired), every existing installation path, and with managed
// forwarding the network unit and journal. A completed teardown must leave
// none of them, so the host is installable again (R8 drill finding P4).
// The workspace is not one of them: Apply re-runs the drain verifier on it
// (upgradePreflight) and installs over a drained, retained workspace.
func TeardownReinstallPaths(p Plan) []string {
	out := []string{filepath.Join(p.Config.Installer.DataDir, "service-install")}
	out = append(out, existingInstallationPaths(p)...)
	if p.Forwarding != nil {
		out = append(out, unitPath(networkUnitName), filepath.Join(p.Config.Installer.DataDir, "service-network"))
	}
	return out
}

// TeardownDirectory is one directory Apply creates after its intent.
type TeardownDirectory struct {
	Path string
	Mode uint32
	UID  uint32
	GID  uint32
}

// TeardownFile is one file Apply writes. SHA256 is the expected content hash
// when the plan alone fixes it. Derived files (node.json, preflight.json)
// need their pinned sources (DeriveTeardownFile). Secret files have no hash
// anywhere: Apply reads them at apply time and records them with noHash.
type TeardownFile struct {
	Path    string
	Mode    uint32
	SHA256  string
	Secret  bool
	Derived bool
}

// TeardownLayout is the complete path set a plan's Apply would create.
type TeardownLayout struct {
	DataDir        string
	Journal        string
	State          string
	NetworkJournal string
	Directories    []TeardownDirectory
	Files          []TeardownFile
	Units          []string
	EnableLinks    bool
}

// TeardownLayoutOf derives the installation path set from a validated plan.
func TeardownLayoutOf(p Plan) TeardownLayout {
	data := p.Config.Installer.DataDir
	l := TeardownLayout{DataDir: data, Journal: filepath.Join(data, "service-install"), State: filepath.Join(data, "service-agent"), Units: installationUnits(p), EnableLinks: p.Config.Installer.EnableService}
	if p.Forwarding != nil {
		l.NetworkJournal = filepath.Join(data, "service-network")
	}
	for _, d := range installDirectories(p) {
		dir := TeardownDirectory{Path: d.path, Mode: uint32(d.mode)}
		if d.path == l.State {
			dir.UID, dir.GID = UID, GID
		}
		l.Directories = append(l.Directories, dir)
	}
	for path := range expectedInstalledFiles(p) {
		mode, sum := expectedFile(p, path)
		f := TeardownFile{Path: path, Mode: mode, SHA256: sum}
		switch path {
		case configRoot + "/ticket", configRoot + "/publication-credentials.json":
			f.Secret = true
		case configRoot + "/node.json", configRoot + "/preflight.json":
			f.Derived = true
		}
		l.Files = append(l.Files, f)
	}
	sort.Slice(l.Files, func(i, j int) bool { return l.Files[i].Path < l.Files[j].Path })
	return l
}

// expectedFile is the mode and plan-fixed hash of one installed file. It
// mirrors validateFileRecord; TestTeardownLayoutAgreesWithReplay pins that.
func expectedFile(p Plan, path string) (uint32, string) {
	switch path {
	case releaseRoot + "/releases/" + p.Agent.SHA256 + "/node-agent":
		return 0555, p.Agent.SHA256
	case unitPath(nodeUnitName):
		return 0644, hash([]byte(p.NodeUnit))
	case unitPath(helperUnitName):
		return 0644, hash([]byte(p.HelperUnit))
	case unitPath(networkUnitName):
		if p.Forwarding != nil {
			return 0644, hash([]byte(p.Forwarding.Unit))
		}
	case networkConfigPath:
		if p.Forwarding != nil {
			b, _ := json.Marshal(networkConfig{1, p.Config.Installer.DataDir, p.Digest})
			return 0600, hash(b)
		}
	case publicationCAPath:
		if p.Publication != nil && p.Publication.CA != nil {
			return 0600, p.Publication.CA.SHA256
		}
	case configRoot + "/publication-backend.json":
		if p.Publication != nil {
			return 0600, hash(generatedPublicationBackend(p.Publication))
		}
	case configRoot + "/runtime-trust.json":
		if p.RuntimeTrust != nil {
			return 0600, p.RuntimeTrust.SHA256
		}
	case configRoot + "/server-ca.pem":
		return 0600, p.ServerCA.SHA256
	case configRoot + "/node-ca.pem":
		return 0600, p.NodeCA.SHA256
	case configRoot + "/smoke-profile.json":
		if p.SmokeProfile != nil {
			return 0600, p.SmokeProfile.SHA256
		}
	case configRoot + "/helper.json":
		return 0600, hash(helperConfigBytes(p))
	}
	return 0600, ""
}

// DeriveTeardownFile re-derives node.json or preflight.json from the bytes of
// its pinned source, as Apply does. The caller reads the source with its own
// safe opener; a source whose hash differs from the pin is refused here.
func DeriveTeardownFile(p Plan, path string, source []byte) ([]byte, error) {
	switch path {
	case configRoot + "/preflight.json":
		if hash(source) != p.HelperPreflight.SHA256 {
			return nil, errors.New("source pin changed")
		}
		var preflight installer.Config
		if e := decode(source, &preflight); e != nil {
			return nil, e
		}
		return installedPreflight(p, preflight)
	case configRoot + "/node.json":
		if hash(source) != p.NodeConfig.SHA256 {
			return nil, errors.New("source pin changed")
		}
		var nc nodeclient.Config
		if e := decode(source, &nc); e != nil {
			return nil, e
		}
		if e := nc.Validate(); e != nil {
			return nil, e
		}
		return installedNodeConfig(p, nc), nil
	}
	return nil, errors.New("not a derived installation file")
}

// TeardownSourcePin is the pinned operator source of a derived file.
func TeardownSourcePin(p Plan, path string) (Pin, bool) {
	switch path {
	case configRoot + "/preflight.json":
		return p.HelperPreflight, true
	case configRoot + "/node.json":
		return p.NodeConfig, true
	}
	return Pin{}, false
}

// InstallRecord is one complete.json file record.
type InstallRecord = record

// InstallCompletion is the decoded complete.json.
type InstallCompletion = completion

// DecodeInstallIntent strictly decodes intent.json and binds it to p. It
// accepts exactly the bytes Apply writes for p.
func DecodeInstallIntent(p Plan, b []byte) error {
	var intent struct {
		Version    int    `json:"version"`
		PlanDigest string `json:"plan_sha256"`
		UID        uint32 `json:"uid"`
		GID        uint32 `json:"gid"`
	}
	if len(b) > maxJSON || decode(b, &intent) != nil || intent.Version != 1 || intent.UID != UID || intent.GID != GID || !validHash(intent.PlanDigest) {
		return ErrRecoveryRequired
	}
	// Match the fixed writer before classifying a foreign plan. JSON
	// decoding alone accepts duplicate fields and case aliases.
	if !bytes.Equal(b, installIntentBytes(Plan{Digest: intent.PlanDigest})) {
		return ErrRecoveryRequired
	}
	if intent.PlanDigest != p.Digest {
		return ErrTeardownPlanMismatch
	}
	return nil
}

// ErrTeardownPlanMismatch: the journal names another plan digest.
var ErrTeardownPlanMismatch = errors.New("install journal names another plan")

// DecodeInstallCompletion strictly decodes complete.json and applies the
// structural checks replay applies before it touches any file: version,
// digest, state path, the exact file set and each record's mode and hash
// shape (validateFileRecord). Live identities are the caller's to compare.
func DecodeInstallCompletion(p Plan, b []byte) (InstallCompletion, error) {
	var done completion
	if decode(b, &done) != nil || done.Version != 1 {
		return done, ErrRecoveryRequired
	}
	if done.PlanDigest != p.Digest {
		return done, ErrTeardownPlanMismatch
	}
	if done.State.Path != filepath.Join(p.Config.Installer.DataDir, "service-agent") || done.State.Mode != 0700 || done.State.UID != UID || done.State.GID != GID {
		return done, ErrRecoveryRequired
	}
	if done.MountTarget.Path != "/var/lib/shapebox-node" || done.MountTarget.UID != 0 || done.MountTarget.GID != 0 || done.MountTarget.Mode != 0700 {
		return done, ErrRecoveryRequired
	}
	expected := expectedInstalledFiles(p)
	if len(done.Files) != len(expected) {
		return done, ErrRecoveryRequired
	}
	for _, f := range done.Files {
		if !expected[f.Path] {
			return done, ErrRecoveryRequired
		}
		delete(expected, f.Path)
		if validateFileRecord(p, f) != nil {
			return done, ErrRecoveryRequired
		}
	}
	return done, nil
}

// SealPlan recomputes the derived fields of p (unit bytes, action list and
// digest). It grants nothing: ValidatePlan still checks the result.
func SealPlan(p Plan) Plan {
	if p.Forwarding != nil {
		p.Forwarding.Unit = networkUnit(p)
	}
	p.NodeUnit, p.HelperUnit = renderUnits(p)
	p.ProposedActions = actions(p)
	p.Digest = planHash(p)
	return p
}

// InspectUnit is the installer's bounded read-only systemctl show.
func InspectUnit(ctx context.Context, unit string) (ServiceState, error) {
	return inspect(ctx, unit)
}

// TeardownSystemctl is the CKP-02 T3 teardown's only systemd mutation: stop,
// reset-failed or daemon-reload, for the three installation units only. It
// never enables, starts, disables or masks a unit (disabling is the archive
// of the enablement link, a rename).
func TeardownSystemctl(ctx context.Context, action string, units ...string) error {
	switch action {
	case "daemon-reload":
		if len(units) != 0 {
			return errors.New("daemon-reload takes no unit")
		}
	case "stop", "reset-failed":
		if len(units) != 1 {
			return errors.New("one unit required")
		}
	default:
		return errors.New("unsupported teardown service action")
	}
	for _, u := range units {
		if u != nodeUnitName && u != helperUnitName && u != networkUnitName {
			return errors.New("unsupported service")
		}
	}
	_, e := command(ctx, "/usr/bin/systemctl", append([]string{action}, units...)...)
	return e
}

// TeardownNetworkConfigPath is the installed forwarding configuration the
// product rollback (RecoverIPv4Forwarding) takes.
const TeardownNetworkConfigPath = networkConfigPath

// LockInstallData takes the installer's exclusive lock on DATA (non-blocking).
func LockInstallData(dataDir string) (*os.File, error) { return lockData(dataDir) }

// VerifyRuntimeWorkspaceDrained is the installer's read-only drain verifier
// (upgrade preflight) on the workspace of a decoded helper profile. A missing
// workspace holds nothing.
func VerifyRuntimeWorkspaceDrained(ctx context.Context, profile hostruntime.Profile) error {
	return runtimeUpgradePreflight(ctx, profile.Workspace)
}

// ParsePlan strictly decodes and validates plan bytes the caller read with
// its own protected opener (the teardown planner binds their SHA-256).
func ParsePlan(b []byte) (Plan, error) {
	var p Plan
	if len(b) > maxJSON {
		return p, errors.New("plan exceeds protected file bound")
	}
	if e := decode(b, &p); e != nil {
		return p, e
	}
	return p, ValidatePlan(p)
}

// InstalledFileBytes returns the bytes Apply writes for a file the plan alone
// fixes (units, helper.json, network.json, publication-backend.json). Pinned
// inputs, derived files and secrets are not returned.
func InstalledFileBytes(p Plan, path string) ([]byte, bool) {
	switch {
	case path == unitPath(nodeUnitName):
		return []byte(p.NodeUnit), true
	case path == unitPath(helperUnitName):
		return []byte(p.HelperUnit), true
	case path == configRoot+"/helper.json":
		return helperConfigBytes(p), true
	case path == unitPath(networkUnitName) && p.Forwarding != nil:
		return []byte(p.Forwarding.Unit), true
	case path == networkConfigPath && p.Forwarding != nil:
		b, _ := json.Marshal(networkConfig{1, p.Config.Installer.DataDir, p.Digest})
		return b, true
	case path == configRoot+"/publication-backend.json" && p.Publication != nil:
		return generatedPublicationBackend(p.Publication), true
	}
	return nil, false
}
