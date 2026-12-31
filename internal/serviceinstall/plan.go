// Package serviceinstall provisions only the split inventory/helper services.
// Interrupted applies require explicit reconciliation; this is not a general installer.
package serviceinstall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	protected "github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

const UID uint32 = 61002
const GID uint32 = 61002
const configRoot = "/etc/shapebox-services"
const releaseRoot = "/opt/shapebox-services"
const nodeUnitName = "shapebox-node.service"
const helperUnitName = "shapebox-helper.service"
const maxJSON = 16384

var ErrRecoveryRequired = errors.New("split service installation requires explicit recovery")

type RuntimeConfig struct {
	TrustFile            string                            `json:"trust_file"`
	Capacity             hostruntime.FleetLimits           `json:"capacity"`
	QualificationReserve *hostruntime.QualificationReserve `json:"qualification_reserve,omitempty"`
}
type Config struct {
	RebootRecovery        *RebootRecoveryConfig  `json:"reboot_recovery,omitempty"`
	ResourceEnvelope      bool                   `json:"resource_envelope,omitempty"`
	Publication           *PublicationConfig     `json:"publication,omitempty"`
	Runtime               *RuntimeConfig         `json:"runtime,omitempty"`
	ResourcePolicy        *resourcepolicy.Policy `json:"resource_policy,omitempty"`
	ManagedIPv4Forwarding bool                   `json:"managed_ipv4_forwarding,omitempty"`
	Installer             installer.Config       `json:"installer"`
	HelperPreflightFile   string                 `json:"helper_preflight_file"`
	SmokeProfileFile      string                 `json:"smoke_profile_file,omitempty"`
	// ResumeRetirementPolicy is written verbatim into helper.json. Absent
	// (nil) keeps plan, helper.json and receipt bytes of earlier installs.
	ResumeRetirementPolicy *hostruntime.CheckpointResumeRetirementPolicy `json:"resume_retirement_policy,omitempty"`
	// HelperMemoryLimit (INS-04) opts in to an enforced helper unit
	// MemoryMax of helper reserve + runtime budget, read back on replay with
	// the OOMPolicy=continue every helper unit now carries (INS-37). Absent
	// (false) adds no MemoryMax and no plan field.
	HelperMemoryLimit bool `json:"helper_memory_limit,omitempty"`
}
type Pin struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type Plan struct {
	RebootRecovery         *RebootRecoveryPlan `json:"reboot_recovery,omitempty"`
	Publication            *PublicationPlan    `json:"publication,omitempty"`
	RuntimeTrust           *Pin                `json:"runtime_trust,omitempty"`
	Forwarding             *ForwardingPlan     `json:"forwarding,omitempty"`
	AutomaticQualification bool                `json:"automatic_qualification,omitempty"`
	Version                int                 `json:"version"`
	CreatedAt              time.Time           `json:"created_at"`
	Config                 Config              `json:"config"`
	Snapshot               installer.Snapshot  `json:"snapshot"`
	Agent                  installer.Artifact  `json:"agent"`
	NodeConfig             Pin                 `json:"node_config"`
	ServerCA               Pin                 `json:"server_ca"`
	NodeCA                 Pin                 `json:"node_ca"`
	HelperPreflight        Pin                 `json:"helper_preflight"`
	SmokeProfile           *Pin                `json:"smoke_profile,omitempty"`
	Account                Account             `json:"account"`
	NodeUnit               string              `json:"node_unit"`
	HelperUnit             string              `json:"helper_unit"`
	ProposedActions        []string            `json:"proposed_actions"`
	Digest                 string              `json:"plan_sha256"`
}

func hash(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func decode(b []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e := d.Decode(out); e != nil {
		return e
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
func LoadConfig(path string) (Config, error) {
	var c Config
	if e := rootPath(path, false); e != nil {
		return c, e
	}
	b, e := protected.ReadSecret(path)
	if e != nil {
		return c, e
	}
	if e = decode(b, &c); e != nil {
		return c, e
	}
	return c, nil
}
func pinPrivate(path string) (Pin, error) {
	if e := rootPath(path, false); e != nil {
		return Pin{}, e
	}
	b, e := protected.ReadSecret(path)
	if e != nil {
		return Pin{}, e
	}
	return Pin{path, hash(b)}, nil
}

// Validate the artifacts once. Recheck the protected profile after the disk
// reads so the plan cannot pin different bytes from the policy checks.
func planSmokeProfile(ctx context.Context, c Config, automatic bool, cpus int64,
	load func(context.Context, string) (hostruntime.Profile, string, error),
	pin func(string) (Pin, error)) (*Pin, error) {
	path := c.SmokeProfileFile
	if path == "" {
		if automatic {
			return nil, errors.New("automatic qualification requires restricted smoke profile")
		}
		return nil, nil
	}
	profile, digest, err := load(ctx, path)
	if err != nil {
		return nil, err
	}
	if profile.CgroupRoot != hostruntime.DelegatedCgroupRoot {
		return nil, errors.New("new runtime installation requires delegated cgroup profile")
	}
	if automatic && !profile.RestrictedNetwork {
		return nil, errors.New("automatic qualification requires restricted network")
	}
	// Check new plans against the same profile bytes the helper will use.
	// Historical plan inspection must remain independent of live source files.
	if r := c.Runtime; automatic && r != nil && r.QualificationReserve != nil {
		if err := profile.ValidateQualificationReserve(r.Capacity, *r.QualificationReserve, cpus); err != nil {
			return nil, err
		}
	}
	current, err := pin(path)
	if err != nil {
		return nil, err
	}
	if current.SHA256 != digest {
		return nil, errors.New("smoke profile changed during validation")
	}
	return &current, nil
}

func BuildPlan(ctx context.Context, c Config, s installer.Snapshot) (Plan, error) {
	var p Plan
	base, e := installer.PinNodeInputs(ctx, c.Installer, s)
	if e != nil {
		return p, e
	}
	c.Installer = base.Config
	account, e := verifyAccount(ctx)
	if e != nil {
		return p, e
	}
	if e = rootPath(c.Installer.DataDir, true); e != nil {
		return p, e
	}
	dataInfo, e := os.Stat(c.Installer.DataDir)
	if e != nil || dataInfo.Mode().Perm() != 0700 {
		return p, errors.New("DATA must retain root0700 boundary")
	}
	if _, e = installer.LoadConfig(c.HelperPreflightFile); e != nil {
		return p, e
	}
	preflight, e := pinPrivate(c.HelperPreflightFile)
	if e != nil {
		return p, e
	}
	p = Plan{Version: 1, CreatedAt: time.Now().UTC(), Config: c, Snapshot: s, Agent: base.Agent, NodeConfig: Pin{base.NodeConfigSource, base.NodeConfigSHA256}, ServerCA: Pin{base.ServerCA.Path, base.ServerCA.SHA256}, NodeCA: Pin{base.NodeCA.Path, base.NodeCA.SHA256}, HelperPreflight: preflight, Account: account}
	nc, e := nodeclient.LoadConfig(p.NodeConfig.Path)
	if e != nil {
		return p, e
	}
	p.AutomaticQualification = nc.AutoQualification
	p.SmokeProfile, e = planSmokeProfile(ctx, c, nc.AutoQualification, int64(runtime.NumCPU()), hostruntime.LoadProfileWithDigest, pinPrivate)
	if e != nil {
		return p, e
	}
	if c.Runtime != nil {
		pin, err := pinPrivate(c.Runtime.TrustFile)
		if err != nil {
			return p, err
		}
		p.RuntimeTrust = &pin
		if _, err = readRuntimeTrust(pin); err != nil {
			return p, err
		}
	}
	p.RebootRecovery, e = buildRebootRecoveryPlan(c.RebootRecovery)
	if e != nil {
		return p, e
	}
	// The registry carries the reboot fence. Until the ext4 UUID ioctl is
	// qualified on the supported kernel, require the pinned XFS DATA disk.
	if r := p.RebootRecovery; r != nil && (r.State.FilesystemUUID == "" || r.State.FilesystemUUID != s.FilesystemUUID || r.State.Device != s.DataDevice || r.State.BootID != s.BootID) {
		return p, errors.New("pre-provision recovery state on the XFS data filesystem")
	}
	if err := validateRuntimeTrustNode(p, nc); err != nil {
		return p, err
	}
	if err := validateRuntimeNode(p, nc); err != nil {
		return p, err
	}
	if c.Publication != nil {
		p.Publication, e = buildPublicationPlan(*c.Publication)
		if e != nil {
			return p, e
		}
	}
	if e = validatePublicationNode(p, nc); e != nil {
		return p, e
	}
	if c.ManagedIPv4Forwarding {
		io, err := newForwardingIO()
		if err != nil {
			return p, err
		}
		before, err := io.Observe(ctx)
		if err != nil {
			return p, err
		}
		p.Forwarding = &ForwardingPlan{Before: before, Unit: networkUnit(p)}
	}
	if e = validateHostMemory(p); e != nil {
		return p, e
	}
	// Refuse at plan time too, so an operator learns of a stranded-checkpoint
	// risk before scheduling the change; apply re-checks immediately before
	// any side effect.
	if e = upgradePreflight(ctx, p); e != nil {
		return p, e
	}
	p.NodeUnit, p.HelperUnit = renderUnits(p)
	p.ProposedActions = actions(p)
	p.Digest = planHash(p)
	return p, ValidatePlan(p)
}
func planHash(p Plan) string { p.Digest = ""; b, _ := json.Marshal(p); return hash(b) }
func validHash(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func safePathText(s string) bool {
	if !filepath.IsAbs(s) || filepath.Clean(s) != s || s == "/" {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '/' || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}
func ValidatePlan(p Plan) error {
	if e := validateRebootRecoveryPlan(p); e != nil {
		return e
	}
	if p.Config.ResourceEnvelope && (p.Config.ResourcePolicy == nil || p.Config.Runtime == nil) {
		return errors.New("resource envelope requires explicit policy and runtime")
	}
	if p.Config.HelperMemoryLimit && !p.Config.ResourceEnvelope {
		return errors.New("helper memory limit requires the resource envelope")
	}
	if e := validatePublicationPlan(p); e != nil {
		return e
	}
	if err := validateRuntimePlan(p); err != nil {
		return err
	}
	if err := validateRetirementPolicy(p); err != nil {
		return err
	}
	if p.Config.ResourcePolicy != nil {
		if err := validateMemoryBudget(p, p.Snapshot.MemoryTotalBytes); err != nil {
			return err
		}
	}
	if p.Config.ManagedIPv4Forwarding != (p.Forwarding != nil) {
		return errors.New("forwarding plan mismatch")
	}
	if p.Forwarding != nil && (p.Forwarding.Unit != networkUnit(p) || !validForwardingSnapshot(p.Forwarding.Before)) {
		return errors.New("invalid forwarding plan")
	}

	if p.AutomaticQualification && p.SmokeProfile == nil {
		return errors.New("automatic qualification needs a pinned smoke profile")
	}
	if p.Version != 1 || p.CreatedAt.IsZero() || p.Snapshot.Status != "PreflightPassed" || !safePathText(p.Config.Installer.DataDir) {
		return errors.New("invalid split service plan")
	}
	if _, e := installer.BuildPlan(p.Config.Installer, p.Snapshot); e != nil {
		return e
	}
	if p.Account != requiredAccount {
		return errors.New("unexpected service identity")
	}
	if p.Agent.Kind != "node-agent" || !validHash(p.Agent.SHA256) {
		return errors.New("node-agent pin required")
	}
	found := false
	for _, a := range p.Config.Installer.Artifacts {
		if a == p.Agent {
			found = true
		}
	}
	if !found {
		return errors.New("agent configuration mismatch")
	}
	if p.NodeConfig.Path != p.Config.Installer.NodeConfigFile || p.HelperPreflight.Path != p.Config.HelperPreflightFile {
		return errors.New("configuration pin mismatch")
	}
	pins := []Pin{p.NodeConfig, p.ServerCA, p.NodeCA, p.HelperPreflight}
	if p.SmokeProfile != nil {
		if p.SmokeProfile.Path != p.Config.SmokeProfileFile {
			return errors.New("smoke profile mismatch")
		}
		pins = append(pins, *p.SmokeProfile)
	} else if p.Config.SmokeProfileFile != "" {
		return errors.New("missing smoke profile pin")
	}
	for _, pin := range pins {
		if !filepath.IsAbs(pin.Path) || filepath.Clean(pin.Path) != pin.Path || !validHash(pin.SHA256) {
			return errors.New("invalid source pin")
		}
	}
	node, helper := renderUnits(p)
	if p.NodeUnit != node || p.HelperUnit != helper {
		return errors.New("unit template mismatch")
	}
	a, _ := json.Marshal(actions(p))
	b, _ := json.Marshal(p.ProposedActions)
	if !bytes.Equal(a, b) {
		return errors.New("action list mismatch")
	}
	if p.Digest != planHash(p) {
		return errors.New("plan digest mismatch")
	}
	return nil
}

// PlanFileBytes returns the exact protected file encoding, including its
// final newline. Preserve old file pins whenever the indented form fits.
func PlanFileBytes(p Plan) ([]byte, error) {
	if err := ValidatePlan(p); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err == nil && len(b) >= maxJSON {
		b, err = json.Marshal(p)
	}
	if err != nil {
		return nil, err
	}
	if len(b) >= maxJSON {
		return nil, errors.New("plan exceeds protected file bound")
	}
	return append(b, '\n'), nil
}

func WritePlan(path string, p Plan) error {
	return WritePlanAndReport(path, p, io.Discard)
}

// WritePlanAndReport writes the protected file first, then reports its exact
// bytes. A reporting error leaves the exclusive file in place for review.
func WritePlanAndReport(path string, p Plan, out io.Writer) error {
	if out == nil {
		return errors.New("missing plan output")
	}
	b, err := PlanFileBytes(p)
	if err != nil {
		return err
	}
	if err := exclusive(path, b, 0600); err != nil {
		return err
	}
	n, err := out.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

func LoadPlan(path string) (Plan, error) {
	var p Plan
	if e := rootPath(path, false); e != nil {
		return p, e
	}
	b, e := protected.ReadSecret(path)
	if e != nil {
		return p, e
	}
	if e = decode(b, &p); e != nil {
		return p, e
	}
	return p, ValidatePlan(p)
}
func exclusive(path string, b []byte, mode os.FileMode) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("absolute clean destination required")
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	if n, err := f.Write(b); err != nil || n != len(b) {
		f.Close()
		return errors.New("incomplete durable write")
	}
	// Apply the intended mode to the newly created descriptor, independent of umask.
	if e = f.Chmod(mode); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return syncDir(filepath.Dir(path))
}

// mkdirOwned never adopts an existing directory. Permissions are set on the
// newly created directory descriptor rather than a potentially replaced path.
func mkdirOwned(path string, mode os.FileMode) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("absolute clean destination required")
	}
	if e := os.Mkdir(path, 0700); e != nil {
		return e
	}
	before, e := os.Lstat(path)
	if e != nil || !before.IsDir() {
		return errors.New("new directory unavailable")
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	after, e := f.Stat()
	if e != nil || !os.SameFile(before, after) {
		return errors.New("new directory identity changed")
	}
	if e = f.Chmod(mode); e != nil {
		return e
	}
	return f.Sync()
}

func syncDir(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func actions(p Plan) []string {
	actions := []string{"Require pre-provisioned shapebox UID/GID61002 with /usr/sbin/nologin and /nonexistent home; do not create accounts.", "Write fresh-only durable intent and completion receipt under " + p.Config.Installer.DataDir + "/service-install; interrupted intent requires explicit recovery.", "Install pinned node-agent at " + releaseRoot + "/releases/" + p.Agent.SHA256 + "/node-agent.", "Store root-private node.json, ticket, server-ca.pem, node-ca.pem, helper.json and preflight.json under " + configRoot + "; optional smoke-profile.json; rewrite helper node-agent artifact to installed pin and NodeConfigFile to installed node.json; other operator artifact paths must remain available; never publish ticket contents or hashes.", "Create UID61002 private state " + p.Config.Installer.DataDir + "/service-agent and bind into node service at /var/lib/shapebox-node; retain DATA permissions; explicitly create reserved empty root0700 bind target /var/lib/shapebox-node and record its inode.", "Install and verify /etc/systemd/system/shapebox-node.service and shapebox-helper.service; reject foreign units and drop-ins.", "Reload systemd, start helper then node; boot enablement=" + fmtBool(p.Config.Installer.EnableService) + ". Service health is not enrollment or Ready proof."}
	if p.AutomaticQualification {
		actions = append(actions, "Enable automatic qualification: observe helper generation, run challenged restricted-network jailed microVMs, retain retry progress and refresh accepted evidence; this does not grant Ready.")
	}
	if p.Forwarding != nil {
		actions = append(actions, "Opt in to owned per-boot IPv4 forwarding: enable global/default/interface forwarding, preserve all.accept_redirects, reject LRO and unknown kernel fields; interrupted intent requires explicit recovery. No automatic disabling on service stop.")
	}
	if p.Config.Runtime != nil {
		actions = append(actions, "Install pinned root-private runtime trust and explicit fleet capacity; qualification reserve must match the node mode.")
	}
	if p.Config.RebootRecovery != nil {
		actions = append(actions, "Enable retirement-only recovery using the pinned pre-provisioned root:61002 mode0700 external registry and bounded protected parents; preserve all retained roots and existing journal entries. Require actual helper O_TMPFILE, direct linkat CAP_DAC_READ_SEARCH, file and directory fsync qualification; installation health alone is not recovery acceptance.")
	}
	if p.Config.ResourcePolicy != nil {
		actions = append(actions, "Enforce explicit node process MemoryMax and zero swap; verify systemd and kernel cgroup readback on fresh install and replay. This is not compressed publication readiness.")
	}
	if p.Publication != nil {
		actions = append(actions, "Install managed publication backend and root-private storage credentials through fixed systemd credentials; credential contents and hashes are omitted from plan and receipts; no in-place rotation.")
	}
	if p.Config.ResourceEnvelope {
		actions = append(actions, "Opt in to fresh helper resource-envelope observations; bind policy, host total, initialized fleet/reserve and fixed effective cgroup limits. No compressed-v2 readiness or automatic cap changes.")
	}
	if p.Config.HelperMemoryLimit {
		actions = append(actions, "Enforce helper unit MemoryMax = helper reserve + runtime budget and OOMPolicy=continue, so one guest OOM kill cannot stop the helper unit and every microVM; verify systemd and kernel cgroup readback on replay. Not natural-workload sizing.")
	}
	if r := p.Config.ResumeRetirementPolicy; r != nil {
		actions = append(actions, "Write version-2 checkpoint resume retirement policy into helper.json before the first helper start: historical_helper_sha256="+r.HistoricalHelperSHA256+", historical_helper_path="+r.HistoricalHelperPath+", empty historical provenance, contract="+r.Contract+"; read back into the completion receipt and re-verified on replay. Installation is not qualification or retirement admission.")
	}
	return actions
}
func fmtBool(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
