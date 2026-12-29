package serviceinstall

import (
	"context"
	"encoding/json"
	"errors"
	protected "github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/servicecredentials"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type ServiceState struct {
	LoadState     string `json:"load_state"`
	ActiveState   string `json:"active_state"`
	SubState      string `json:"sub_state"`
	FragmentPath  string `json:"fragment_path"`
	DropInPaths   string `json:"drop_in_paths"`
	MainPID       int    `json:"main_pid"`
	UnitFileState string `json:"unit_file_state"`
}
type Result struct {
	Status      string       `json:"status"`
	PlanDigest  string       `json:"plan_sha256"`
	JournalPath string       `json:"journal_path"`
	Node        ServiceState `json:"node"`
	Helper      ServiceState `json:"helper"`
	Replayed    bool         `json:"replayed"`
	// Read back from the installed helper.json; absent without a policy.
	ResumeRetirementPolicy *hostruntime.CheckpointResumeRetirementPolicy `json:"resume_retirement_policy,omitempty"`
}
type record struct {
	fsidentity.Stamp
	Path   string `json:"path"`
	SHA256 string `json:"sha256,omitempty"`
	Mode   uint32 `json:"mode"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
}
type completion struct {
	Version     int      `json:"version"`
	PlanDigest  string   `json:"plan_sha256"`
	Files       []record `json:"files"`
	State       record   `json:"state"`
	MountTarget record   `json:"mount_target"`
	// Policy read back from the written helper.json; omitted when unplanned
	// so receipts of installs without it are byte-for-byte unchanged.
	ResumeRetirementPolicy *hostruntime.CheckpointResumeRetirementPolicy `json:"resume_retirement_policy,omitempty"`
}

func inspect(ctx context.Context, unit string) (ServiceState, error) {
	var s ServiceState
	if unit != nodeUnitName && unit != helperUnitName && unit != networkUnitName {
		return s, errors.New("invalid service")
	}
	b, e := command(ctx, "/usr/bin/systemctl", "show", unit, "--no-pager", "--property=LoadState,ActiveState,SubState,FragmentPath,DropInPaths,MainPID,UnitFileState")
	if e != nil {
		return s, e
	}
	m := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return s, errors.New("invalid service state")
		}
		if _, ok = m[k]; ok {
			return s, errors.New("duplicate service state")
		}
		m[k] = v
	}
	for _, k := range []string{"LoadState", "ActiveState", "SubState", "FragmentPath", "DropInPaths", "MainPID", "UnitFileState"} {
		if _, ok := m[k]; !ok {
			return s, errors.New("incomplete service state")
		}
	}
	pid, e := strconv.Atoi(m["MainPID"])
	if e != nil || pid < 0 {
		return s, errors.New("invalid service pid")
	}
	return ServiceState{m["LoadState"], m["ActiveState"], m["SubState"], m["FragmentPath"], m["DropInPaths"], pid, m["UnitFileState"]}, nil
}
func unitPath(name string) string { return TeardownUnitDir + "/" + name }
func runSystemctl(ctx context.Context, action string, units ...string) error {
	if action != "daemon-reload" && action != "enable" && action != "start" {
		return errors.New("unsupported service action")
	}
	for _, u := range units {
		if u != nodeUnitName && u != helperUnitName && u != networkUnitName {
			return errors.New("unsupported service")
		}
	}
	_, e := command(ctx, "/usr/bin/systemctl", append([]string{action}, units...)...)
	return e
}
func sameHost(p Plan, s installer.Snapshot) bool {
	return s.PreflightPassed() && s.DataDir == p.Snapshot.DataDir && installer.CompareDataIdentity(p.Snapshot.DataIdentity(), s.DataIdentity()) == ""
}
func Apply(ctx context.Context, p Plan) (Result, error) {
	var result Result
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return result, errors.New("Linux root required")
	}
	if e := ValidatePlan(p); e != nil {
		return result, e
	}
	if e := verifyRebootRecoveryDirectories(p); e != nil {
		return result, e
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if _, e := verifyAccount(ctx); e != nil {
		return result, e
	}
	for _, path := range []string{p.Config.Installer.DataDir, "/etc", "/opt", "/etc/systemd/system", "/var/lib"} {
		if e := rootPath(path, true); e != nil {
			return result, e
		}
	}
	dataInfo, e := os.Stat(p.Config.Installer.DataDir)
	if e != nil || dataInfo.Mode().Perm() != 0700 {
		return result, errors.New("DATA must retain root0700 boundary")
	}
	unlock, e := lockServiceInstall(p.Config.Installer.DataDir)
	if e != nil {
		return result, e
	}
	defer unlock()
	observed, e := installer.Observe(ctx, p.Config.Installer)
	if e != nil {
		return result, e
	}
	if !sameHost(p, observed) {
		return result, errors.New("host observation changed")
	}
	if e = validateHostMemory(p); e != nil {
		return result, e
	}
	journal := filepath.Join(p.Config.Installer.DataDir, "service-install")
	state := filepath.Join(p.Config.Installer.DataDir, "service-agent")
	result = Result{Status: "Incomplete", PlanDigest: p.Digest, JournalPath: journal}
	if _, e = os.Lstat(journal); e == nil {
		return replay(ctx, p, journal, state)
	} else if !os.IsNotExist(e) {
		return result, e
	}
	if p.Forwarding != nil {
		io, err := newForwardingIO()
		if err != nil {
			return result, err
		}
		now, err := io.Observe(ctx)
		if err != nil {
			return result, err
		}
		if !reflect.DeepEqual(now, p.Forwarding.Before) {
			return result, errors.New("forwarding observation changed since plan")
		}
		for _, path := range []string{unitPath(networkUnitName), filepath.Join(p.Config.Installer.DataDir, "service-network")} {
			if _, err = os.Lstat(path); !os.IsNotExist(err) {
				return result, errors.New("foreign managed forwarding path")
			}
		}
		state, err := inspect(ctx, networkUnitName)
		if err != nil {
			return result, err
		}
		if state.LoadState != "not-found" || state.DropInPaths != "" || state.UnitFileState != "" {
			return result, errors.New("foreign forwarding service")
		}
	}
	for _, path := range existingInstallationPaths(p) {
		if _, e = os.Lstat(path); !os.IsNotExist(e) {
			return result, errors.New("existing installation path requires explicit reconciliation")
		}
	}
	for _, unit := range []string{nodeUnitName, helperUnitName} {
		s, e := inspect(ctx, unit)
		if e != nil {
			return result, e
		}
		if s.LoadState != "not-found" || s.DropInPaths != "" || s.UnitFileState != "" {
			return result, errors.New("foreign service or drop-ins exist")
		}
	}
	// A new runtime stack must not be installed over a workspace whose
	// suspended RAM checkpoints depend on the previous one.
	if e = upgradePreflight(ctx, p); e != nil {
		return result, e
	}
	files, e := inputs(ctx, p)
	if e != nil {
		return result, e
	}
	// A failure before the credential writes must also release their contents.
	// Retain only the small private buffers in defers, never the agent binary.
	for _, f := range files {
		if f.ticket {
			defer clear(f.data)
		}
	}
	if e = verifyFreshRebootRecoveryDirectories(p); e != nil {
		return result, e
	}
	if e = mkdirOwned(journal, 0700); e != nil {
		return result, e
	}
	if e = syncDir(filepath.Dir(journal)); e != nil {
		return result, e
	}
	if e = exclusive(filepath.Join(journal, "intent.json"), installIntentBytes(p), 0600); e != nil {
		return result, e
	}
	// From this point any error intentionally retains intent and owned resources.
	// A retry refuses an incomplete intent; it never guesses ownership or rolls back identity.
	for _, dir := range installDirectories(p) {
		if e = mkdirOwned(dir.path, dir.mode); e != nil {
			return result, e
		}
		if e = os.Chown(dir.path, 0, 0); e != nil {
			return result, e
		}
		if e = syncDir(dir.path); e != nil {
			return result, e
		}
		if e = syncDir(filepath.Dir(dir.path)); e != nil {
			return result, e
		}
	}
	if e = os.Chown(state, int(UID), int(GID)); e != nil {
		return result, e
	}
	if e = syncDir(state); e != nil {
		return result, e
	}
	done, e := writeInstalledFiles(ctx, p, files)
	if e != nil {
		return result, e
	}
	done.State, e = recordPath(state, 0700, true)
	if e != nil {
		return result, e
	}
	done.MountTarget, e = recordPath("/var/lib/shapebox-node", 0700, true)
	if e != nil {
		return result, e
	}
	for _, unit := range installationUnits(p) {
		if _, e = command(ctx, "/usr/bin/systemd-analyze", "verify", unitPath(unit)); e != nil {
			return result, e
		}
	}
	if e = runSystemctl(ctx, "daemon-reload"); e != nil {
		return result, e
	}
	for _, unit := range installationUnits(p) {
		s, e := inspect(ctx, unit)
		if e != nil {
			return result, e
		}
		if s.FragmentPath != unitPath(unit) || s.DropInPaths != "" {
			return result, errors.New("installed unit overridden")
		}
	}
	if e = verifyFreshRebootRecoveryDirectories(p); e != nil {
		return result, e
	}
	if p.Config.Installer.EnableService {
		if e = runSystemctl(ctx, "enable", helperUnitName, nodeUnitName); e != nil {
			return result, e
		}
	}
	if e = verifyFreshRebootRecoveryDirectories(p); e != nil {
		return result, e
	}
	if e = runSystemctl(ctx, "start", helperUnitName); e != nil {
		return result, e
	}
	if e = runSystemctl(ctx, "start", nodeUnitName); e != nil {
		return result, e
	}
	result, e = healthy(ctx, p, journal)
	if e != nil {
		return result, e
	}
	b, e := json.Marshal(done)
	if e == nil {
		e = exclusive(filepath.Join(journal, "complete.json"), b, 0600)
	}
	return completionResult(result, done, e)
}

// Service health alone does not establish a completed installation.
// Preserve the observed states for diagnosis even if the journal write fails.
func completionResult(result Result, done completion, err error) (Result, error) {
	if err != nil {
		result.Status = "Incomplete"
		return result, err
	}
	result.ResumeRetirementPolicy = done.ResumeRetirementPolicy
	return result, nil
}

// installIntentBytes is the whole durable intent: the plan digest and the
// service account IDs. It names no file (CKP-02 T0 pins this).
func installIntentBytes(p Plan) []byte {
	b, _ := json.Marshal(struct {
		Version    int    `json:"version"`
		PlanDigest string `json:"plan_sha256"`
		UID        uint32 `json:"uid"`
		GID        uint32 `json:"gid"`
	}{1, p.Digest, UID, GID})
	return b
}

// existingInstallationPaths are the paths whose presence makes a fresh Apply
// refuse. DATA/service-teardown is deliberately not among them (CKP-02 §3.4).
func existingInstallationPaths(p Plan) []string {
	state := filepath.Join(p.Config.Installer.DataDir, "service-agent")
	return []string{configRoot, releaseRoot, state, unitPath(nodeUnitName), unitPath(helperUnitName), filepath.Join(p.Config.Installer.DataDir, "install-journal"), filepath.Join(p.Config.Installer.DataDir, "node-agent"), "/opt/shapebox-node", "/etc/shapebox-node", "/run/shapebox-helper", "/var/lib/shapebox-node"}
}

type installDirectory struct {
	path string
	mode os.FileMode
}

// installDirectories are the directories Apply creates after the intent, in
// creation order. All are root:root except service-agent (chowned to 61002).
func installDirectories(p Plan) []installDirectory {
	state := filepath.Join(p.Config.Installer.DataDir, "service-agent")
	return []installDirectory{{releaseRoot, 0755}, {releaseRoot + "/releases", 0755}, {releaseRoot + "/releases/" + p.Agent.SHA256, 0755}, {configRoot, 0700}, {state, 0700}, {"/var/lib/shapebox-node", 0700}}
}

// installedPreflight rewrites the operator's helper preflight configuration
// to the installed paths, exactly as Apply writes preflight.json.
func installedPreflight(p Plan, preflight installer.Config) ([]byte, error) {
	for i := range preflight.Artifacts {
		if preflight.Artifacts[i].Kind == "node-agent" {
			if preflight.Artifacts[i].SHA256 != p.Agent.SHA256 {
				return nil, errors.New("helper node-agent pin differs")
			}
			preflight.Artifacts[i].Path = releaseRoot + "/releases/" + p.Agent.SHA256 + "/node-agent"
		}
	}
	preflight.NodeConfigFile = configRoot + "/node.json"
	b, _ := json.MarshalIndent(preflight, "", "  ")
	return b, nil
}

// installedNodeConfig rewrites the operator's node configuration to the
// installed credential, state and socket paths, exactly as Apply writes node.json.
func installedNodeConfig(p Plan, nc nodeclient.Config) []byte {
	prefix := "/run/credentials/shapebox-node.service/"
	nc.ServerCAFile = prefix + "server-ca.pem"
	nc.NodeCAFile = prefix + "node-ca.pem"
	nc.TicketFile = prefix + "ticket"
	nc.StateDirectory = "/var/lib/shapebox-node"
	nc.HelperSocket = "/run/shapebox-helper/helper.sock"
	if p.Publication != nil {
		nc.PublicationBackendFile = servicecredentials.PublicationBackendPath
	}
	b, _ := json.MarshalIndent(nc, "", "  ")
	return b
}

type inputFile struct {
	path   string
	data   []byte
	mode   os.FileMode
	ticket bool
}

func enrollmentTicketInput(ticket []byte) inputFile {
	return inputFile{configRoot + "/ticket", ticket, 0600, true}
}

// write consumes the installer-owned secret buffer as soon as the exclusive
// write returns. The receipt only needs metadata for these files.
func (f inputFile) write() error {
	if f.ticket {
		defer clear(f.data)
	}
	return exclusive(f.path, f.data, f.mode)
}

// writeInstalledFiles writes every input exclusively and records it for the
// receipt. With a retirement policy it then reads the policy back from the
// installed helper.json, before any unit is verified or started.
func writeInstalledFiles(ctx context.Context, p Plan, files []inputFile) (completion, error) {
	done := completion{Version: 1, PlanDigest: p.Digest}
	for _, f := range files {
		if e := ctx.Err(); e != nil {
			return done, e
		}
		if e := f.write(); e != nil {
			return done, e
		}
		r, e := recordPath(f.path, f.mode, f.ticket)
		if e != nil {
			return done, e
		}
		done.Files = append(done.Files, r)
	}
	if p.Config.ResumeRetirementPolicy != nil {
		policy, e := readBackRetirementPolicy(p, configRoot+"/helper.json")
		if e != nil {
			return done, e
		}
		done.ResumeRetirementPolicy = policy
	}
	return done, nil
}

func readPinned(pin Pin, limit int64) ([]byte, error) {
	if e := rootPath(pin.Path, false); e != nil {
		return nil, e
	}
	f, e := readRegular(pin.Path, limit)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit || hash(b) != pin.SHA256 {
		return nil, errors.New("source pin changed")
	}
	return b, nil
}
func inputs(ctx context.Context, p Plan) ([]inputFile, error) {
	var files []inputFile
	add := func(dest string, pin Pin, limit int64, mode os.FileMode) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		b, e := readPinned(pin, limit)
		if e != nil {
			return e
		}
		files = append(files, inputFile{dest, b, mode, false})
		return nil
	}
	if e := add(releaseRoot+"/releases/"+p.Agent.SHA256+"/node-agent", Pin{p.Agent.Path, p.Agent.SHA256}, 512<<20, 0555); e != nil {
		return nil, e
	}
	for _, v := range []struct {
		name string
		pin  Pin
	}{{"server-ca.pem", p.ServerCA}, {"node-ca.pem", p.NodeCA}} {
		if e := add(configRoot+"/"+v.name, v.pin, maxJSON, 0600); e != nil {
			return nil, e
		}
	}
	if p.SmokeProfile != nil {
		if e := add(configRoot+"/smoke-profile.json", *p.SmokeProfile, maxJSON, 0600); e != nil {
			return nil, e
		}
	}
	if p.RuntimeTrust != nil {
		b, err := readRuntimeTrust(*p.RuntimeTrust)
		if err != nil {
			return nil, err
		}
		files = append(files, runtimeTrustFile(b))
	}
	preflightBytes, e := readPinned(p.HelperPreflight, maxJSON)
	if e != nil {
		return nil, e
	}
	var preflight installer.Config
	if e = decode(preflightBytes, &preflight); e != nil {
		return nil, e
	}
	if preflightBytes, e = installedPreflight(p, preflight); e != nil {
		return nil, e
	}
	files = append(files, inputFile{configRoot + "/preflight.json", preflightBytes, 0600, false})
	b, e := readPinned(p.NodeConfig, maxJSON)
	if e != nil {
		return nil, e
	}
	var nc nodeclient.Config
	if e = decode(b, &nc); e != nil {
		return nil, e
	}
	if e = nc.Validate(); e != nil {
		return nil, e
	}
	if e := validatePublicationNode(p, nc); e != nil {
		return nil, e
	}
	publicationFiles, e := publicationInputFiles(p.Publication)
	if e != nil {
		return nil, e
	}
	files = append(files, publicationFiles...)
	if err := validateRuntimeTrustNode(p, nc); err != nil {
		return nil, err
	}
	if err := validateRuntimeNode(p, nc); err != nil {
		return nil, err
	}
	if nc.AutoQualification != p.AutomaticQualification {
		return nil, errors.New("automatic qualification plan binding changed")
	}
	if nc.AutoQualification {
		if p.SmokeProfile == nil {
			return nil, errors.New("automatic qualification profile missing")
		}
		b, e := readPinned(*p.SmokeProfile, maxJSON)
		if e != nil {
			return nil, e
		}
		var profile struct {
			RestrictedNetwork bool `json:"restricted_network"`
		}
		if json.Unmarshal(b, &profile) != nil || !profile.RestrictedNetwork {
			return nil, errors.New("automatic qualification requires restricted network")
		}
	}
	if nc.ServerCAFile != p.ServerCA.Path || nc.NodeCAFile != p.NodeCA.Path {
		return nil, errors.New("node CA path binding changed")
	}
	if e = rootPath(nc.TicketFile, false); e != nil {
		return nil, e
	}
	ticket, e := protected.ReadSecret(nc.TicketFile)
	if e != nil {
		return nil, e
	}
	node := installedNodeConfig(p, nc)
	if p.Forwarding != nil {
		cfg, _ := json.Marshal(networkConfig{1, p.Config.Installer.DataDir, p.Digest})
		files = append(files, inputFile{networkConfigPath, cfg, 0600, false}, inputFile{unitPath(networkUnitName), []byte(p.Forwarding.Unit), 0644, false})
	}
	return append(files, inputFile{configRoot + "/node.json", node, 0600, false}, enrollmentTicketInput(ticket), inputFile{configRoot + "/helper.json", helperConfigBytes(p), 0600, false}, inputFile{unitPath(nodeUnitName), []byte(p.NodeUnit), 0644, false}, inputFile{unitPath(helperUnitName), []byte(p.HelperUnit), 0644, false}), nil
}

func installationUnits(p Plan) []string {
	if p.Forwarding != nil {
		return []string{networkUnitName, helperUnitName, nodeUnitName}
	}
	return []string{helperUnitName, nodeUnitName}
}

func generatedHelperConfig(p Plan) map[string]any {
	helper := map[string]any{"socket_path": "/run/shapebox-helper/helper.sock", "allowed_uid": UID, "socket_gid": GID, "preflight_config_file": configRoot + "/preflight.json"}
	if p.SmokeProfile != nil {
		helper["smoke_profile_file"] = configRoot + "/smoke-profile.json"
	}
	if p.Config.Runtime != nil {
		helper["runtime_trust_file"] = configRoot + "/runtime-trust.json"
		helper["runtime_capacity"] = p.Config.Runtime.Capacity
		if p.Config.Runtime.QualificationReserve != nil {
			helper["qualification_reserve"] = p.Config.Runtime.QualificationReserve
		}
	}

	if p.Config.RebootRecovery != nil {
		recovery := map[string]any{"state_directory": p.Config.RebootRecovery.StateDirectory, "allowed_parents": p.Config.RebootRecovery.AllowedParents, "state_directory_identity": map[string]uint64{"device": p.RebootRecovery.State.Device, "inode": p.RebootRecovery.State.Inode}}
		if state := p.RebootRecovery.State; state.FilesystemUUID != "" {
			recovery["state_directory_boot_id"] = state.BootID
			recovery["state_directory_filesystem_uuid"] = state.FilesystemUUID
		}
		helper["reboot_recovery"] = recovery
	}
	if p.Config.ResourceEnvelope {
		helper["resource_policy"] = p.Config.ResourcePolicy
	}
	if p.Config.ResumeRetirementPolicy != nil {
		helper["resume_retirement_policy"] = p.Config.ResumeRetirementPolicy
	}
	return helper
}

// Different installations still manage the same host service names.
// Take DATA before the unit directory and unwind on contention.
func lockServiceInstall(dataDir string) (func(), error) {
	return lockServiceInstallIn(dataDir, TeardownUnitDir)
}

func lockServiceInstallIn(dataDir, unitDir string) (func(), error) {
	data, err := lockData(dataDir)
	if err != nil {
		return nil, err
	}
	units, err := lockData(unitDir)
	if err != nil {
		data.Close()
		return nil, err
	}
	unlock := func() {
		units.Close()
		data.Close()
	}
	// Neither fresh installation nor original-plan replay can interpret
	// an upgrade journal. Check the locked DATA before either path runs.
	if err := requireNoUpgradeJournal(data); err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}
