package m3teardown

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
)

// M5Manifest is what plan binds for an M5 installation beyond r3.
type M5Manifest struct {
	DataFS      m5DataFSReceipt `json:"data_fs_receipt"`
	LabMount    LabMount        `json:"lab_mount"`
	DataMount   LabMount        `json:"data_mount"`
	LabRoot     Record          `json:"lab_mount_root"`
	LabFS       Inventory       `json:"lab_fs"`
	Image       Record          `json:"image"`
	ImageDir    Record          `json:"image_dir"`
	DataFree    uint64          `json:"data_free_bytes_at_plan"`
	Transition  TransitionState `json:"transition"`
	Handoff     []HandoffChange `json:"handoff_changes"`
	NodeDetail  UnitDetail      `json:"node_unit_detail"`
	RevokedSeen bool            `json:"revoked_marker"`
	FaultRecord string          `json:"g4_fault_record"`
	// FaultSettled are the settled earlier records' paths (FaultSettled).
	FaultSettled []string `json:"g4_settled_fault_records"`
	// RevokedExit is the revoked node unit's accepted end form
	// (revokedNodeExit): exit-77 or collected; RevokedExitDead for the
	// abandon mode's dead node form.
	RevokedExit string `json:"revoked_node_exit,omitempty"`
	// DeadNode is the dead node form's binding (nil otherwise).
	DeadNode *DeadNodeManifest `json:"dead_node,omitempty"`
	// LiveVMM is the live VMM form's binding (w3pp-e4; nil otherwise).
	LiveVMM *LiveVMMManifest `json:"live_vmm,omitempty"`
	// Cold is the post-reset form's binding (w3pp-e4-cold; nil otherwise):
	// the read-only attach, the never-started units, the forwarding snapshot.
	Cold *ColdManifest `json:"cold,omitempty"`
	// Abandon is the abandon mode's binding (nil on the success path).
	Abandon *AbandonManifest `json:"abandon,omitempty"`
	// Transitioning is the w5ppp-i5 shape's runtime cgroup and staged
	// allocation (nil otherwise; m5_abandon_staged.go).
	Transitioning *TransitioningManifest `json:"transitioning,omitempty"`
	// RecoverVMCTL is the staged step-03 vmctl (TakesStagedVMCTL; nil when
	// step 03 runs the installed vmctl).
	RecoverVMCTL *StagedVMCTLManifest `json:"network_recover_vmctl,omitempty"`
}

// faultID is a checkpoint or fleet owner ID as fault-quota-set.sh validates it.
var faultID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// faultRecords is the proof's record followed by the settled earlier ones.
// Each names a distinct 32-hex checkpoint and owner; a settled record is never
// the proof's checkpoint.
func faultRecords(s *M5Spec) ([]FaultRecord, error) {
	out := append([]FaultRecord{{Checkpoint: s.FaultCheckpoint, Owner: s.FaultOwner}}, s.FaultSettled...)
	seen := map[string]bool{}
	for _, r := range out {
		if !faultID.MatchString(r.Checkpoint) || !faultID.MatchString(r.Owner) || seen[r.Checkpoint] {
			return nil, fmt.Errorf("invalid G4 fault record binding %s/%s", r.Checkpoint, r.Owner)
		}
		seen[r.Checkpoint] = true
	}
	return out, nil
}

// faultRecordPath is the proof's G4 record directory, "" when the
// installation set no fault (the w3pp-e4 shape: F.2 never ran).
func faultRecordPath(s *M5Spec) string {
	if s.FaultCheckpoint == "" && s.FaultOwner == "" {
		return ""
	}
	return s.FaultState + "/" + s.FaultCheckpoint
}

func faultSettledPaths(s *M5Spec) []string {
	out := make([]string, 0, len(s.FaultSettled))
	for _, r := range s.FaultSettled {
		out = append(out, s.FaultState+"/"+r.Checkpoint)
	}
	return out
}

// HandoffChange is one installed file the handoff replaced: the installer's
// recorded bytes and the handoff's target bytes.
type HandoffChange struct {
	Path      string `json:"path"`
	Installed string `json:"installed_sha256"`
	Target    string `json:"target_sha256"`
}

// m5LabRules binds the lab filesystem tree: the mount root and the paths
// the G3 tool created are exact; the product subtrees (node state,
// installer and forwarding journals) and the runtime workspace are checked
// by owner and kind and, where the product fixes them, by name.
//
// planInv is the plan's lab inventory (inv itself at plan): the abandon
// mode's guest images verified in place (labInPlace) do not count toward the
// archive bound.
func (e *Env) m5CheckLabFS(inv, planInv Inventory) error {
	s := m5()
	cand := labCandidateRel()
	inPlace, err := labInPlace(inv, planInv)
	if err != nil {
		return err
	}
	exact := map[string]rule{
		".":                         dir(0, 0, 0o700),
		"linux-images":              dir(0, 0, 0o700),
		cand:                        dir(0, 0, 0o700),
		cand + "/root.ext4":         pinned(file(0, 0, 0o400), s.RootSHA256),
		cand + "/data.ext4":         pinned(file(0, 0, 0o400), s.DataSHA256),
		FirecrackerName:             pinned(file(0, 0, 0o555), FirecrackerSHA256),
		JailerName:                  pinned(file(0, 0, 0o555), JailerSHA256),
		"service-install":           dir(0, 0, 0o700),
		"service-network":           dir(0, 0, 0o700),
		"service-network/" + BootID: dir(0, 0, 0o700),
		"service-agent":             dir(NodeUID, NodeGID, 0o700),
		workspaceRel:                upTo(dir(0, 0, 0o750)),
	}
	productFiles := map[string]bool{"service-install/intent.json": true, "service-install/complete.json": true,
		"service-network/" + BootID + "/intent.json": true, "service-network/" + BootID + "/complete.json": true,
		"service-network/" + BootID + "/rollback.json": true, "service-network/" + BootID + "/rolled-back.json": true}
	keys := make([]string, 0, len(inv))
	for k := range inv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var total int64
	for _, rel := range keys {
		r := inv[rel]
		if want, ok := exact[rel]; ok {
			uid, gid := e.mapID(want.UID, e.RootUID), e.mapID(want.GID, e.RootGID)
			if rel == workspaceRel && r.GID == NodeGID {
				gid = NodeGID
			}
			modeOK := r.Mode == want.Mode || (want.Max && r.Mode&^want.Mode == 0)
			if r.Kind != want.Kind || r.UID != uid || r.GID != gid || !modeOK || (want.SHA256 != "" && r.SHA256 != want.SHA256) {
				return fmt.Errorf("lab filesystem path differs: %s (%s %d:%d %o)", rel, r.Kind, r.UID, r.GID, r.Mode)
			}
			continue
		}
		switch {
		case productFiles[rel]:
			if r.Kind != "file" || r.UID != e.RootUID || r.Mode != 0o600 {
				return fmt.Errorf("lab filesystem journal record differs: %s", rel)
			}
		case strings.HasPrefix(rel, "service-agent/"):
			if (r.Kind != "file" && r.Kind != "dir") || !(r.UID == NodeUID || r.UID == e.RootUID) || r.Mode&0o077 != 0 {
				return fmt.Errorf("unexpected node state path: %s", rel)
			}
		case strings.HasPrefix(rel, workspaceRel+"/"):
			if (r.Kind != "file" && r.Kind != "dir") || !e.workspacePolicy().allowed(r) {
				return fmt.Errorf("unexpected runtime workspace owner or kind: %s", rel)
			}
		case s.Abandon != nil && (rel == s.Abandon.Quarantine || rel == s.Abandon.Quarantine+"/fleet"):
			// 02q's directories (plan refuses them before 02q).
			if r.Kind != "dir" || r.UID != e.RootUID || r.GID != e.RootGID || r.Mode != 0o700 {
				return fmt.Errorf("abandon quarantine directory differs: %s", rel)
			}
		case s.Abandon != nil && strings.HasPrefix(rel, s.Abandon.Quarantine+"/fleet/"):
			// The moved workspace entries keep their workspace owners.
			if (r.Kind != "file" && r.Kind != "dir") || !e.workspacePolicy().allowed(r) {
				return fmt.Errorf("unexpected abandon quarantine owner or kind: %s", rel)
			}
		default:
			return fmt.Errorf("unexpected path on the lab filesystem: %s", rel)
		}
		if _, ok := inPlace[rel]; r.Kind == "file" && !ok {
			total += r.Size
		}
	}
	for rel := range exact {
		if _, ok := inv[rel]; !ok {
			return fmt.Errorf("lab filesystem path missing: %s", rel)
		}
	}
	if total > labArchiveMaxBytes {
		return fmt.Errorf("lab filesystem holds %d bytes outside the pinned images; the archive bound is %d", total, labArchiveMaxBytes)
	}
	return nil
}

// labPolicy owns every lab filesystem path: root, the node account, the
// smoke UID and the runtime range.
func (e *Env) labPolicy() ownerPolicy { return e.workspacePolicy() }

// m5CheckLabStack checks the mounted lab filesystem against the data-fs
// receipt (plan, and every guard before the unmount).
func (e *Env) m5CheckLabStack(st LabFSState, d *m5DataFSReceipt) error {
	s := m5()
	if len(st.Mounts) == 0 && st.LoopBacking == "" && len(st.LoopsForImage) == 0 {
		return errors.New("the lab filesystem is neither mounted nor attached: lab02 has rebooted since data-fs; r4 refuses (escalation, runbook M: the installer state on the lab filesystem would be lost)")
	}
	if len(st.Mounts) != 1 || len(st.Nested) != 0 {
		return fmt.Errorf("lab mount point must carry exactly the lab filesystem (%d mounts, nested %v)", len(st.Mounts), st.Nested)
	}
	m := st.Mounts[0]
	has := func(list []string, v string) bool {
		for _, x := range list {
			if x == v {
				return true
			}
		}
		return false
	}
	if m.FSType != "xfs" || m.Source != s.LoopDevice || !has(m.Options, "rw") || !has(m.SuperOptions, "prjquota") || (d != nil && m.MountID != d.MountID) {
		return errors.New("the lab mount is not the data-fs XFS on its loop device")
	}
	if st.LoopBacking != s.Image || st.LoopDiscard != "0" || !reflect.DeepEqual(st.LoopsForImage, []string{s.LoopDevice}) {
		return errors.New("the loop device is not exactly the data-fs device backed by the image with discard off")
	}
	if st.DataMounts != 1 || st.DataMount.FSType != "xfs" || st.DataMount.Source != s.SharedSource || !has(st.DataMount.Options, "rw") ||
		st.DataMount.MountID != s.DataMountID || st.DataMount.Device != s.DataDevice {
		return errors.New("the data XFS is not one rw mount of the shared source at its data-fs mount ID and device")
	}
	if len(st.ProjectRows) != 0 {
		return fmt.Errorf("project %d still has a quota row on the lab filesystem: clear the G4 fault first", G4Project)
	}
	if len(st.Persistent) != 0 {
		return fmt.Errorf("a persistent mount record names the lab filesystem: %v", st.Persistent)
	}
	return nil
}

// m5ImageRecords are the image and its directory, stat only (the image is
// never read).
func (e *Env) m5ImageRecords() (Record, Record, error) {
	s := m5()
	d, err := e.inventoryRoot(s.ImageDir)
	if err != nil {
		return Record{}, Record{}, err
	}
	if d.Kind != "dir" || d.UID != e.RootUID || d.Mode != 0o700 {
		return Record{}, Record{}, errors.New("image directory is not root 0700")
	}
	names, err := readNames(e.path(s.ImageDir))
	if err != nil {
		return Record{}, Record{}, err
	}
	if !reflect.DeepEqual(names, []string{filepath.Base(s.Image)}) {
		return Record{}, Record{}, errors.New("image directory holds other paths")
	}
	img, _, err := e.stat(s.Image)
	if err != nil {
		return Record{}, Record{}, err
	}
	if img.Kind != "file" || img.UID != e.RootUID || img.Mode != 0o600 || img.Size != s.ImageBytes {
		return Record{}, Record{}, errors.New("lab image is not the root 0600 image of the recorded size")
	}
	root, err := e.inventoryRoot(DataRoot)
	if err != nil {
		return Record{}, Record{}, err
	}
	if d.Device != root.Device || img.Device != root.Device {
		return Record{}, Record{}, errors.New("the image is not on the data XFS")
	}
	return img, d, nil
}

// handoffReceipt is the completed handoff record (runs/<WORK>/handoff.json),
// every key the tool writes declared.
type handoffReceipt struct {
	Version                          int                      `json:"version"`
	Scope                            string                   `json:"scope"`
	Config                           json.RawMessage          `json:"config"`
	Changes                          map[string]handoffPin    `json:"changes"`
	Backups                          map[string]handoffBackup `json:"backups"`
	Completed                        bool                     `json:"completed"`
	RollbackCompleted                bool                     `json:"rollback_completed"`
	ProductionUpgrade                bool                     `json:"production_upgrade"`
	InstallerJournalRewritten        bool                     `json:"installer_journal_rewritten"`
	AdmissionReopened                bool                     `json:"admission_reopened"`
	Freeze                           json.RawMessage          `json:"freeze"`
	HelperKilled                     bool                     `json:"helper_killed"`
	Stage                            string                   `json:"stage"`
	OriginalNode                     json.RawMessage          `json:"original_node"`
	OriginalHelper                   json.RawMessage          `json:"original_helper"`
	HelperIdentity                   json.RawMessage          `json:"helper_identity"`
	NoKVMProcessCount                json.RawMessage          `json:"no_kvm_process_count"`
	TargetRelease                    string                   `json:"target_release"`
	FreshTargetQualificationRequired bool                     `json:"fresh_target_qualification_required"`
	RuntimeAcceptance                bool                     `json:"runtime_acceptance"`
}

type handoffPin struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type handoffBackup struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Mode   uint32 `json:"mode"`
}

type handoffConfig struct {
	Version          int                   `json:"version"`
	Scope            string                `json:"scope"`
	BootID           string                `json:"boot_id"`
	InstalledBinary  handoffPin            `json:"installed_binary"`
	TargetBinary     handoffPin            `json:"target_binary"`
	Units            map[string]handoffPin `json:"units"`
	TargetUnits      map[string]handoffPin `json:"target_units"`
	TargetPreflight  handoffPin            `json:"target_preflight"`
	Configs          []handoffPin          `json:"configs"`
	InstallerJournal handoffPin            `json:"installer_journal"`
	Deadline         int                   `json:"deadline_seconds"`
}

const handoffScope = "isolated_m5_same_boot_binary_handoff"

func handoffReceiptPath() string {
	return m5().HandoffStage + "/runs/" + m5().HandoffWork + "/handoff.json"
}

// m5Handoff reads the completed handoff receipt and returns the three
// replaced destinations with the installer's and the target's bytes.
func (e *Env) m5Handoff(completeSHA string) ([]HandoffChange, error) {
	s := m5()
	r, err := e.fileRecord(handoffReceiptPath(), e.rootOnly())
	if err != nil {
		return nil, fmt.Errorf("handoff receipt: %w", err)
	}
	if r.SHA256 != s.HandoffReceiptSHA256 || r.Mode != 0o600 {
		return nil, errors.New("handoff receipt differs from the recorded H.2 receipt")
	}
	raw, err := e.readSmallBounded(handoffReceiptPath(), r)
	if err != nil {
		return nil, err
	}
	var h handoffReceipt
	if err = strictDecode(raw, &h); err != nil {
		return nil, fmt.Errorf("handoff receipt: %w", err)
	}
	var c handoffConfig
	if err = strictDecode(h.Config, &c); err != nil {
		return nil, fmt.Errorf("handoff configuration: %w", err)
	}
	if h.Version != 1 || h.Scope != handoffScope || h.Stage != "completed" || !h.Completed || h.RollbackCompleted || !h.AdmissionReopened || h.ProductionUpgrade || h.InstallerJournalRewritten ||
		!h.HelperKilled || string(h.Freeze) != "null" || !h.FreshTargetQualificationRequired || h.RuntimeAcceptance || h.TargetRelease != helperBExe() {
		return nil, errors.New("handoff receipt is not a completed A -> B handoff")
	}
	if c.Version != 1 || c.Scope != handoffScope || c.BootID != BootID || c.InstalledBinary != (handoffPin{helperAExe(), s.HelperA}) ||
		c.TargetBinary != (handoffPin{m5ReleaseB() + "/extracted/bin/node-agent", s.HelperB}) || c.InstallerJournal != (handoffPin{ServiceJournal + "/complete.json", completeSHA}) {
		return nil, errors.New("handoff configuration differs from the installation (boot, binaries or installer journal)")
	}
	targets := map[string]string{UnitDir + "/" + NodeUnit: s.TargetNodeUnitSHA256, UnitDir + "/" + HelperUnit: s.TargetHelperUnitSHA256, ConfigRoot + "/preflight.json": s.TargetPreflightSHA256}
	stagedTargets := map[string]string{UnitDir + "/" + NodeUnit: s.HandoffStage + "/target/" + NodeUnit, UnitDir + "/" + HelperUnit: s.HandoffStage + "/target/" + HelperUnit, ConfigRoot + "/preflight.json": s.HandoffStage + "/target/preflight.json"}
	if len(h.Changes) != 3 || len(h.Backups) != 3 {
		return nil, errors.New("handoff replaced other files than the two units and preflight.json")
	}
	var out []HandoffChange
	for dest, sha := range targets {
		ch, ok1 := h.Changes[dest]
		bk, ok2 := h.Backups[dest]
		if !ok1 || !ok2 || ch != (handoffPin{stagedTargets[dest], sha}) || !hexPin.MatchString(bk.SHA256) || filepath.Dir(bk.Path) != filepath.Dir(handoffReceiptPath()) {
			return nil, fmt.Errorf("handoff record for %s differs", dest)
		}
		// The W5 abandon shape also pins the backups to the W4 receipt's
		// values (the installer's A2 bytes; m5InstallBinding requires them
		// equal to complete.json's as on the success path).
		if a := m5Abandon(); a != nil && a.HandoffBackups != nil && bk.SHA256 != a.HandoffBackups[dest] {
			return nil, fmt.Errorf("handoff backup of %s is not the W4 receipt's %s (abandon %s)", dest, a.HandoffBackups[dest], a.Name)
		}
		out = append(out, HandoffChange{dest, bk.SHA256, sha})
	}
	if c.TargetPreflight != (handoffPin{stagedTargets[ConfigRoot+"/preflight.json"], s.TargetPreflightSHA256}) ||
		c.TargetUnits[NodeUnit] != (handoffPin{stagedTargets[UnitDir+"/"+NodeUnit], s.TargetNodeUnitSHA256}) ||
		c.TargetUnits[HelperUnit] != (handoffPin{stagedTargets[UnitDir+"/"+HelperUnit], s.TargetHelperUnitSHA256}) || len(c.TargetUnits) != 2 {
		return nil, errors.New("handoff configuration targets differ from the recorded target bytes")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// m5InstallBinding is r3's installBinding for an installation the handoff
// changed: the strict completion receipt with G2's retirement policy, the
// helper configuration with the same policy, every installed file equal to
// the installer's bytes except the three the handoff replaced, which must be
// exactly its target bytes over exactly the installer's, and the release
// root holding release A as installed and release B as the handoff wrote it.
func (e *Env) m5InstallBinding(m *Manifest) error {
	var net struct {
		Version    int    `json:"version"`
		DataDir    string `json:"data_dir"`
		PlanDigest string `json:"plan_sha256"`
	}
	r, err := e.readJSON(NetworkConfig, e.rootOnly(), 0o600, &net)
	if err != nil {
		return err
	}
	if net.Version != 1 || net.DataDir != labMount() || !hexPin.MatchString(net.PlanDigest) {
		return errors.New("network configuration is not bound to this installation")
	}
	m.NetworkConfigSHA256 = r.SHA256
	if coldLoss() {
		return e.lossInstallBinding(m, net.PlanDigest)
	}
	cr, err := e.fileRecord(ServiceJournal+"/complete.json", e.rootOnly())
	if err != nil {
		return err
	}
	raw, err := e.readSmallBounded(ServiceJournal+"/complete.json", cr)
	if err != nil {
		return err
	}
	var done m5Completion
	if err = strictDecode(raw, &done); err != nil {
		return fmt.Errorf("installer completion receipt: %w", err)
	}
	if done.Version != 1 || done.PlanDigest != net.PlanDigest || done.State.Path != NodeState || done.MountTarget.Path != MountTarget || len(done.Files) == 0 {
		return errors.New("install journal is not bound to this installation")
	}
	if done.Policy == nil || *done.Policy != expectedRetirementPolicy() {
		return errors.New("installer completion receipt does not carry the installation's v2 resume_retirement_policy")
	}
	m.InstallPlanSHA256 = done.PlanDigest
	var changes []HandoffChange
	if m5HandoffRan() {
		// The W3c abandon shape has no handoff: every installed file must be
		// the installer's bytes (an empty replacement set). The W5 shape ran
		// it, and binds it as the success path does.
		if changes, err = e.m5Handoff(cr.SHA256); err != nil {
			return err
		}
	}
	m.M5.Handoff = changes
	replaced := map[string]HandoffChange{}
	for _, c := range changes {
		replaced[c.Path] = c
	}
	current := map[string]Record{}
	for _, en := range m.Entries {
		for rel, rec := range en.Inventory {
			current[filepath.Join(en.Source, rel)] = rec
		}
	}
	seen := map[string]bool{}
	for _, f := range done.Files {
		if seen[f.Path] {
			return fmt.Errorf("installed file listed twice: %s", f.Path)
		}
		seen[f.Path] = true
		inScope := false
		for _, en := range m.Entries {
			if !en.Link && en.Origin == OriginProduct && under(f.Path, en.Source) {
				inScope = true
			}
		}
		if !inScope {
			return fmt.Errorf("installed file outside the product allowlist: %s", f.Path)
		}
		if strings.HasPrefix(f.Path, ReleaseRoot+"/") && (f.Path != helperAExe() || f.SHA256 != m5().HelperA) {
			return fmt.Errorf("unexpected installed release file %s", f.Path)
		}
		cur, ok := current[f.Path]
		if unhashedSecretInputs[f.Path] {
			if f.SHA256 != "" || !ok || cur.Kind != "file" {
				return fmt.Errorf("secret input differs from the installer contract: %s", f.Path)
			}
			m.InstallSecretInputs = append(m.InstallSecretInputs, f.Path)
			continue
		}
		if !hexPin.MatchString(f.SHA256) || !ok || cur.Kind != "file" {
			return fmt.Errorf("installed file has no recorded sha256 or is missing: %s", f.Path)
		}
		want := f.SHA256
		if c, isReplaced := replaced[f.Path]; isReplaced {
			if c.Installed != f.SHA256 {
				return fmt.Errorf("handoff backup of %s is not the installer's bytes", f.Path)
			}
			want = c.Target
		}
		if cur.SHA256 != want {
			return fmt.Errorf("installed file drifted since service-apply and the handoff: %s", f.Path)
		}
	}
	for p := range replaced {
		if !seen[p] {
			return fmt.Errorf("the handoff replaced a file the installer did not install: %s", p)
		}
	}
	helperBound := false
	for _, f := range done.Files {
		if f.Path == HelperConfig && f.SHA256 == m.HelperConfigSHA256 {
			helperBound = true
		}
	}
	return e.m5InstallTail(m, seen, helperBound)
}

// lossInstallBinding is m5InstallBinding on the accept-loss route: the
// installer's completion receipt is in the lab image, so every installed
// file is bound to the bytes of the reviewed service plan instead
// (lossInstallFiles); the rest is m5InstallBinding's (no handoff ran).
func (e *Env) lossInstallBinding(m *Manifest, planDigest string) error {
	if m5HandoffRan() {
		return errors.New("refusing: the accept-loss route binds no handoff")
	}
	seen, helperSHA, err := e.lossInstallFiles(m, planDigest)
	if err != nil {
		return err
	}
	m.InstallPlanSHA256 = planDigest
	m.M5.Handoff = nil
	return e.m5InstallTail(m, seen, seen[HelperConfig] && helperSHA == m.HelperConfigSHA256)
}

// m5InstallTail is the end of the install binding: the three units
// installed, the helper configuration the recorded one, the release root.
func (e *Env) m5InstallTail(m *Manifest, seen map[string]bool, helperBound bool) error {
	for _, u := range []string{NodeUnit, HelperUnit, NetworkUnit} {
		if !seen[UnitDir+"/"+u] {
			return fmt.Errorf("install journal does not record %s", u)
		}
	}
	if !helperBound || !m.HelperDelegated || !seen[HelperSmokeProfile] {
		return errors.New("helper configuration is not the one the install journal records")
	}
	hb, err := e.readSmall(HelperConfig)
	if err != nil {
		return err
	}
	if err = checkM5HelperConfig(hb); err != nil {
		return err
	}
	// The release root: release A as the installer made it (0755), release
	// B as the handoff made it (directory and binary 0555), nothing else.
	var release Inventory
	for _, en := range m.Entries {
		if en.Source == ReleaseRoot {
			release = en.Inventory
		}
	}
	a, b := "releases/"+m5().HelperA, "releases/"+m5().HelperB
	want := map[string]rule{".": dir(0, 0, 0o755), "releases": dir(0, 0, 0o755), a: dir(0, 0, 0o755), a + "/node-agent": pinned(file(0, 0, 0o555), m5().HelperA),
		b: dir(0, 0, 0o555), b + "/node-agent": pinned(file(0, 0, 0o555), m5().HelperB)}
	if !m5HandoffRan() {
		// No handoff: release A alone.
		delete(want, b)
		delete(want, b+"/node-agent")
	}
	if err = e.checkShape(ReleaseRoot, release, want); err != nil {
		return err
	}
	sort.Strings(m.InstallSecretInputs)
	if !reflect.DeepEqual(m.InstallSecretInputs, []string{ConfigRoot + "/ticket"}) {
		return errors.New("install journal secret inputs differ")
	}
	return nil
}

// m5RevokedMarker checks #472's revoked.json in the node state: the marker
// of this node, private to the node account.
func (e *Env) m5RevokedMarker() error {
	p := NodeState + "/revoked.json"
	r, err := e.fileRecord(p, ownerPolicy{uids: map[uint32]bool{NodeUID: true}, gids: map[uint32]bool{NodeGID: true}})
	if err != nil {
		return fmt.Errorf("revoked node has no revoked.json marker (#472): %w", err)
	}
	if r.Mode != 0o600 || r.Size > 4096 {
		return errors.New("revoked.json is not the node's private marker")
	}
	raw, err := e.readSmallBounded(p, r)
	if err != nil {
		return err
	}
	var mk struct {
		Version           int    `json:"version"`
		NodeID            string `json:"node_id"`
		CertificateSHA256 string `json:"certificate_sha256"`
		Path              string `json:"path"`
		ObservedAt        string `json:"observed_at"`
	}
	if err = strictDecode(raw, &mk); err != nil || mk.Version != 1 || mk.NodeID != ReservedNodeID || !hexPin.MatchString(mk.CertificateSHA256) || mk.ObservedAt == "" {
		return errors.New("revoked.json does not name this node")
	}
	return nil
}

// m5Stages binds the delivery, handoff and G4 fault work directories: root
// only, their sealed tools pinned, the handoff's staged targets and receipt
// exact, and the fault record cleared.
func (e *Env) m5CheckStage(source string, inv Inventory) error {
	s := m5()
	for rel, r := range inv {
		if r.UID != e.RootUID || r.Mode&0o022 != 0 {
			return fmt.Errorf("stage path is not root-protected: %s/%s", source, rel)
		}
	}
	need := func(rel string, kind string, mode uint32, sha string) error {
		r, ok := inv[rel]
		if !ok || r.Kind != kind || (mode != 0 && r.Mode != mode) || (sha != "" && r.SHA256 != sha) {
			return fmt.Errorf("stage path differs: %s/%s", source, rel)
		}
		return nil
	}
	only := func(allowed func(string) bool) error {
		for rel := range inv {
			if rel != "." && !allowed(rel) {
				return fmt.Errorf("unexpected stage path: %s/%s", source, rel)
			}
		}
		return nil
	}
	switch source {
	case s.DeliveryStage:
		if a := m5Abandon(); a != nil && a.Delivery != nil {
			return e.abandonDeliveryStage(source, inv, a)
		}
		for _, c := range []struct {
			rel, kind string
			mode      uint32
			sha       string
		}{{".", "dir", 0o700, ""}, {"checkpoint_transition_delivery.py", "file", 0o400, s.DeliveryToolSHA256}, {"inputs", "dir", 0o700, ""}, {"runs", "dir", 0o700, ""}} {
			if err := need(c.rel, c.kind, c.mode, c.sha); err != nil {
				return err
			}
		}
		return only(func(rel string) bool {
			return rel == "checkpoint_transition_delivery.py" || under(rel, "inputs") || under(rel, "runs")
		})
	case s.HandoffStage:
		w := "runs/" + s.HandoffWork
		for _, c := range []struct {
			rel, kind string
			mode      uint32
			sha       string
		}{{".", "dir", 0o700, ""}, {"checkpoint_transition_handoff.py", "file", 0o400, s.HandoffToolSHA256}, {"handoff.json", "file", 0o600, s.HandoffConfigSHA256},
			{"target", "dir", 0o700, ""}, {"target/" + NodeUnit, "file", 0, s.TargetNodeUnitSHA256}, {"target/" + HelperUnit, "file", 0, s.TargetHelperUnitSHA256},
			{"target/preflight.json", "file", 0o600, s.TargetPreflightSHA256}, {"runs", "dir", 0o700, ""}, {w, "dir", 0o700, ""}, {w + "/handoff.json", "file", 0o600, s.HandoffReceiptSHA256}} {
			if err := need(c.rel, c.kind, c.mode, c.sha); err != nil {
				return err
			}
		}
		return only(func(rel string) bool {
			switch rel {
			case "checkpoint_transition_handoff.py", "handoff.json", "target", "target/" + NodeUnit, "target/" + HelperUnit, "target/preflight.json", "runs", w, w + "/handoff.json",
				w + "/source-0", w + "/source-1", w + "/source-2", "runs/" + s.HandoffWork + ".run.stdout", "runs/" + s.HandoffWork + ".run.stderr":
				return true
			}
			return false
		})
	case s.FaultState:
		// The proof's record and every settled earlier record, each cleared;
		// nothing else in the directory.
		records, err := faultRecords(s)
		if err != nil {
			return err
		}
		if err := need(".", "dir", 0o700, ""); err != nil {
			return err
		}
		dirs := map[string]bool{}
		for _, fr := range records {
			rec := fr.Checkpoint
			dirs[rec] = true
			if err := need(rec, "dir", 0o700, ""); err != nil {
				return err
			}
			for _, f := range []string{"record", "owner.fsxattr", "owner.stat", "owner.children", "cleared"} {
				if err := need(rec+"/"+f, "file", 0, ""); err != nil {
					return fmt.Errorf("G4 fault record is not cleared or incomplete: %w", err)
				}
			}
			raw, err := e.readSmall(source + "/" + rec + "/record")
			if err != nil {
				return err
			}
			lines := map[string]bool{}
			for _, l := range strings.Split(string(raw), "\n") {
				lines[l] = true
			}
			if !lines["checkpoint="+rec] || !lines["owner="+fr.Owner] || !lines[fmt.Sprintf("project=%d", G4Project)] {
				return fmt.Errorf("G4 fault record %s names another checkpoint, owner or project", rec)
			}
		}
		// A record directory holds only fault-quota-set.sh's and
		// fault-quota-clear.sh's regular files: no subdirectory, symlink or
		// deeper path.
		return only(func(rel string) bool { return dirs[rel] || (dirs[filepath.Dir(rel)] && inv[rel].Kind == "file") })
	}
	return fmt.Errorf("unknown stage %s", source)
}

// m5RefuseCancellation is r4's first database read: a G18 cancellation is an
// escalation, reported before any r3 check (a canceled lineage also leaves the
// machine suspended with its holds, which r3 would refuse less clearly).
func (e *Env) m5RefuseCancellation(ctx context.Context) error {
	h, err := e.m5Host()
	if err != nil {
		return err
	}
	t, err := h.TransitionState(ctx)
	if err != nil {
		return err
	}
	return transitionCanceled(t)
}

// m5Plan runs every r4 plan check that r3 does not have.
func (e *Env) m5Plan(ctx context.Context, m *Manifest, d *m5DataFSReceipt) error {
	h, err := e.m5Host()
	if err != nil {
		return err
	}
	m.M5.DataFS = *d
	st, err := h.LabFS(ctx)
	if err != nil {
		return err
	}
	if coldForm() != nil {
		err = m5CheckColdStack(st, m.M5.Cold)
	} else {
		err = e.m5CheckLabStack(st, d)
	}
	if err != nil {
		return err
	}
	loss := m.M5.Cold != nil && m.M5.Cold.Loss != nil
	if !loss {
		m.M5.LabMount = st.Mounts[0]
	}
	m.M5.DataMount, m.M5.DataFree = st.DataMount, st.DataFree
	if m.M5.Image, m.M5.ImageDir, err = e.m5ImageRecords(); err != nil {
		return err
	}
	if loss {
		if err = e.lossImageIs(m.M5.Image, m.M5.Cold.Loss); err != nil {
			return fmt.Errorf("refusing: the lab image changed during plan: %w", err)
		}
	}
	if m.M5.LabRoot, err = e.inventoryRoot(labMount()); err != nil {
		return err
	}
	// The mount itself is proven by mountinfo (m5CheckLabStack); the root of
	// the fresh filesystem is root 0700 (data-fs chmod). On the accept-loss
	// route it is the empty mount point.
	if m.M5.LabRoot.Kind != "dir" || m.M5.LabRoot.UID != e.RootUID || m.M5.LabRoot.Mode != 0o700 {
		return errors.New("the lab filesystem root is not root 0700")
	}
	var specials []SpecialFile
	if loss {
		// Nothing of the lab filesystem is visible or read: the binding is
		// the empty mount point, re-checked at every later inventory.
		if m.M5.LabFS, err = e.inventory(labMount(), e.labPolicy(), false); err != nil {
			return err
		}
		if !reflect.DeepEqual(m.M5.LabFS, Inventory{".": m.M5.Cold.MountPoint}) {
			return errors.New("refusing: the lab mount point changed during plan")
		}
	} else {
		if m.M5.LabFS, specials, err = e.labInventory(nil); err != nil {
			return err
		}
		if err = e.m5CheckLabFS(m.M5.LabFS, m.M5.LabFS); err != nil {
			return err
		}
	}
	// The forwarding journal on the lab filesystem: the prepared same-boot
	// journal and nothing else.
	for k := range m.M5.LabFS {
		if strings.HasPrefix(k, "service-network/") && k != "service-network/"+BootID && k != "service-network/"+BootID+"/intent.json" && k != "service-network/"+BootID+"/complete.json" {
			return fmt.Errorf("unexpected network journal path: %s", k)
		}
	}
	if m.M5.Transition, err = h.TransitionState(ctx); err != nil {
		return err
	}
	if err = transitionCanceled(m.M5.Transition); err != nil {
		return err
	}
	if err = m5TransitionSettled(m.M5.Transition); err != nil {
		return err
	}
	if m.M5.Transition != m5().Transition {
		b, _ := json.Marshal(m.M5.Transition)
		return fmt.Errorf("refusing: the transition lifecycle in the database differs from the installation's recorded run: %s", b)
	}
	if m.M5.NodeDetail, err = h.UnitDetail(ctx, NodeUnit); err != nil {
		return err
	}
	if c := coldForm(); c != nil {
		// The post-reset form: the revoked node's unit never started on this
		// boot (its revoke, M5-H7 at M-C r2, reached the agent: #472's
		// marker in the node state, read on the read-only mount).
		if m.Revocation != RevocationRevoked || !cleanlyStopped(m.Units[NodeUnit]) || !neverStarted(m.M5.NodeDetail) {
			b, _ := json.Marshal(m.M5.NodeDetail)
			return fmt.Errorf("refusing: the revoked node unit is not inactive/dead with no exec record on boot %s: %s", runBootID(), b)
		}
		m.M5.RevokedExit = RevokedExitCold
		if !loss {
			if err = e.m5RevokedMarker(); err != nil {
				return err
			}
			m.M5.RevokedSeen = true
		}
		// The accept-loss route: revoked.json is in the unread image; the
		// CP's Revoked row (checkControlPlane) carries the revocation.
	} else if f := deadNodeForm(); m.Revocation == RevocationRevoked && f != nil && m.Units[NodeUnit].ActiveState == "failed" {
		// The w5-i2 dead node form (m5_dead_node.go): a CP-only revoke of
		// an agent whose certificate expired; no exit 77, no marker.
		if m.M5.DeadNode, err = e.deadNodePlan(ctx, m.Units[NodeUnit], m.M5.NodeDetail, f); err != nil {
			return err
		}
		m.M5.RevokedExit = RevokedExitDead
	} else if m.Revocation == RevocationRevoked {
		// #472: a revoked agent exits 77 (code 1 = exited, status 77), which
		// the unit counts as success (SuccessExitStatus) and never restarts.
		// Result=success alone also fits a node stopped by SIGTERM.
		d := m.M5.NodeDetail
		if m.M5.RevokedExit = revokedNodeExit(d); !cleanlyStopped(m.Units[NodeUnit]) || m.M5.RevokedExit == "" {
			b, _ := json.Marshal(d)
			return fmt.Errorf("revoked node unit is not inactive after a clean exit 77 (Result=success, NRestarts=0), nor in systemd's collected form (no exec status, Result=success): %s", b)
		}
		if err = e.m5RevokedMarker(); err != nil {
			return err
		}
		m.M5.RevokedSeen = true
	}
	for _, en := range m.Entries {
		for _, stage := range m5LabStages() {
			if en.Source == stage {
				if err = e.m5CheckStage(stage, en.Inventory); err != nil {
					return err
				}
			}
		}
	}
	m.M5.FaultRecord = faultRecordPath(m5())
	m.M5.FaultSettled = faultSettledPaths(m5())
	if a := m5Abandon(); a != nil {
		if !a.stagesRan() {
			if err = e.abandonNoStages(a); err != nil {
				return err
			}
		}
		return e.abandonPlan(ctx, m, specials)
	}
	return nil
}

// m5TransitionSettled is transitionSettled, or its abandon variant.
func m5TransitionSettled(t TransitionState) error {
	if m5Abandon() != nil {
		return abandonTransitionSettled(t)
	}
	return transitionSettled(t)
}

// revokedNodeExit is how a revoked node unit may have ended (#472: the agent
// exits 77 after a verified revocation; the unit lists 77 in
// SuccessExitStatus and RestartPreventExitStatus):
//
//   - "exit-77": systemd still holds the exit (Result=success, ExecMainCode
//     1 = exited, status 77, no restart);
//   - "collected": systemd garbage-collected the unit after it went inactive
//     and reloads it with no exec status at all (ExecMainCode, Status, PID
//     and start time 0; Result=success; NRestarts=0). M-A (22 November) saw
//     this: the revoked node unit is disabled and nothing references it, so
//     from about 80 s after the revoke `systemctl show` printed an empty
//     ExecMainStartTimestamp. That form cannot show status 77; revoked.json
//     (the agent writes it only after a verified revocation, before exiting)
//     and the control plane's Revoked row (checkControlPlane) carry the
//     revocation, and a failed or restarting unit is never collected (the
//     installed unit sets no CollectMode; systemd's default, inactive, keeps
//     a failed unit loaded). With the marker present every later start
//     exits 77 before any control-plane call, so the form cannot hide an
//     agent that would come back.
//
// Every other form ("" here) refuses: a recorded exit 0 or signal, a restart.
func revokedNodeExit(d UnitDetail) string {
	if d.Result != "success" || d.NRestarts != 0 {
		return ""
	}
	switch {
	case d.ExecMainCode == 1 && d.ExecMainStatus == 77:
		return "exit-77"
	case d.ExecMainCode == 0 && d.ExecMainStatus == 0 && d.ExecMainPID == 0 && d.ExecMainStartMonotonic == 0:
		return "collected"
	}
	return ""
}

// m5Units restricts the r3 plan forms for the M5 node: #472's agent leaves
// a revoked unit inactive/dead, never failed or restarting. The one
// exception is an abandon shape's dead node form (w5-i2): failed/failed with
// no process, its exit record and the CP evidence checked by deadNodePlan.
func m5NodeUnitAccepted(u UnitState, revoked bool) bool {
	return running(u) || (revoked && cleanlyStopped(u)) || (revoked && deadNodeForm() != nil && deadNodeUnit(u))
}

// m5ManifestConsistent re-checks at apply what plan bound for M5.
func m5ManifestConsistent(m *Manifest) bool {
	s, x := m5(), m.M5
	if x.DataFS.LoopDevice != s.LoopDevice || x.DataFS.Image != s.Image || x.DataFS.ImageBytes != s.ImageBytes || x.DataFS.BootID != BootID || x.DataFS.MountID != s.LabMountID {
		return false
	}
	if !coldConsistent(x) {
		return false
	}
	if x.Cold != nil {
		// The read-only attach of the post-reset form (coldConsistent).
		if x.LabMount.Source != x.Cold.LoopDevice || x.DataMount.Source != s.SharedSource {
			return false
		}
	} else if x.LabMount.MountID != x.DataFS.MountID || x.LabMount.Source != s.LoopDevice || x.DataMount.Source != s.SharedSource {
		return false
	}
	handoffs := 3
	if !m5HandoffRan() {
		handoffs = 0
	}
	if !abandonConsistent(x) || !liveVMMConsistent(x) || !transitioningConsistent(x) || !stagedVMCTLConsistent(x) {
		return false
	}
	if x.Transition != s.Transition || transitionCanceled(x.Transition) != nil || m5TransitionSettled(x.Transition) != nil || len(x.Handoff) != handoffs || x.Image.Size != s.ImageBytes || x.Image.Kind != "file" || x.ImageDir.Kind != "dir" || x.LabFS == nil {
		return false
	}
	revoked := m.Revocation == RevocationRevoked
	if x.Cold != nil {
		if !revoked || x.RevokedExit != RevokedExitCold || x.RevokedSeen != (x.Cold.Loss == nil) || !neverStarted(x.NodeDetail) || x.DeadNode != nil {
			return false
		}
	} else if x.DeadNode != nil {
		if !revoked || x.RevokedExit != RevokedExitDead || x.RevokedSeen || !deadNodeConsistent(m) {
			return false
		}
	} else if (revoked && x.RevokedExit != revokedNodeExit(x.NodeDetail)) || (revoked && x.RevokedExit == "") || (!revoked && x.RevokedExit != "") || revoked != x.RevokedSeen {
		return false
	}
	if x.FaultRecord != faultRecordPath(s) || (x.FaultRecord == "" && (m5Abandon() == nil || m5Abandon().stagesRan())) || !reflect.DeepEqual(x.FaultSettled, faultSettledPaths(s)) {
		return false
	}
	for _, c := range x.Handoff {
		if !hexPin.MatchString(c.Installed) || !hexPin.MatchString(c.Target) {
			return false
		}
	}
	return true
}

// abandonDeliveryStage binds the delivery stage exactly as the abandoned
// windows left it (AbandonSpec.Delivery): the sealed wrapper, every uploaded
// input by name and digest, and every run by name with each of its files;
// the receipt, the delivery config, the input copy, the original unit and
// the CLI output pinned to the bytes deliver.sh printed, and each receipt a
// restored run of its command whose CLI exited 1, or, for a Passed run,
// exited 0 with exactly its output. Any other path refuses.
func (e *Env) abandonDeliveryStage(source string, inv Inventory, a *AbandonSpec) error {
	s, d := m5(), a.Delivery
	file := func(sha string) stageRule { return stageRule{"file", 0, sha} }
	want := map[string]stageRule{
		".":                                 {"dir", 0o700, ""},
		"checkpoint_transition_delivery.py": {"file", 0o400, s.DeliveryToolSHA256},
		"inputs":                            {"dir", 0o700, ""},
		"runs":                              {"dir", 0o700, ""},
	}
	for name, sha := range d.Inputs {
		want["inputs/"+name] = file(sha)
	}
	for _, r := range d.Runs {
		w := "runs/" + r.Name
		want[w] = stageRule{"dir", 0, ""}
		want[w+"/receipt.json"] = file(r.ReceiptSHA256)
		want[w+"/original-unit"] = file(r.NodeUnitSHA256)
		if r.Passed {
			if r.ErrorSHA256 != emptySHA256 || !sha256Hex.MatchString(r.OutputSHA256) || r.OutputBytes <= 0 {
				return fmt.Errorf("refusing: the passed delivery run %s binds no output or an error (abandon %s)", r.Name, a.Name)
			}
			want[w+"/output.json"] = file(r.OutputSHA256)
		} else {
			want[w+"/output.json"] = file(emptySHA256)
		}
		want[w+"/error.txt"] = file(r.ErrorSHA256)
		if r.Input != "" {
			sha, ok := d.Inputs[r.Input]
			if !ok {
				return fmt.Errorf("refusing: delivery run %s names an unbound input %s (abandon %s)", r.Name, r.Input, a.Name)
			}
			want[w+"/input.json"] = file(sha)
		}
		want[w+".delivery.json"] = file(r.ConfigSHA256)
		want[w+".deliver.stdout"] = file("")
		want[w+".deliver.stderr"] = file("")
	}
	for rel, r := range inv {
		c, ok := want[rel]
		if !ok {
			return fmt.Errorf("refusing: unexpected delivery stage path %s/%s (abandon %s binds the stage exactly)", source, rel, a.Name)
		}
		if r.Kind != c.kind || (c.mode != 0 && r.Mode != c.mode) || (c.sha != "" && r.SHA256 != c.sha) {
			return fmt.Errorf("refusing: delivery stage path differs: %s/%s (abandon %s)", source, rel, a.Name)
		}
	}
	for rel := range want {
		if _, ok := inv[rel]; !ok {
			return fmt.Errorf("refusing: delivery stage path missing: %s/%s (abandon %s)", source, rel, a.Name)
		}
	}
	// Each receipt is a restored run of its command on its node unit, the
	// CLI exited 1 (code 1 = exited, status 1), and its output record is the
	// files beside it. The digests above already bind the bytes; this states
	// what they are.
	for _, r := range d.Runs {
		p := source + "/runs/" + r.Name + "/receipt.json"
		raw, err := e.readSmallBounded(p, inv["runs/"+r.Name+"/receipt.json"])
		if err != nil {
			return err
		}
		var rc struct {
			Version        int    `json:"version"`
			Command        string `json:"command"`
			Stage          string `json:"stage"`
			DaemonRestored bool   `json:"daemon_restored"`
			NodeUnitSHA256 string `json:"node_unit_sha256"`
			CLIExit        struct {
				Code   string `json:"ExecMainCode"`
				Status string `json:"ExecMainStatus"`
				Result string `json:"Result"`
			} `json:"cli_exit"`
			Output map[string]struct {
				Bytes  int64  `json:"bytes"`
				SHA256 string `json:"sha256"`
			} `json:"output"`
		}
		if err = json.Unmarshal(raw, &rc); err != nil {
			return fmt.Errorf("delivery receipt %s: %w", p, err)
		}
		out, errf := rc.Output["output.json"], rc.Output["error.txt"]
		status, result, outSHA, outBytes, form := "1", "exit-code", emptySHA256, int64(0), "exited 1"
		if r.Passed {
			status, result, outSHA, outBytes, form = "0", "success", r.OutputSHA256, r.OutputBytes, "exited 0 with its output"
		}
		if rc.Version != 1 || rc.Command != r.Command || rc.Stage != "restored" || !rc.DaemonRestored || rc.NodeUnitSHA256 != r.NodeUnitSHA256 ||
			rc.CLIExit.Code != "1" || rc.CLIExit.Status != status || rc.CLIExit.Result != result || len(rc.Output) != 2 ||
			out.SHA256 != outSHA || out.Bytes != outBytes || out.Bytes != inv["runs/"+r.Name+"/output.json"].Size || errf.SHA256 != r.ErrorSHA256 || errf.Bytes != inv["runs/"+r.Name+"/error.txt"].Size {
			return fmt.Errorf("refusing: delivery receipt %s is not a restored %s run whose CLI %s (abandon %s)", p, r.Command, form, a.Name)
		}
	}
	return nil
}

// stageRule is one exactly bound stage path: its kind, its mode (0: any
// root-protected mode) and its SHA-256 ("": not pinned).
type stageRule struct {
	kind string
	mode uint32
	sha  string
}

// emptySHA256 is the SHA-256 of no bytes (an empty output.json).
const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
