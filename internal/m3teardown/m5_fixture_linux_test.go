//go:build linux

package m3teardown

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// fakeLab is the fake host's lab filesystem stack: mount, loop device, data
// XFS free space, quota rows, persistent records, unit details and the
// transition rows.
type fakeLab struct {
	mounted    bool
	attached   bool
	device     string // the attached loop device ("" = the data-fs one)
	extraLoops []string
	discard    string
	backing    string
	mountID    string
	// dataMountID and dataDevice, when set, replace the data XFS mount's
	// pinned ID and device.
	dataMountID string
	dataDevice  string
	dataOptions []string
	nested      []string
	projectRows []string
	persistent  []string
	busy        bool
	// detachKeeps: losetup -d exits 0 but the device stays (the kernel's
	// autoclear of a device still in use).
	detachKeeps bool
	holder      bool // a holder keeps the image's blocks after the unlink
	freeBase    uint64
	details     map[string]UnitDetail
	helperClose UnitDetail
	transition  TransitionState
	// transitionReads counts TransitionState calls; afterRead, when set,
	// runs after each read (a row committed between two reads).
	transitionReads int
	afterRead       func(*fakeLab)
	unmounts        int
	detaches        int
	// The abandon mode: the open rows AbandonState returns, the skip list
	// WorkspaceDrainedExcept saw and its answer, and RuntimeDrained's
	// answer when set (the product drain at 03).
	abandon        AbandonCP
	abandonReads   int
	exceptSkips    [][]string
	exceptHeld     []string
	exceptErr      error
	runtimeDrained func() error
	// onStop runs after the fake stop of a unit (the w3pp-e4 helper's
	// shutdown fence of its live VMM).
	onStop map[string]func()
	// The dead node form: the evidence DeadNodeState returns and its reads.
	deadNode      DeadNodeEvidence
	deadNodeReads int
	// The post-reset form (w3pp-e4-cold): the image's tree while nothing
	// mounts it (coldImage, a fake path), the device the read-only attach
	// returns, whether the loop is read-only and the mount's options; the
	// attach and mount calls, and errors to inject into them.
	coldImage      string
	coldDevice     string
	readOnly       bool
	roMount        bool
	attaches       int
	mounts         int
	attachErr      error
	attachDevice   string // what losetup prints ("" = coldDevice)
	mountErr       error
	afterAttach    func(*fakeLab)
	afterMount     func(*fakeLab)
	coldLog        *LabLog
	coldFwd        json.RawMessage
	coldFwdErr     error
	coldFwdReads   int
	drainExcept    [][]string
	drainExceptOn  []string
	drainExceptErr error
	// The accept-loss route's runtime residue check: its calls and answer.
	residueReads int
	residueErr   error
	// releaseAfter: losetup -d succeeds, but the kernel finishes the detach
	// only after this many more LabFS reads (the asynchronous autoclear);
	// releasePending counts down the current detach's reads.
	releaseAfter   int
	releasePending int
	// labReads counts LabFS calls; logReads LabLog calls.
	labReads int
	logReads int
	// The transitioning shape (w5ppp-i5): the staged allocation the staged
	// forwarding check reports (nil: none), its answers, the skips the
	// staged drain saw, the releases, and the runtime cgroups by path.
	staged          *StagedNetwork
	stagedErr       error
	stagedChecks    int
	stagedSkips     [][]string
	stagedOn        []string
	stagedDrainErr  error
	stagedReleases  int
	stagedReleaseOK bool
	releaseErr      error
	onRelease       func()
	// releaseKeepsLink: the release leaves the host end on the host (the
	// unmodified forwarding check must then refuse).
	releaseKeepsLink bool
	cgroups          map[string]CgroupState
}

func (h *fakeHost) RuntimeResidueAbsent(context.Context) error {
	h.lab.residueReads++
	return h.lab.residueErr
}

// coldMountedID is the fake read-only mount's ID on the new boot.
const coldMountedID = "31"

func (h *fakeHost) AttachLabReadOnly(context.Context) (string, error) {
	l := h.lab
	l.attaches++
	if l.attached {
		return "", errors.New("losetup: image busy")
	}
	if l.attachErr != nil {
		return "", l.attachErr
	}
	dev := l.coldDevice
	if dev == "" {
		dev = "/dev/loop5"
	}
	l.attached, l.backing, l.readOnly, l.device = true, m5().Image, true, dev
	if l.afterAttach != nil {
		l.afterAttach(l)
	}
	if l.attachDevice != "" {
		return l.attachDevice, nil
	}
	return dev, nil
}

func (h *fakeHost) MountLabReadOnly(_ context.Context, dev string) error {
	l := h.lab
	l.mounts++
	if l.mountErr != nil {
		return l.mountErr
	}
	if !l.attached || dev != l.device || l.mounted {
		return errors.New("mount: wrong device or already mounted")
	}
	if err := os.Remove(h.env.path(labMount())); err != nil {
		return err
	}
	if err := os.Rename(h.env.path(l.coldImage), h.env.path(labMount())); err != nil {
		return err
	}
	l.mounted, l.roMount, l.mountID = true, true, coldMountedID
	if l.afterMount != nil {
		l.afterMount(l)
	}
	return nil
}

func (h *fakeHost) LabLog(_ context.Context, dev string) (LabLog, error) {
	h.lab.logReads++
	if !h.lab.attached || dev != h.lab.device {
		return LabLog{}, errors.New("xfs_logprint: no such device")
	}
	if h.lab.coldLog != nil {
		return *h.lab.coldLog, nil
	}
	return LabLog{Tail: "1516", Head: "1520", State: "DIRTY", Transactions: 2, SuperblockItems: 2}, nil
}

func (h *fakeHost) ForwardingNotPreparedAfterReboot(context.Context) (json.RawMessage, error) {
	h.lab.coldFwdReads++
	if h.lab.coldFwdErr != nil {
		return nil, h.lab.coldFwdErr
	}
	return h.lab.coldFwd, nil
}

func (h *fakeHost) RuntimeDrainedExcept(_ context.Context, skip []string, held string) error {
	h.lab.drainExcept = append(h.lab.drainExcept, append([]string(nil), skip...))
	h.lab.drainExceptOn = append(h.lab.drainExceptOn, held)
	return h.lab.drainExceptErr
}

func (h *fakeHost) DeadNodeState(context.Context) (DeadNodeEvidence, error) {
	if !h.catalog.DatabaseExists {
		return DeadNodeEvidence{}, errors.New("database missing")
	}
	h.lab.deadNodeReads++
	return h.lab.deadNode, nil
}

func (h *fakeHost) AbandonState(context.Context) (AbandonCP, error) {
	if !h.catalog.DatabaseExists {
		return AbandonCP{}, errors.New("database missing")
	}
	h.lab.abandonReads++
	return h.lab.abandon, nil
}

func (h *fakeHost) WorkspaceDrainedExcept(_ context.Context, skip []string, held string) error {
	h.lab.exceptSkips = append(h.lab.exceptSkips, append([]string(nil), skip...))
	h.lab.exceptHeld = append(h.lab.exceptHeld, held)
	return h.lab.exceptErr
}

func (h *fakeHost) LabFS(context.Context) (LabFSState, error) {
	l := h.lab
	l.labReads++
	if l.releasePending > 0 {
		// The detach completes after this many reads.
		if l.releasePending--; l.releasePending == 0 {
			l.attached = false
		}
	}
	s := LabFSState{Nested: l.nested, ProjectRows: l.projectRows, Persistent: l.persistent, LoopDiscard: l.discard,
		DataMounts: 1, DataMount: LabMount{MountID: m5().DataMountID, Device: m5().DataDevice, Source: m5().SharedSource, FSType: "xfs", Options: []string{"rw", "relatime"}, SuperOptions: []string{"rw", "prjquota"}}}
	dev := l.device
	if dev == "" {
		dev = m5().LoopDevice
	}
	if l.mounted && l.roMount {
		s.Mounts = []LabMount{{MountID: l.mountID, Device: "7:5", Source: dev, FSType: "xfs", Options: []string{"ro", "nosuid", "nodev", "noexec", "relatime"}, SuperOptions: []string{"ro", "attr2", "inode64", "logbufs=8", "logbsize=32k", "norecovery"}}}
	} else if l.mounted {
		s.Mounts = []LabMount{{MountID: l.mountID, Device: "7:1", Source: dev, FSType: "xfs", Options: []string{"rw", "relatime"}, SuperOptions: []string{"rw", "attr2", "inode64", "prjquota"}}}
	}
	// LabFS reads the sysfs of the device it is bound to (labLoopDevice).
	if l.attached && labLoopDevice() == dev {
		s.LoopBacking = l.backing
		if l.readOnly {
			s.LoopReadOnly = "1"
		} else {
			s.LoopReadOnly = "0"
		}
	}
	if l.attached && l.backing == m5().Image {
		s.LoopsForImage = []string{dev}
	}
	if l.dataMountID != "" {
		s.DataMount.MountID = l.dataMountID
	}
	if l.dataDevice != "" {
		s.DataMount.Device = l.dataDevice
	}
	if l.dataOptions != nil {
		s.DataMount.Options = l.dataOptions
	}
	s.LoopsForImage = append(s.LoopsForImage, l.extraLoops...)
	sort.Strings(s.LoopsForImage)
	s.DataFree = l.freeBase
	if ok, _ := exists(h.env.path(m5().Image)); !ok && !l.holder {
		s.DataFree += uint64(m5().ImageBytes)
	}
	return s, nil
}

// fakeUnmounted is where the fake moves the lab filesystem's tree when it
// "unmounts" it, so the mount point shows its empty underlying directory.
const fakeUnmounted = "/fake-unmounted-lab-fs"

func (h *fakeHost) UnmountLab(context.Context) error {
	l := h.lab
	if l.busy {
		return errors.New("umount: target is busy")
	}
	if !l.mounted {
		return errors.New("umount: not mounted")
	}
	l.unmounts++
	to := fakeUnmounted
	if l.coldImage != "" {
		// The post-reset fixture: the tree goes back into the image.
		to = l.coldImage
	}
	if err := os.Rename(h.env.path(labMount()), h.env.path(to)); err != nil {
		return err
	}
	if err := os.Mkdir(h.env.path(labMount()), 0o700); err != nil {
		return err
	}
	l.mounted = false
	return nil
}

func (h *fakeHost) DetachLoop(context.Context) error {
	dev := h.lab.device
	if dev == "" {
		dev = m5().LoopDevice
	}
	if !h.lab.attached || labLoopDevice() != dev {
		return errors.New("losetup: no such device")
	}
	if h.lab.mounted {
		return errors.New("losetup: device busy")
	}
	if h.lab.detachKeeps {
		return nil
	}
	h.lab.detaches++
	if h.lab.releaseAfter > 0 {
		// The kernel's detach is still pending: the device stays visible.
		h.lab.releasePending = h.lab.releaseAfter
		return nil
	}
	h.lab.attached = false
	return nil
}

func (h *fakeHost) UnitDetail(_ context.Context, unit string) (UnitDetail, error) {
	if d, ok := h.lab.details[unit]; ok {
		return d, nil
	}
	return UnitDetail{Result: "success"}, nil
}

func (h *fakeHost) TransitionState(context.Context) (TransitionState, error) {
	if !h.catalog.DatabaseExists {
		return TransitionState{}, errors.New("database missing")
	}
	t := h.lab.transition
	h.lab.transitionReads++
	if h.lab.afterRead != nil {
		h.lab.afterRead(h.lab)
	}
	return t, nil
}

// m5Fixture is the r3 fixture extended to the M5 installation as the G3
// tool, the handoff and the transition lifecycle leave it.
type m5Fixture struct {
	*fixture
	spec *M5Spec
	// the handoff's installer and target bytes of the three replaced files
	installed, target map[string]string
}

func useM5(t *testing.T) *M5Spec {
	t.Helper()
	// The installation the command binds (the W2‴ reinstall), so the r4
	// paths run over its names: anchors, stage, tool directory, database.
	in := *CurrentM5
	spec := *in.M5
	// The fixture builds the pending values itself (the handoff stage, the
	// proof's G4 record, the transition rows), so nothing is pending here.
	spec.Pending = nil
	// The pending fields the fixture does not compute (its hashes are
	// written by writeStages) get fixture values, so no stand-in is left
	// (m5Unpinned refuses one even with Pending empty).
	spec.FaultCheckpoint, spec.FaultOwner = "0f1e2d3c4b5a69788796a5b4c3d2e1f0", "a0b1c2d3e4f5061728394a5b6c7d8e9f"
	spec.HandoffStage, spec.HandoffWork = LabRoot+"/m5-handoff-407fc408-20261123", "handoff"
	spec.DeliveryStage = LabRoot + "/m5-delivery-ec0c3532-20261123"
	// One settled earlier record, as W3b left the first install: the
	// settled-record paths (and the two-owner drain) stay covered even
	// though the W2′ install starts with none.
	if len(spec.FaultSettled) == 0 {
		spec.FaultSettled = []FaultRecord{{Checkpoint: "1e2d3c4b5a69788796a5b4c3d2e1f00f", Owner: "b1c2d3e4f5061728394a5b6c7d8e9fa0"}}
	}
	in.M5 = &spec
	in.ReceiptPrefixes = map[string]string{}
	for k, v := range CurrentM5.ReceiptPrefixes {
		in.ReceiptPrefixes[k] = v
	}
	useInstall(t, &in)
	return &spec
}

func newM5Fixture(t *testing.T) *m5Fixture {
	t.Helper()
	return newM5FixtureWith(t, useM5)
}

// newM5FixtureWith builds the M5 fixture (the handoff A -> B included) over
// the installation use selects: the success path's (useM5) or the W5
// abandon shape's, which went through the same handoff (useM5W5Abandon).
func newM5FixtureWith(t *testing.T, use func(*testing.T) *M5Spec) *m5Fixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root required for ownership fixtures; run in the bounded Linux container")
	}
	use(t)
	f := newFixtureCP(t, labCPID)
	s := selected.M5 // the fixture's copy (newFixtureCP copied the Installation, sharing this spec)
	mf := &m5Fixture{fixture: f, spec: s, installed: map[string]string{}, target: map[string]string{}}
	// Release A is what the fixture installed (node-agent-binary); B is the
	// handoff target.
	s.HelperA = NodeAgentSHA256
	s.HelperB = digest([]byte("node-agent-binary-B"))
	f.host.exeSHA[nodePID], f.host.exeSHA[helperPID] = s.HelperB, s.HelperB
	ids := serviceIdentities(f.cp, true)
	for pid, unit := range map[int]string{nodePID: NodeUnit, helperPID: HelperUnit} {
		p := f.host.procs[pid]
		p.Exe, p.Cmdline = ids[unit].Exe, ids[unit].Cmdline
		f.host.procs[pid] = p
	}
	f.host.lab = &fakeLab{mounted: true, attached: true, discard: "0", backing: s.Image, mountID: s.LabMountID, freeBase: 20 << 30,
		details: map[string]UnitDetail{NodeUnit: {Result: "success", ExecMainCode: 1, ExecMainStatus: 77}, HelperUnit: {Result: "success", ExecMainCode: 1}}, transition: s.Transition}

	// Inputs: release A and B, the candidate, Firecracker.
	f.dir(m5ReleaseB()+"/extracted/bin", 0o755)
	f.file(m5ReleaseB()+"/extracted/bin/node-agent", "node-agent-binary-B", 0o755)
	f.dir(DataRoot+"/linux-images", 0o755)
	f.dir(m5Candidate(), 0o700)
	f.file(m5Candidate()+"/root.ext4", "root image", 0o644)
	f.dir(m5Firecracker(), 0o755)
	f.file(m5Firecracker()+"/"+FirecrackerName, "firecracker", 0o755)

	// The lab filesystem: the image copies (the rest is the r3 fixture's
	// runtime root and the product state, which the M5 layout puts here).
	cand := labMount() + "/" + labCandidateRel()
	f.dir(labMount()+"/linux-images", 0o700)
	f.dir(cand, 0o700)
	s.RootSHA256 = f.file(cand+"/root.ext4", "m5 root image", 0o400)
	s.DataSHA256 = f.file(cand+"/data.ext4", "m5 data image", 0o400)
	f.chown(NodeState, NodeUID, NodeGID)
	f.dir(ServiceJournal, 0o700)
	// The image on the data XFS, sparse here (never read).
	f.dir(s.ImageDir, 0o700)
	img, err := os.OpenFile(f.env.path(s.Image), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err = img.Truncate(s.ImageBytes); err != nil {
		t.Fatal(err)
	}
	img.Close()
	os.Chmod(f.env.path(s.Image), 0o600)

	// Network configuration: the installer data_dir is the lab mount.
	planSHA := strings.Repeat("c", 64)
	netSHA := f.file(NetworkConfig, `{"version":1,"data_dir":"`+labMount()+`","plan_sha256":"`+planSHA+`"}`, 0o600)
	helperSHA := f.file(HelperConfig, m5HelperJSON(s), 0o600)
	// The handoff: units and preflight replaced by the target bytes.
	f.file(ConfigRoot+"/preflight.json", `{"artifacts":[{"kind":"node-agent","sha256":"A"}]}`, 0o600)
	for _, p := range []string{UnitDir + "/" + NodeUnit, UnitDir + "/" + HelperUnit, ConfigRoot + "/preflight.json"} {
		raw, _ := os.ReadFile(f.env.path(p))
		mf.installed[p] = digest(raw)
	}
	mf.target[UnitDir+"/"+NodeUnit] = f.file(UnitDir+"/"+NodeUnit, "[Unit]\nnode B\n", 0o644)
	mf.target[UnitDir+"/"+HelperUnit] = f.file(UnitDir+"/"+HelperUnit, "[Unit]\nhelper B\n", 0o644)
	mf.target[ConfigRoot+"/preflight.json"] = f.file(ConfigRoot+"/preflight.json", `{"artifacts":[{"kind":"node-agent","sha256":"B"}]}`, 0o600)
	s.TargetNodeUnitSHA256, s.TargetHelperUnitSHA256, s.TargetPreflightSHA256 = mf.target[UnitDir+"/"+NodeUnit], mf.target[UnitDir+"/"+HelperUnit], mf.target[ConfigRoot+"/preflight.json"]
	// Release B, as the handoff wrote it.
	f.dir(filepath.Dir(helperBExe()), 0o755)
	f.file(helperBExe(), "node-agent-binary-B", 0o555)
	os.Chmod(f.env.path(filepath.Dir(helperBExe())), 0o555)

	// The step-03 vmctl staged beside r4 (teardown-stage.sh WHAT=vmctl),
	// for the binding that runs it (the W6 resume).
	if TakesStagedVMCTL() {
		mf.stageVMCTL("vmctl-binary-from-the-fix-merge")
	}

	// The REV_S5 helper's guest console tail (N1), as W3⁗-W5⁗ leave it.
	if consoleTail() {
		mf.writeConsoleTail()
	}

	// complete.json: the installer's bytes, with the G2 policy.
	mf.writeCompletion(planSHA, netSHA, helperSHA, nil)
	mf.writeStages()
	mf.writeM5Receipts()
	f.writeJournal(ExpectedJournal())

	// Revoked by #472: the node unit is inactive after exit 77, with the
	// marker in the node state.
	f.revokedNodeDown("inactive", "dead")
	f.file(NodeState+"/revoked.json", `{"version":1,"node_id":"`+ReservedNodeID+`","certificate_sha256":"`+strings.Repeat("d", 64)+`","path":"`+NodeState+`/identity.json","observed_at":"2026-11-20T12:00:00Z"}`, 0o600)
	f.chown(NodeState+"/revoked.json", NodeUID, NodeGID)
	return mf
}

// Console tail fixture names: the proof's fleet owner with three runtimes
// (the source machine's tail rotated once, the successor's, and the empty
// tail a launch refused before its spawn leaves, N12), and a non-fleet
// "base" owner.
const (
	consoleOwner     = "4e17ad4dd623897b8245f42335ccc7c9"
	consoleSource    = "85953374cbc838f3298516bfaba61ff1"
	consoleSuccessor = "8f6031a36244d5309715b25455eb6fdf"
	consoleRefused   = "32e8d6cd553ac6d373f776401257c321"
)

// writeConsoleTail writes the tail tree a REV_S5 helper (User=root,
// Group=61002) leaves: root:61002 0700 directories, root:61002 0600 files of
// at most 32 KiB.
func (mf *m5Fixture) writeConsoleTail() {
	f := mf.fixture
	f.dir(HelperConsoleRoot, 0o700)
	f.dir(HelperConsole, 0o700)
	own := HelperConsole + "/" + consoleOwner
	f.dir(own, 0o700)
	f.dir(HelperConsole+"/base", 0o700)
	for _, p := range []string{
		HelperConsoleRoot, HelperConsole, own, HelperConsole + "/base",
		f.fileAt(own+"/"+consoleSource+".log.1", strings.Repeat("[    0.000000] Linux version\\x1b[0m\n", 800)),
		f.fileAt(own+"/"+consoleSource+".log", "agents-cloud guest agent ready\n"),
		f.fileAt(own+"/"+consoleSuccessor+".log", "resumed from checkpoint\n"),
		f.fileAt(own+"/"+consoleRefused+".log", ""),
		f.fileAt(HelperConsole+"/base/"+consoleSource+".log", "qualification\n"),
	} {
		f.chown(p, 0, NodeGID)
	}
}

// stageVMCTL writes the staged step-03 vmctl as teardown-stage.sh WHAT=vmctl
// leaves it (root:root 0500 single-link in the root 0700 teardown-r4/) and
// makes its digest the plan's pin.
func (mf *m5Fixture) stageVMCTL(content string) {
	f := mf.fixture
	f.dir(filepath.Dir(StagedVMCTL), 0o700)
	f.vmctlSHA = f.file(StagedVMCTL, content, 0o500)
}

// fileAt writes a 0600 file and returns its path.
func (f *fixture) fileAt(p, content string) string {
	f.file(p, content, 0o600)
	return p
}

func m5HelperJSON(s *M5Spec) string {
	b, _ := json.Marshal(map[string]any{
		"socket_path": HelperRuntimeDir + "/helper.sock", "allowed_uid": NodeUID, "socket_gid": NodeGID, "preflight_config_file": ConfigRoot + "/preflight.json",
		"smoke_profile_file": HelperSmokeProfile, "runtime_trust_file": ConfigRoot + "/runtime-trust.json",
		"runtime_capacity": map[string]int{"vcpus": 1}, "qualification_reserve": map[string]int{"vcpus": 1}, "resource_policy": map[string]int{"version": 1},
		"resume_retirement_policy": RetirementPolicy{2, s.HelperA, "", ReleaseRoot + "/releases/" + s.HelperA + "/node-agent", retirementContract},
	})
	return string(b)
}

// writeCompletion writes complete.json with every installed file at its
// installer bytes; edit, when set, changes the decoded value first.
func (mf *m5Fixture) writeCompletion(planSHA, netSHA, helperSHA string, edit func(map[string]any)) {
	f := mf.fixture
	type rec struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256,omitempty"`
		Mode   uint32 `json:"mode"`
	}
	sha := func(p string) string {
		raw, err := os.ReadFile(f.env.path(p))
		if err != nil {
			f.t.Fatal(err)
		}
		return digest(raw)
	}
	files := []rec{}
	for _, p := range []string{ReleaseRoot + "/releases/" + mf.spec.HelperA + "/node-agent", NetworkConfig, ConfigRoot + "/node.json", HelperConfig, ConfigRoot + "/ticket", HelperSmokeProfile,
		ConfigRoot + "/server-ca.pem", ConfigRoot + "/node-ca.pem", ConfigRoot + "/preflight.json", UnitDir + "/" + NodeUnit, UnitDir + "/" + HelperUnit, UnitDir + "/" + NetworkUnit} {
		r := rec{Path: p, Mode: 0o600}
		switch {
		case p == ConfigRoot+"/ticket":
		case mf.installed[p] != "":
			r.SHA256 = mf.installed[p]
		default:
			r.SHA256 = sha(p)
		}
		files = append(files, r)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	v := map[string]any{"version": 1, "plan_sha256": planSHA, "files": files, "state": rec{Path: NodeState, Mode: 0o700}, "mount_target": rec{Path: MountTarget, Mode: 0o700},
		"resume_retirement_policy": RetirementPolicy{2, mf.spec.HelperA, "", ReleaseRoot + "/releases/" + mf.spec.HelperA + "/node-agent", retirementContract}}
	if edit != nil {
		b, _ := json.Marshal(v)
		v = map[string]any{}
		json.Unmarshal(b, &v)
		edit(v)
	}
	os.Remove(f.env.path(ServiceJournal + "/complete.json"))
	f.writeJSON(ServiceJournal+"/complete.json", v, 0o600)
	raw, _ := os.ReadFile(f.env.path(ServiceJournal + "/complete.json"))
	mf.rewriteHandoff(digest(raw), nil)
}

// rewriteHandoff writes the handoff config and receipt binding the given
// complete.json hash; edit changes the receipt map first.
func (mf *m5Fixture) rewriteHandoff(completeSHA string, edit func(map[string]any)) {
	f, s := mf.fixture, mf.spec
	if s.HandoffStage == "" { // the abandon mode: no handoff ran
		return
	}
	if ok, _ := exists(f.env.path(s.HandoffStage)); !ok {
		return
	}
	pin := func(p, sha string) map[string]string { return map[string]string{"path": p, "sha256": sha} }
	staged := map[string]string{UnitDir + "/" + NodeUnit: s.HandoffStage + "/target/" + NodeUnit, UnitDir + "/" + HelperUnit: s.HandoffStage + "/target/" + HelperUnit, ConfigRoot + "/preflight.json": s.HandoffStage + "/target/preflight.json"}
	cfg := map[string]any{"version": 1, "scope": handoffScope, "boot_id": BootID,
		"installed_binary": pin(ReleaseRoot+"/releases/"+s.HelperA+"/node-agent", s.HelperA), "target_binary": pin(m5ReleaseB()+"/extracted/bin/node-agent", s.HelperB),
		"units":            map[string]any{NodeUnit: pin(UnitDir+"/"+NodeUnit, mf.installed[UnitDir+"/"+NodeUnit]), HelperUnit: pin(UnitDir+"/"+HelperUnit, mf.installed[UnitDir+"/"+HelperUnit])},
		"target_units":     map[string]any{NodeUnit: pin(staged[UnitDir+"/"+NodeUnit], mf.target[UnitDir+"/"+NodeUnit]), HelperUnit: pin(staged[UnitDir+"/"+HelperUnit], mf.target[UnitDir+"/"+HelperUnit])},
		"target_preflight": pin(staged[ConfigRoot+"/preflight.json"], mf.target[ConfigRoot+"/preflight.json"]),
		"configs":          []any{pin(HelperConfig, "x")}, "installer_journal": pin(ServiceJournal+"/complete.json", completeSHA), "deadline_seconds": 180}
	work := s.HandoffStage + "/runs/" + s.HandoffWork
	changes, backups := map[string]any{}, map[string]any{}
	i := 0
	for _, dest := range []string{UnitDir + "/" + NodeUnit, UnitDir + "/" + HelperUnit, ConfigRoot + "/preflight.json"} {
		changes[dest] = pin(staged[dest], mf.target[dest])
		backups[dest] = map[string]any{"path": work + "/source-" + string(rune('0'+i)), "sha256": mf.installed[dest], "mode": 0o644}
		i++
	}
	r := map[string]any{"version": 1, "scope": handoffScope, "config": cfg, "changes": changes, "backups": backups, "completed": true, "rollback_completed": false,
		"production_upgrade": false, "installer_journal_rewritten": false, "admission_reopened": true, "freeze": nil, "helper_killed": true, "stage": "completed",
		"original_node": map[string]any{"pid": 1}, "original_helper": map[string]any{"pid": 2}, "helper_identity": map[string]any{"pid": 2}, "no_kvm_process_count": 0,
		"target_release": helperBExe(), "fresh_target_qualification_required": true, "runtime_acceptance": false}
	if edit != nil {
		edit(r)
	}
	os.Remove(f.env.path(s.HandoffStage + "/handoff.json"))
	s.HandoffConfigSHA256 = f.writeJSON(s.HandoffStage+"/handoff.json", cfg, 0o600)
	os.Remove(f.env.path(work + "/handoff.json"))
	s.HandoffReceiptSHA256 = f.writeJSON(work+"/handoff.json", r, 0o600)
}

func (mf *m5Fixture) writeStages() {
	f, s := mf.fixture, mf.spec
	// Delivery stage (F.0) with one retained run, or exactly the abandoned
	// shape's runs (writeAbandonDelivery).
	f.dir(s.DeliveryStage, 0o700)
	s.DeliveryToolSHA256 = f.file(s.DeliveryStage+"/checkpoint_transition_delivery.py", "delivery wrapper", 0o400)
	f.dir(s.DeliveryStage+"/inputs", 0o700)
	if s.Abandon != nil && s.Abandon.Delivery != nil {
		mf.writeAbandonDelivery()
		mf.writeHandoffStage()
		mf.writeFaultRecords()
		return
	}
	f.dir(s.DeliveryStage+"/runs/f4", 0o700)
	f.dir(s.DeliveryStage+"/runs", 0o700)
	f.file(s.DeliveryStage+"/runs/f4/receipt.json", `{"version":1,"daemon_restored":true}`, 0o600)
	f.file(s.DeliveryStage+"/runs/f4.delivery.json", `{"command":"x"}`, 0o600)
	// Handoff stage (H.1/H.2); none in the abandon mode.
	if s.HandoffStage != "" {
		mf.writeHandoffStage()
	}
	mf.writeFaultRecords()
}

func (mf *m5Fixture) writeHandoffStage() {
	f, s := mf.fixture, mf.spec
	f.dir(s.HandoffStage, 0o700)
	s.HandoffToolSHA256 = f.file(s.HandoffStage+"/checkpoint_transition_handoff.py", "handoff tool", 0o400)
	f.dir(s.HandoffStage+"/target", 0o700)
	f.file(s.HandoffStage+"/target/"+NodeUnit, "[Unit]\nnode B\n", 0o644)
	f.file(s.HandoffStage+"/target/"+HelperUnit, "[Unit]\nhelper B\n", 0o644)
	f.file(s.HandoffStage+"/target/preflight.json", `{"artifacts":[{"kind":"node-agent","sha256":"B"}]}`, 0o600)
	work := s.HandoffStage + "/runs/" + s.HandoffWork
	f.dir(work, 0o700)
	f.dir(s.HandoffStage+"/runs", 0o700)
	for i := 0; i < 3; i++ {
		f.file(work+"/source-"+string(rune('0'+i)), "backup", 0o600)
	}
	f.file(s.HandoffStage+"/runs/"+s.HandoffWork+".run.stdout", "", 0o600)
	f.file(s.HandoffStage+"/runs/"+s.HandoffWork+".run.stderr", "", 0o600)
}

func (mf *m5Fixture) writeFaultRecords() {
	f, s := mf.fixture, mf.spec
	// G4 fault record, cleared.
	rec := s.FaultState + "/" + s.FaultCheckpoint
	f.dir(rec, 0o700)
	f.dir(s.FaultState, 0o700)
	f.file(rec+"/record", "checkpoint="+s.FaultCheckpoint+"\nowner="+s.FaultOwner+"\nowner_dir=/x\nowner_ino_birth=1:2\nproject=46104\nneed_mib=3648\nlimit_mib=1824\n", 0o644)
	for _, n := range []string{"owner.fsxattr", "owner.stat", "owner.children", "cleared"} {
		f.file(rec+"/"+n, "", 0o644)
	}
	// The settled earlier records (W3b), cleared as fault-quota-clear.sh
	// leaves them: set.started and set.done beside the five r4 needs.
	for _, fr := range s.FaultSettled {
		settled := s.FaultState + "/" + fr.Checkpoint
		f.dir(settled, 0o700)
		f.file(settled+"/record", "checkpoint="+fr.Checkpoint+"\nowner="+fr.Owner+"\nowner_dir=/y\nowner_ino_birth=3:4\nproject=46104\nneed_mib=3648\nlimit_mib=1824\n", 0o644)
		for _, n := range []string{"owner.fsxattr", "owner.stat", "owner.children", "set.started", "set.done", "cleared"} {
			f.file(settled+"/"+n, "", 0o644)
		}
	}
	raw, _ := os.ReadFile(f.env.path(ServiceJournal + "/complete.json"))
	mf.rewriteHandoff(digest(raw), nil)
	// The install tool's two service-apply results (node-apply.sh).
	f.file(ToolDir+"/apply-result-apply.json", `{"replayed":false}`, 0o600)
	f.file(ToolDir+"/apply-result-replay.json", `{"replayed":true}`, 0o600)
}

func (mf *m5Fixture) dataFSReceipt() map[string]any {
	s := mf.spec
	cand := labMount() + "/" + labCandidateRel()
	return map[string]any{"loop_device": s.LoopDevice, "mount_id": s.LabMountID, "super_options": []string{"rw", "attr2", "inode64", "prjquota"}, "image": s.Image, "image_bytes": s.ImageBytes,
		"boot_id": BootID, "label": s.FSLabel, "mkfs": "-K -m reflink=1,crc=1", "persistent": false, "fstab_entry": false, "discard_max_bytes": 0,
		"data_dir": labMount(), "workspace": labMount() + "/workspace", "project_quota": "accounting and enforcement on; no project ID or limit set (G4 project 46104 unused)",
		"source_candidate": m5Candidate(), "candidate_manifest_sha256": strings.Repeat("e", 64), "lab_images": map[string]string{cand + "/root.ext4": s.RootSHA256, cand + "/data.ext4": s.DataSHA256},
		"need_mib": 62976, "free_bytes_after_images": 60 << 30, "image_filesystem": map[string]string{"mount_point": DataRoot, "mount_id": s.DataMountID, "device": s.DataDevice, "source": s.SharedSource, "fstype": "xfs"},
		"data_xfs_free_bytes_before": 89 << 30, "journal": InstallJournal}
}

// writeM5Receipts adds data-fs and the M5 node-prepare keys to the r3
// fixture's receipts, then rewrites them all.
func (mf *m5Fixture) writeM5Receipts() {
	f := mf.fixture
	f.receipts["data-fs"] = mf.dataFSReceipt()
	f.writeReceipt("data-fs")
	raw, _ := os.ReadFile(f.env.path(InstallState + "/data-fs.json"))
	n := f.receipts["node-prepare"]
	for k, v := range map[string]any{"candidate": mf.spec.CandidateName, "lab_images": labMount() + "/" + labCandidateRel(), "root_sha256": mf.spec.RootSHA256, "data_sha256": mf.spec.DataSHA256,
		"guest_agent_sha256": strings.Repeat("a", 64), "shape_sha256": m5ShapeSHA256, "resource_envelope": true,
		"resume_retirement_policy": RetirementPolicy{2, mf.spec.HelperA, "", ReleaseRoot + "/releases/" + mf.spec.HelperA + "/node-agent", retirementContract},
		"capacity":                 map[string]int{"vcpus": 1}, "qualification_reserve": map[string]int{"vcpus": 1}, "cp_node_capacity": map[string]int{"vcpus": 1}, "cp_project_quota": map[string]int{"machines": 1},
		"cp_template": map[string]string{"name": "m5-linux-minimal"}, "qualification_fit_mib": map[string]int{"counted": 1, "reserve": 3584}, "chain": []any{}, "chain_peak_mib": m5ChainPeakMiB,
		"data_dir": labMount(), "workspace": labMount() + "/workspace", "data_fs": map[string]string{"loop_device": mf.spec.LoopDevice}, "data_fs_receipt_sha256": digest(raw),
		"ticket_copied": true, "ticket_digest_recorded": false, "next": "vmctl node service-plan", "journal": InstallJournal} {
		n[k] = v
	}
	f.writeReceipt("node-prepare")
}

// plan is plan with the r4 options; apply runs apply on the reviewed sha.
func (mf *m5Fixture) planM5() (string, *Manifest, error) {
	return mf.env.Plan(context.Background(), PlanOptions{BootID: BootID, Revocation: RevocationRevoked, Database: DatabaseDrop, VMCTLSHA256: mf.vmctlSHA})
}

func (mf *m5Fixture) apply(sha string) (*Receipt, error) {
	return mf.env.Apply(context.Background(), sha)
}

func init() {
	freedWait = 50 * time.Millisecond
	loopReleaseWait, loopReleasePoll = 300*time.Millisecond, 5*time.Millisecond
}

// WorkspaceDrainedExceptStaged models the staged drain variant: it records
// the skip and the staged claim and refuses unless that claim is staged.
func (h *fakeHost) WorkspaceDrainedExceptStaged(_ context.Context, skip []string, staged string) error {
	h.lab.stagedSkips = append(h.lab.stagedSkips, append([]string(nil), skip...))
	h.lab.stagedOn = append(h.lab.stagedOn, staged)
	if h.lab.staged == nil || h.lab.staged.ID != staged {
		return errors.New("recovery required: the staged allocation is not in the pool")
	}
	return h.lab.stagedDrainErr
}

// ForwardingPreparedExceptStaged models the staged forwarding check: only
// the staged allocation, and among the extra interfaces exactly its link.
func (h *fakeHost) ForwardingPreparedExceptStaged(_ context.Context, staged string) (StagedNetwork, error) {
	h.lab.stagedChecks++
	if h.fwd != "prepared" {
		return StagedNetwork{}, errors.New("not prepared")
	}
	if h.lab.stagedErr != nil {
		return StagedNetwork{}, h.lab.stagedErr
	}
	if h.lab.staged == nil || h.lab.staged.ID != staged {
		return StagedNetwork{}, errors.New("the staged network allocation is not exactly the product's closed stage")
	}
	seen := false
	for _, n := range h.fwdExtra {
		if n != h.lab.staged.HostLink {
			return StagedNetwork{}, errors.New("first at interface " + n + ", which is not in the record")
		}
		seen = true
	}
	if !seen {
		return StagedNetwork{}, errors.New("the staged allocation's host link is not on the host")
	}
	return *h.lab.staged, nil
}

// ReleaseStagedNetwork models the product's release: exactly the planned
// value, with the helper stopped; it removes the namespace, the tables and
// the host end.
func (h *fakeHost) ReleaseStagedNetwork(_ context.Context, staged string, want StagedNetwork) error {
	h.lab.stagedReleases++
	if h.lab.releaseErr != nil {
		return h.lab.releaseErr
	}
	if h.lab.stagedReleaseOK {
		return nil // already released: a rerun verifies only
	}
	if h.lab.staged == nil || *h.lab.staged != want || want.ID != staged || h.units[HelperUnit].MainPID != 0 {
		return errors.New("recovery required: not the planned staged allocation")
	}
	h.netns = remove(h.netns, want.Namespace)
	h.fw = FirewallState{}
	if !h.lab.releaseKeepsLink {
		h.fwdExtra = remove(h.fwdExtra, want.HostLink)
	}
	h.lab.staged = nil
	h.lab.stagedReleaseOK = true
	if h.lab.onRelease != nil {
		h.lab.onRelease()
	}
	return nil
}

func (h *fakeHost) RuntimeCgroup(_ context.Context, path string) (CgroupState, error) {
	if c, ok := h.lab.cgroups[path]; ok {
		return c, nil
	}
	return CgroupState{Path: path, Children: []string{}}, nil
}
