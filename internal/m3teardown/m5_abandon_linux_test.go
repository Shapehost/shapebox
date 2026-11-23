//go:build linux

package m3teardown

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// m5AbandonFixture is the M5 fixture in the W3c-stuck shape: no handoff,
// one machine running/resuming on a claimed resume, its checkpoint
// resume_retiring with an admitted, unexecuted retirement, and the owner's
// helper records as W3c observed them.
type m5AbandonFixture struct {
	*m5Fixture
	a     *AbandonSpec
	ws    string // the workspace, absolute (fixture paths)
	owner string // workspace/fleet/<owner>, absolute
}

func useM5Abandon(t *testing.T) (*M5Spec, *AbandonSpec) {
	t.Helper()
	a := w3cAbandon
	in := abandonInstallation(InstallM520261120, &a)
	useInstall(t, in)
	return in.M5, &a
}

func newM5AbandonFixture(t *testing.T) *m5AbandonFixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root required for ownership fixtures; run in the bounded Linux container")
	}
	useM5Abandon(t)
	f := newFixtureCP(t, labCPID)
	// This boot's misc table: the fixture jail's userfaultfd is 10:124.
	oldMisc := procMisc
	procMisc = filepath.Join(t.TempDir(), "misc")
	t.Cleanup(func() { procMisc = oldMisc })
	s := selected.M5
	a := s.Abandon
	mf := &m5Fixture{fixture: f, spec: s, installed: map[string]string{}, target: map[string]string{}}
	af := &m5AbandonFixture{m5Fixture: mf, a: a, ws: labMount() + "/" + workspaceRel}
	af.misc(" 57 memory_bandwidth\n124 userfaultfd\n183 hw_random\n236 device-mapper\n")
	af.owner = af.ws + "/fleet/" + a.Owner
	// Release A is what the fixture installed and still runs (no handoff).
	s.HelperA = NodeAgentSHA256
	f.host.exeSHA[nodePID], f.host.exeSHA[helperPID] = s.HelperA, s.HelperA
	ids := serviceIdentities(f.cp, true)
	for pid, unit := range map[int]string{nodePID: NodeUnit, helperPID: HelperUnit} {
		p := f.host.procs[pid]
		p.Exe, p.Cmdline = ids[unit].Exe, ids[unit].Cmdline
		f.host.procs[pid] = p
	}
	f.host.lab = &fakeLab{mounted: true, attached: true, discard: "0", backing: s.Image, mountID: s.LabMountID, freeBase: 20 << 30,
		details:    map[string]UnitDetail{NodeUnit: {Result: "success", ExecMainCode: 1, ExecMainStatus: 77}, HelperUnit: {Result: "success", ExecMainCode: 1}},
		transition: s.Transition, abandon: expectedAbandonCP(a)}
	// r3's counts: the one machine and its holds (checkControlPlane).
	f.host.cp.MachinesNotDeleted, f.host.cp.MachineHolds, f.host.cp.CheckpointHolds, f.host.cp.CheckpointsOpen = 1, 1, 1, 1
	// The product drain at 03 refuses while the abandoned owner is in the
	// workspace (it cannot resolve its checkpoint history).
	f.host.lab.runtimeDrained = func() error {
		if ok, _ := exists(f.env.path(af.owner)); ok {
			return errors.New("checkpoint history unresolved")
		}
		return nil
	}

	// Inputs: release A and B (B staged by W1, never installed), the
	// candidate, Firecracker.
	f.dir(m5ReleaseB()+"/extracted/bin", 0o755)
	f.file(m5ReleaseB()+"/extracted/bin/node-agent", "node-agent-binary-B", 0o755)
	f.dir(DataRoot+"/linux-images", 0o755)
	f.dir(m5Candidate(), 0o700)
	f.file(m5Candidate()+"/root.ext4", "root image", 0o644)
	f.dir(m5Firecracker(), 0o755)
	f.file(m5Firecracker()+"/"+FirecrackerName, "firecracker", 0o755)

	cand := labMount() + "/" + labCandidateRel()
	f.dir(labMount()+"/linux-images", 0o700)
	f.dir(cand, 0o700)
	s.RootSHA256 = f.file(cand+"/root.ext4", "m5 root image", 0o400)
	s.DataSHA256 = f.file(cand+"/data.ext4", "m5 data image", 0o400)
	f.chown(NodeState, NodeUID, NodeGID)
	f.dir(ServiceJournal, 0o700)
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

	planSHA := strings.Repeat("c", 64)
	netSHA := f.file(NetworkConfig, `{"version":1,"data_dir":"`+labMount()+`","plan_sha256":"`+planSHA+`"}`, 0o600)
	helperSHA := f.file(HelperConfig, m5HelperJSON(s), 0o600)
	f.file(ConfigRoot+"/preflight.json", `{"artifacts":[{"kind":"node-agent","sha256":"A"}]}`, 0o600)
	mf.writeCompletion(planSHA, netSHA, helperSHA, nil)
	mf.writeStages()
	mf.writeM5Receipts()
	f.writeJournal(ExpectedJournal())
	f.revokedNodeDown("inactive", "dead")
	f.file(NodeState+"/revoked.json", `{"version":1,"node_id":"`+ReservedNodeID+`","certificate_sha256":"`+strings.Repeat("d", 64)+`","path":"`+NodeState+`/identity.json","observed_at":"2026-11-22T12:00:00Z"}`, 0o600)
	f.chown(NodeState+"/revoked.json", NodeUID, NodeGID)
	af.writeOwner()
	return af
}

// writeOwner writes the abandoned owner's tree as ownership-f4post listed it,
// and the two routing records, binding the two pinned hashes to the bytes.
// The source run's persistent-disks directory is the real layout a launched,
// then suspended, run leaves (persistent_linux.go, checkpoint_backend_linux.go;
// the M-A directory sizes: firecracker, jailer, jails), with the jail's
// stale sockets and device nodes (writeJail).
func (af *m5AbandonFixture) writeOwner() {
	f, a, w := af.fixture, af.a, af.owner
	for _, d := range []string{w, w + "/checkpoint-artifacts", w + "/checkpoint-artifacts/" + a.Checkpoint, w + "/checkpoint-captures", w + "/checkpoint-captures/" + a.Checkpoint,
		w + "/persistent", w + "/persistent-checkpoints", w + "/persistent-disks", w + "/persistent-disks/" + a.Owner, w + "/persistent-ownership"} {
		f.dir(d, 0o700)
	}
	ownership := `{"version":1,"phase":"resume_claimed","revision":2}`
	if a.Kind == AbandonRetryable {
		ownership = `{"version":2,"phase":"resume_retryable","revision":3,"retired_attempts":[{"resume":{"operation_id":"` + a.ResumeOp + `"}}]}`
	}
	a.OwnershipFileSHA256 = f.file(w+"/checkpoint-artifacts/"+a.Checkpoint+".ownership.json", ownership+"\n", 0o600)
	a.ManifestSHA256 = f.file(w+"/checkpoint-artifacts/"+a.Checkpoint+"/manifest.json", `{"checkpoint_id":"`+a.Checkpoint+`"}`, 0o600)
	// The checkpoint's artifacts, in the store and in the capture, as the
	// manifest binds them (fixture bytes); state.bin is archived.
	a.Artifacts = map[string]AbandonArtifact{}
	for _, n := range []string{"root.ext4", "data.ext4", "memory.bin", "state.bin"} {
		body := "checkpoint " + n
		for _, dir := range []string{"checkpoint-artifacts", "checkpoint-captures"} {
			f.file(w+"/"+dir+"/"+a.Checkpoint+"/"+n, body, 0o600)
		}
		if n != "state.bin" {
			a.Artifacts[n] = AbandonArtifact{Bytes: int64(len(body)), SHA256: digest([]byte(body))}
		}
	}
	f.file(w+"/checkpoint-artifacts/"+a.Checkpoint+".provenance.json", "{}", 0o600)
	f.file(w+"/persistent/"+a.Owner+".intent.json", "{}", 0o600)
	f.file(w+"/persistent/"+a.Owner+".started.json", "{}", 0o600)
	f.file(w+"/persistent-checkpoints/"+a.SuspendOp+".suspend-intent.json", "{}", 0o600)
	f.file(w+"/persistent-checkpoints/"+a.SuspendOp+".suspended.json", "{}", 0o600)
	// The resume's records, exactly as the shape binds them (W3c: the claim;
	// W5: the claim, the retirement and the disposal, whose quarantine
	// directory is left empty by the disposal).
	for _, r := range a.ResumeRecords {
		f.dir(w+"/"+filepath.Dir(r), 0o700)
		f.file(w+"/"+r, `{"operation_id":"`+a.ResumeOp+`"}`, 0o600)
	}
	if a.Kind == AbandonRetryable {
		f.dir(w+"/checkpoint-resume-quarantine", 0o700)
	}
	f.file(w+"/persistent-ownership/"+a.Owner+".prepared.json", "{}", 0o600)
	f.file(w+"/persistent-ownership/"+a.Owner+".launched.json", "{}", 0o600)
	af.writeJail()
	for _, op := range []string{a.Owner, a.ResumeOp} {
		f.file(af.ws+"/fleet/"+op+".json", `{"version":1,"owner":"`+a.Owner+`","operation_id":"`+op+`"}`, 0o600)
	}
	// The released source network claim stays in the pool (not exempted).
	for _, n := range []string{".intent.json", ".active.json", ".released.json"} {
		f.file(af.ws+"/persistent-network/"+a.Owner+n, "{}", 0o600)
	}
}

// jailUID is the runtime UID/GID of the abandoned run (the M5 cold launch
// diagnostic's jail was 200002).
const jailUID = 200002

// jail is the abandoned run's jail root (fixture logical path).
func (af *m5AbandonFixture) jail() string {
	return labMount() + "/" + abandonJail(workspaceRel+"/fleet", af.a)
}

// writeJail writes the source run's work directory and jail as the jailer
// and Firecracker leave them after the VMM exited (the M5 cold launch
// diagnostic's tree, docs/reports/evidence/m5-cold-launch-recovery): root
// 0555 binaries beside root:helper 0700 jail directories, the runtime-owned
// jail root with its disks, kernel and copied VMM, the root-written pid
// file, the stale API and vsock sockets and the four device nodes.
func (af *m5AbandonFixture) writeJail() {
	f, a := af.fixture, af.a
	work := af.owner + "/persistent-disks/" + a.Owner
	f.file(work+"/firecracker", "firecracker", 0o555)
	f.file(work+"/jailer", "jailer", 0o555)
	for _, d := range []string{work + "/jails", work + "/jails/firecracker", work + "/jails/firecracker/" + a.Owner} {
		f.dir(d, 0o700)
		f.chown(d, 0, NodeGID)
	}
	j := af.jail()
	for _, d := range []string{j, j + "/dev", j + "/dev/net", j + "/run"} {
		f.dir(d, 0o700)
		f.chown(d, jailUID, jailUID)
	}
	for n, mode := range map[string]os.FileMode{"vmlinux": 0o600, "initrd": 0o600, "root.ext4": 0o600, "data.ext4": 0o600, "firecracker": 0o500} {
		body := "jail " + n
		if n == "root.ext4" || n == "data.ext4" {
			// The paused guest's disks are what the capture cloned.
			body = "checkpoint " + n
		}
		f.file(j+"/"+n, body, mode)
		f.chown(j+"/"+n, jailUID, jailUID)
	}
	f.file(j+"/firecracker.pid", "130103", 0o600)
	f.chown(j+"/firecracker.pid", 0, NodeGID)
	for _, n := range []string{"api.socket", "vsock.sock"} {
		af.staleSocket(j + "/" + n)
	}
	for n, dev := range map[string][2]uint32{"dev/kvm": {10, 232}, "dev/net/tun": {10, 200}, "dev/urandom": {1, 9}, "dev/userfaultfd": {10, 124}} {
		af.device(j+"/"+n, unix.S_IFCHR, dev[0], dev[1], 0o600, jailUID)
	}
}

// bindSocket binds a stream socket at the fixture path (through an O_PATH
// handle on its directory: the path exceeds sun_path) and listens.
func (af *m5AbandonFixture) bindSocket(p string, uid int) int {
	af.t.Helper()
	dir := af.env.path(filepath.Dir(p))
	dfd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		af.t.Fatal(err)
	}
	defer unix.Close(dfd)
	s, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		af.t.Fatal(err)
	}
	if err = unix.Bind(s, &unix.SockaddrUnix{Name: fmt.Sprintf("/proc/self/fd/%d/%s", dfd, filepath.Base(p))}); err != nil {
		af.t.Fatal(err)
	}
	if err = unix.Listen(s, 8); err != nil {
		af.t.Fatal(err)
	}
	if err = os.Chmod(af.env.path(p), 0o700); err != nil {
		af.t.Fatal(err)
	}
	af.chown(p, uid, uid)
	return s
}

// staleSocket leaves a socket file whose listener has closed (what a
// stopped VMM leaves).
func (af *m5AbandonFixture) staleSocket(p string) {
	unix.Close(af.bindSocket(p, jailUID))
}

// misc replaces this boot's /proc/misc.
func (af *m5AbandonFixture) misc(table string) {
	af.t.Helper()
	if err := os.WriteFile(procMisc, []byte(table), 0o600); err != nil {
		af.t.Fatal(err)
	}
}

func (af *m5AbandonFixture) device(p string, kind uint32, major, minor uint32, mode uint32, uid int) {
	af.t.Helper()
	os.Remove(af.env.path(p))
	if err := unix.Mknod(af.env.path(p), kind|mode, int(unix.Mkdev(major, minor))); err != nil {
		af.t.Fatal(err)
	}
	if err := os.Chmod(af.env.path(p), os.FileMode(mode)); err != nil {
		af.t.Fatal(err)
	}
	af.chown(p, uid, uid)
}

func (af *m5AbandonFixture) mustPlanAbandon() string {
	af.t.Helper()
	sha, _, err := af.planM5()
	if err != nil {
		af.t.Fatal(err)
	}
	return sha
}

// TestM5AbandonEndToEnd: the abandon mode tears the stuck shape down; the
// drain runs without exactly the three abandoned entries at plan; 02q moves
// them by rename before 03 (the product drain refuses them in place); the
// whole lab filesystem, quarantine included, is archived byte for byte, and
// only then is the database dropped and the lab filesystem removed.
func TestM5AbandonEndToEnd(t *testing.T) {
	af := newM5AbandonFixture(t)
	a := af.a
	ownership, _ := os.ReadFile(af.env.path(af.owner + "/checkpoint-artifacts/" + a.Checkpoint + ".ownership.json"))
	inode := af.ino(af.owner)
	sha, m, err := af.planM5()
	if err != nil {
		t.Fatal(err)
	}
	if want := [][]string{abandonSkip(a)}; !reflect.DeepEqual(af.host.lab.exceptSkips, want) {
		t.Fatalf("plan's drain exemptions %v, want %v", af.host.lab.exceptSkips, want)
	}
	if m.M5.Abandon == nil || m.M5.Abandon.Name != "w3c-f4" || len(m.M5.Handoff) != 0 {
		t.Fatalf("manifest abandon binding %+v handoff %v", m.M5.Abandon, m.M5.Handoff)
	}
	r, err := af.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	if r.M5 == nil || r.M5.Abandon == nil || r.M5.HelperClose != "clean" || !r.M5.Unmounted || !r.M5.ImageRemoved || len(r.M5.Abandon.Moved) != 3 || len(r.M5.Abandon.Added) != 0 {
		t.Fatalf("receipt %+v / %+v", r.M5, r.M5.Abandon)
	}
	if r.Database != DatabaseDrop || r.DatabasePresent {
		t.Fatalf("database %s present %v", r.Database, r.DatabasePresent)
	}
	// The archive holds the quarantined owner byte for byte, and the rename
	// kept the owner directory's inode until the archive copied it.
	q := labArchiveTarget() + "/" + a.Quarantine + "/fleet"
	got, err := os.ReadFile(af.env.path(q + "/" + a.Owner + "/checkpoint-artifacts/" + a.Checkpoint + ".ownership.json"))
	if err != nil || !bytes.Equal(got, ownership) {
		t.Fatal("ownership record not archived", err)
	}
	for _, rel := range []string{a.Owner + ".json", a.ResumeOp + ".json", a.Owner + "/persistent-checkpoints/" + a.ResumeOp + ".resume-intent.json"} {
		if ok, _ := exists(af.env.path(q + "/" + rel)); !ok {
			t.Fatalf("archive lacks quarantined %s", rel)
		}
	}
	checkAbandonArchive(t, af, m, r)
	if ok, _ := exists(af.env.path(labArchiveTarget() + "/" + workspaceRel + "/fleet/" + a.Owner)); ok {
		t.Fatal("the abandoned owner is still in the archived workspace")
	}
	var quarantine quarantineRecord
	if ok, detail, _ := af.env.readStep(stepQuarantine, "done", sha); !ok || detail == nil {
		t.Fatal("no 02q record")
	} else if err = json.Unmarshal(detail, &quarantine); err != nil || quarantine.Quarantined != r.M5.Abandon.Quarantined {
		t.Fatal("02q record differs from the receipt", err)
	}
	_ = inode
	// No handoff stage was archived; the G4 record of W3c and W3b's are.
	if ok, _ := exists(af.env.path(Anchors[1] + "/handoff-stage")); ok {
		t.Fatal("a handoff stage was archived")
	}
	for _, rec := range []string{a.Checkpoint, af.spec.FaultSettled[0].Checkpoint} {
		if ok, _ := exists(af.env.path(Anchors[1] + "/" + m5StageName(2) + "/" + rec + "/cleared")); !ok {
			t.Fatalf("G4 record %s not archived", rec)
		}
	}
	again, err := af.apply(sha)
	if err != nil || !bytes.Equal(canonical(again.M5), canonical(r.M5)) {
		t.Fatal("re-run of a completed apply differs", err)
	}
}

// TestM5AbandonArchivesBeforeAnyRemoval: a crash inside the lab archive
// leaves the database, its dump and the lab filesystem in place; the rerun
// completes.
func TestM5AbandonArchivesBeforeAnyRemoval(t *testing.T) {
	af := newM5AbandonFixture(t)
	sha := af.mustPlanAbandon()
	af.env.Fault = func(p string) error {
		if p == "lab-archive:before-rename" {
			return errors.New("injected crash")
		}
		return nil
	}
	if _, err := af.apply(sha); err == nil || !strings.Contains(err.Error(), "injected crash") {
		t.Fatalf("apply: %v", err)
	}
	if !af.host.catalog.DatabaseExists || len(af.host.drops) != 0 {
		t.Fatalf("database removed before the lab archive: %v", af.host.drops)
	}
	if ok, _, _ := af.env.readStep(stepDump, "done", sha); !ok {
		t.Fatal("the dump did not precede the lab archive")
	}
	if !af.host.lab.mounted || af.host.lab.unmounts != 0 {
		t.Fatal("lab filesystem unmounted before its archive")
	}
	// The database step itself refuses while the archive is incomplete
	// (a resumed run cannot reach the drop first).
	m, err := af.env.loadManifest(sha)
	if err != nil {
		t.Fatal(err)
	}
	if err = af.env.stepDatabase(context.Background(), m, sha, nil); err == nil || !strings.Contains(err.Error(), stepLabArchive) {
		t.Fatalf("database step before the lab archive: %v", err)
	}
	af.env.Fault = nil
	if _, err := af.apply(sha); err != nil {
		t.Fatal(err)
	}
}

// TestM5AbandonQuarantineResumes: a crash between two renames resumes; the
// product drain at 03 refusing (anything else unsettled) stops with nothing
// removed and the quarantine kept.
func TestM5AbandonQuarantineResumes(t *testing.T) {
	af := newM5AbandonFixture(t)
	sha := af.mustPlanAbandon()
	af.env.Fault = func(p string) error {
		if p == "abandon-quarantine:after-rename:0" {
			return errors.New("injected crash")
		}
		return nil
	}
	if _, err := af.apply(sha); err == nil || !strings.Contains(err.Error(), "injected crash") {
		t.Fatalf("apply: %v", err)
	}
	af.env.Fault = nil
	// 03 never runs over a partial quarantine, even when called directly
	// (the owner directory is already moved, so the fake drain would pass).
	m, err := af.env.loadManifest(sha)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = af.env.stepForwarding(context.Background(), m, sha); err == nil || !strings.Contains(err.Error(), stepQuarantine) {
		t.Fatalf("03 before 02q completed: %v", err)
	}
	if af.host.recovers != 0 {
		t.Fatal("network-recover ran before the quarantine completed")
	}
	// The product drain still refuses (say, another owner is unsettled).
	af.host.lab.runtimeDrained = func() error { return errors.New("another owner is unsettled") }
	_, err = af.apply(sha)
	if err == nil || !strings.Contains(err.Error(), stepForwarding) || !strings.Contains(err.Error(), "unsettled") {
		t.Fatalf("apply with the drain refusing: %v", err)
	}
	if af.host.recovers != 0 || !af.host.catalog.DatabaseExists || !af.host.lab.mounted {
		t.Fatal("something was changed after the drain refused")
	}
	if ok, _ := exists(af.env.path(labMount() + "/" + af.a.Quarantine + "/fleet/" + af.a.Owner)); !ok {
		t.Fatal("the quarantine did not complete before 03")
	}
	// A moved entry that reappears in the workspace refuses the replay.
	route := af.ws + "/fleet/" + af.a.ResumeOp + ".json"
	af.file(route, "{}", 0o600)
	af.host.lab.runtimeDrained = nil
	if _, err = af.apply(sha); err == nil || !strings.Contains(err.Error(), "differs from its completion record") {
		t.Fatalf("replay with a reappeared entry: %v", err)
	}
	os.Remove(af.env.path(route))
	if _, err = af.apply(sha); err != nil {
		t.Fatal(err)
	}
}

// TestM5AbandonHelperCloseForms: the abandon mode accepts a clean close and
// the exact status-1 close error, nothing else; the success path still
// refuses the status-1 form.
func TestM5AbandonHelperCloseForms(t *testing.T) {
	for _, c := range []struct {
		name string
		d    UnitDetail
		want string
	}{
		{"status 1", UnitDetail{Result: "exit-code", ExecMainCode: 1, ExecMainStatus: 1}, helperCloseRecovery},
		{"signal", UnitDetail{Result: "signal", ExecMainCode: 2, ExecMainStatus: 9}, ""},
		{"status 2", UnitDetail{Result: "exit-code", ExecMainCode: 1, ExecMainStatus: 2}, ""},
		// SIGHUP is signal 1: code 2 (killed), status 1. Never the close error.
		{"SIGHUP", UnitDetail{Result: "signal", ExecMainCode: 2, ExecMainStatus: 1}, ""},
		{"SIGHUP after reset-failed", UnitDetail{Result: "success", ExecMainCode: 2, ExecMainStatus: 1}, ""},
		{"status 1 after reset-failed", UnitDetail{Result: "success", ExecMainCode: 1, ExecMainStatus: 1}, helperCloseRecovery},
		{"timeout", UnitDetail{Result: "timeout", ExecMainCode: 1, ExecMainStatus: 1}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			af := newM5AbandonFixture(t)
			sha := af.mustPlanAbandon()
			af.host.lab.helperClose = c.d
			r, err := af.apply(sha)
			if c.want == "" {
				if err == nil || !strings.Contains(err.Error(), "unaccepted form") {
					t.Fatalf("accepted %+v: %v", c.d, err)
				}
				if ok, _ := exists(af.env.path(af.owner)); !ok {
					t.Fatal("quarantine ran after a refused helper close")
				}
				return
			}
			if err != nil || r.M5.HelperClose != c.want {
				t.Fatalf("close %+v: %v %+v", c.d, err, r)
			}
		})
	}
	// A stored abandon close record is malformed for the success path.
	if helperCloseAccepted(helperCloseRecovery) {
		t.Fatal("the success path accepts the abandon close record")
	}
	mf := newM5Fixture(t)
	sha := mf.mustPlan()
	mf.host.lab.helperClose = UnitDetail{Result: "exit-code", ExecMainCode: 1, ExecMainStatus: 1}
	if _, err := mf.apply(sha); err == nil || !strings.Contains(err.Error(), "unaccepted form") {
		t.Fatalf("the success path accepted the status-1 close: %v", err)
	}
}

// TestM5AbandonPlanRefusesMutations: every change of the accepted shape
// refuses at plan, before anything changes.
func TestM5AbandonPlanRefusesMutations(t *testing.T) {
	type edit func(af *m5AbandonFixture)
	cp := func(f func(c *AbandonCP)) edit { return func(af *m5AbandonFixture) { f(&af.host.lab.abandon) } }
	tr := func(f func(t *TransitionState)) edit {
		return func(af *m5AbandonFixture) { f(&af.host.lab.transition) }
	}
	file := func(rel, body string) edit {
		return func(af *m5AbandonFixture) { af.file(af.owner+"/"+rel, body, 0o600) }
	}
	cases := []struct {
		name string
		edit edit
		want string
	}{
		// The control plane: r3's counts.
		{"a second machine not deleted", func(af *m5AbandonFixture) { af.host.cp.MachinesNotDeleted = 2 }, "not deleted"},
		{"no machine left", func(af *m5AbandonFixture) { af.host.cp.MachinesNotDeleted = 0 }, "not deleted"},
		{"a snapshot hold", func(af *m5AbandonFixture) { af.host.cp.SnapshotHolds = 1 }, "holds are not zero"},
		{"the machine hold released", func(af *m5AbandonFixture) { af.host.cp.MachineHolds = 0 }, "holds are not zero"},
		{"node not revoked", func(af *m5AbandonFixture) { af.host.cp.Nodes[0].State, af.host.cp.Nodes[0].Revoked = "Ready", false }, "not revoked"},
		// The open rows.
		{"machine observed running", cp(func(c *AbandonCP) { c.Machines[0].Observed = "running" }), "open control-plane rows"},
		{"machine on another operation", cp(func(c *AbandonCP) { c.Machines[0].CurrentOp = strings.Repeat("1", 32) }), "open control-plane rows"},
		{"machine generation 3", cp(func(c *AbandonCP) { c.Machines[0].Generation = 3 }), "open control-plane rows"},
		{"another machine", cp(func(c *AbandonCP) { c.Machines[0].ID = strings.Repeat("2", 32) }), "open control-plane rows"},
		{"machine reservation differs", cp(func(c *AbandonCP) { c.MachineReservations[0].DiskMiB = 4096 }), "open control-plane rows"},
		{"machine on another node", cp(func(c *AbandonCP) { c.Machines[0].Node = strings.Repeat("5", 32) }), "open control-plane rows"},
		{"machine compute released", cp(func(c *AbandonCP) { c.MachineReservations[0].ComputeReleased = true }), "open control-plane rows"},
		{"machine disk released", cp(func(c *AbandonCP) { c.MachineReservations[0].DiskReleased = true }), "open control-plane rows"},
		{"machine reboot release", cp(func(c *AbandonCP) { c.MachineReservations[0].RebootReleased = true }), "open control-plane rows"},
		{"checkpoint of another source", cp(func(c *AbandonCP) { c.Checkpoints[0].Source = strings.Repeat("6", 32) }), "open control-plane rows"},
		{"checkpoint without its suspend receipt", cp(func(c *AbandonCP) { c.Checkpoints[0].Suspended = false }), "open control-plane rows"},
		{"checkpoint abort issued", cp(func(c *AbandonCP) { c.Checkpoints[0].Abort = true }), "open control-plane rows"},
		{"checkpoint collect issued", cp(func(c *AbandonCP) { c.Checkpoints[0].Collect = true }), "open control-plane rows"},
		{"checkpoint cold recovery", cp(func(c *AbandonCP) { c.Checkpoints[0].ColdRecoveries = 1 }), "open control-plane rows"},
		{"checkpoint reservation release recorded", cp(func(c *AbandonCP) { c.CheckpointReservations[0].ReleaseRecorded = true }), "open control-plane rows"},
		{"attempt on another node", cp(func(c *AbandonCP) { c.Attempts[0].Node = strings.Repeat("7", 32) }), "open control-plane rows"},
		{"attempt reboot copy release", cp(func(c *AbandonCP) { c.Attempts[0].RebootReleases = 1 }), "open control-plane rows"},
		{"checkpoint resume_retryable", cp(func(c *AbandonCP) { c.Checkpoints[0].State = "resume_retryable" }), "open control-plane rows"},
		{"checkpoint resumed", cp(func(c *AbandonCP) { c.Checkpoints[0].ResumeRecorded = true }), "open control-plane rows"},
		{"checkpoint cleanup issued", cp(func(c *AbandonCP) { c.Checkpoints[0].Cleanup = true }), "open control-plane rows"},
		{"checkpoint reservation released", cp(func(c *AbandonCP) { c.CheckpointReservations = nil }), "open control-plane rows"},
		{"attempt has a receipt", cp(func(c *AbandonCP) { c.Attempts[0].ResumeRecorded = true }), "open control-plane rows"},
		{"attempt copy released", cp(func(c *AbandonCP) { c.Attempts[0].CopyReleases = 1 }), "open control-plane rows"},
		{"attempt disposed", cp(func(c *AbandonCP) { c.Attempts[0].Disposals = 1 }), "open control-plane rows"},
		{"second attempt", cp(func(c *AbandonCP) { c.Attempts = append(c.Attempts, AbandonAttempt{Op: strings.Repeat("3", 32)}) }), "open control-plane rows"},
		{"retirement has a result", cp(func(c *AbandonCP) { c.Retirements[0].Result = true }), "open control-plane rows"},
		{"retirement executed once", cp(func(c *AbandonCP) { c.Retirements[0].Executions = 1 }), "open control-plane rows"},
		{"another retirement", cp(func(c *AbandonCP) { c.Retirements[0].Op = strings.Repeat("4", 32) }), "open control-plane rows"},
		{"no retirement", cp(func(c *AbandonCP) { c.Retirements = nil }), "open control-plane rows"},
		// The lifecycle counts.
		{"two unretired checkpoints", tr(func(t *TransitionState) { t.CheckpointsNotRetired = 2 }), "exactly one unretired checkpoint"},
		{"retirement completed", tr(func(t *TransitionState) { t.ResumeRetirementsOpen = 0 }), "exactly one unretired checkpoint"},
		{"a disposal open", tr(func(t *TransitionState) { t.ResumeDisposalsOpen = 1 }), "not settled"},
		{"a transition attempt", tr(func(t *TransitionState) { t.TransitionAttempts, t.TransitionAttemptsOpen = 1, 1 }), "not settled"},
		{"a third resume attempt", tr(func(t *TransitionState) { t.ResumeAttempts = 3 }), "differs from the installation's recorded run"},
		{"a cancellation", tr(func(t *TransitionState) { t.TransitionCancellations = 1 }), "G18"},
		// The helper's records.
		{"ownership changed", file("checkpoint-artifacts/077b6672858411256e5e3d12f378115d.ownership.json", `{"version":1,"revision":3}`), "abandoned shape differs"},
		{"manifest changed", file("checkpoint-artifacts/077b6672858411256e5e3d12f378115d/manifest.json", `{}`), "abandoned shape differs"},
		{"resume intent missing", func(af *m5AbandonFixture) {
			os.Remove(af.env.path(af.owner + "/persistent-checkpoints/" + af.a.ResumeOp + ".resume-intent.json"))
		}, "abandoned shape differs"},
		{"resume receipt", file("persistent-checkpoints/6985f4241a0e256094551710fd324223.resumed.json", "{}"), "beyond the bound shape"},
		{"resume prepared", file("persistent-ownership/6985f4241a0e256094551710fd324223.prepared.json", "{}"), "beyond the bound shape"},
		{"resume launched", file("persistent/6985f4241a0e256094551710fd324223.intent.json", "{}"), "beyond the bound shape"},
		{"resume disk copy", func(af *m5AbandonFixture) { af.dir(af.owner+"/persistent-disks/"+af.a.ResumeOp, 0o700) }, "beyond the bound shape"},
		{"retirement record", file("persistent-checkpoints/bab47c9f9ac7a9340cdb53205c7eb508.retirement.json", "{}"), "beyond the bound shape"},
		{"resume route missing", func(af *m5AbandonFixture) { os.Remove(af.env.path(af.ws + "/fleet/" + af.a.ResumeOp + ".json")) }, "abandoned shape differs"},
		{"quarantine exists", func(af *m5AbandonFixture) { af.dir(labMount()+"/"+af.a.Quarantine, 0o700) }, "quarantine"},
		{"rest of the workspace not drained", func(af *m5AbandonFixture) { af.host.lab.exceptErr = errors.New("another owner") }, "without the abandoned"},
		// No handoff ran.
		{"release B installed", func(af *m5AbandonFixture) {
			af.dir(ReleaseRoot+"/releases/"+af.spec.HelperB, 0o555)
		}, "unexpected path"},
		{"node unit replaced", func(af *m5AbandonFixture) { af.file(UnitDir+"/"+NodeUnit, "[Unit]\nnode B\n", 0o644) }, "drifted"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			af := newM5AbandonFixture(t)
			c.edit(af)
			_, _, err := af.planM5()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("plan: %v (want %q)", err, c.want)
			}
			if ok, _ := exists(af.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("a refused plan wrote a manifest")
			}
		})
	}
}

// TestM5AbandonPlanBindsTheDecisions: only revoke and drop plan.
func TestM5AbandonPlanBindsTheDecisions(t *testing.T) {
	af := newM5AbandonFixture(t)
	for _, o := range []PlanOptions{{BootID: BootID, Revocation: RevocationRevoked, Database: DatabaseKeep}, {BootID: BootID, Revocation: RevocationNotReached, Database: DatabaseDrop}} {
		if _, _, err := af.env.Plan(context.Background(), o); err == nil || !strings.Contains(err.Error(), "M-A decisions") {
			t.Fatalf("%+v: %v", o, err)
		}
	}
}

// TestM5AbandonApplyRefusesDrift: the open rows or the helper's records
// changing after the plan refuse before anything moves.
func TestM5AbandonApplyRefusesDrift(t *testing.T) {
	t.Run("rows changed before 00", func(t *testing.T) {
		af := newM5AbandonFixture(t)
		sha := af.mustPlanAbandon()
		af.host.lab.abandon.Retirements[0].Executions = 1
		if _, err := af.apply(sha); err == nil || !strings.Contains(err.Error(), "changed since plan") {
			t.Fatalf("apply: %v", err)
		}
		if af.host.stops[NodeUnit] != 0 {
			t.Fatal("a unit stopped after the rows changed")
		}
	})
	t.Run("ownership changed before 02q", func(t *testing.T) {
		af := newM5AbandonFixture(t)
		sha := af.mustPlanAbandon()
		af.env.Fault = func(p string) error {
			if p == stopStepFor(HelperUnit)+":after-gone" {
				os.Remove(af.env.path(af.owner + "/checkpoint-artifacts/" + af.a.Checkpoint + ".ownership.json"))
				af.file(af.owner+"/checkpoint-artifacts/"+af.a.Checkpoint+".ownership.json", "{}", 0o600)
			}
			return nil
		}
		_, err := af.apply(sha)
		if err == nil || !strings.Contains(err.Error(), stepQuarantine) {
			t.Fatalf("apply: %v", err)
		}
		if ok, _ := exists(af.env.path(af.owner)); !ok {
			t.Fatal("moved after the ownership changed")
		}
	})
}

// TestM5AbandonBinding: an abandon manifest is refused by the success-path
// binding and the reverse; the abandon installation has nothing pending.
func TestM5AbandonBinding(t *testing.T) {
	af := newM5AbandonFixture(t)
	sha := af.mustPlanAbandon()
	af.spec.Abandon = nil
	// (The service identities, release A's, refuse first; the M5 binding
	// would refuse next.)
	if _, err := af.apply(sha); err == nil || !strings.Contains(err.Error(), "differ") {
		t.Fatalf("success-path binding applied an abandon manifest: %v", err)
	}
	if !abandonConsistent(&M5Manifest{}) {
		t.Fatal("success path requires an abandon binding")
	}
	af.spec.Abandon = af.a
	if abandonConsistent(&M5Manifest{}) {
		t.Fatal("abandon path accepted a manifest without its binding")
	}
}

// TestM5AbandonInstallationValues: the W3c values, no stand-in and nothing
// pending; the success-path installation is unchanged by the derivation.
func TestM5AbandonInstallationValues(t *testing.T) {
	in := InstallM5W3cAbandon
	s := in.M5
	if len(s.Pending) != 0 || len(standInFields(in)) != 0 {
		t.Fatalf("pending %v stand-ins %v", s.Pending, standInFields(in))
	}
	if s.FaultCheckpoint != s.Abandon.Checkpoint || s.FaultOwner != s.Abandon.Owner || s.HandoffStage != "" || s.Transition != abandonTransition {
		t.Fatalf("abandon installation %+v", s)
	}
	base := InstallM520261120
	if len(base.M5.Pending) == 0 || base.M5.Abandon != nil || base.M5.Transition != m5SuccessTransition || base.M5.HandoffStage == "" {
		t.Fatal("the derivation changed the success-path installation")
	}
	if in.Name != base.Name || in.Stage != base.Stage || in.DatabaseName != base.DatabaseName {
		t.Fatal("the abandon installation is another installation")
	}
	a := s.Abandon
	// Every value as the W3c part 2 evidence printed it (holds-f4post,
	// ownership-f4post, retire-hash.txt, 2026-11-22T06:58Z).
	want := AbandonSpec{Name: "w3c-f4", Kind: AbandonRetiring, Machine: "62315312a151482320034d9fb3c8988a", Node: "d4d897aca240313ebe2c3c7a0cba4947", MachineGeneration: 2,
		VCPUs: 1, MemoryMiB: 1024, MachineDiskMiB: 3584, Checkpoint: "077b6672858411256e5e3d12f378115d", SuspendOp: "1640cefc0b9b9bdfc23c630397976252",
		CheckpointMiB: 10944, ResumeOp: "6985f4241a0e256094551710fd324223", Retirement: "bab47c9f9ac7a9340cdb53205c7eb508",
		RetirementCommandSHA: "8a10fe3acbd785398fa7c56d27ccb0b49aeac27dcb3ee43673860ffe0799166d", Owner: "a65ea46dedfccf296f11b17457b31699",
		OwnershipFileSHA256: "ef7d12d16f591c7e9c623eba1fe0f45e5e057bf0a5c7636544bed20ccdd5aa10",
		ManifestSHA256:      "43e2e431d41ab87e83889e2e2111460d56bcc9ab3ade4754f052205ea847ed63", Quarantine: "abandoned-w3c-f4",
		ResumeRecords: []string{"persistent-checkpoints/6985f4241a0e256094551710fd324223.resume-intent.json"},
		Policies:      []AbandonPolicy{}, Transition: abandonTransition,
		// checkpoint-f4post.json, the manifest's artifacts (state.bin
		// 14668 B c3dd0ec6… is archived, not bound here).
		Artifacts: map[string]AbandonArtifact{
			"root.ext4":  {2147483648, "601176a9d1309e6d3b9dc6f82ce605afd9f2d376ac4956e1c31df73aa4732abd"},
			"data.ext4":  {1073741824, "1e2dd13f58cbf36cfb02506ceaa4f24f2cd1e8ee1256782cfac345dcb023e406"},
			"memory.bin": {536870912, "965774131f20ca1b29036266ea61588605eb4a0407d240e83f86752237a0ecb1"},
		}}
	if !reflect.DeepEqual(*a, want) {
		t.Fatalf("abandon values\n got %+v\nwant %+v", *a, want)
	}
	if a.Node != in.ReservedNodeID {
		t.Fatal("the abandoned machine is not on the installation's node")
	}
	for _, id := range []string{a.Machine, a.Node, a.Checkpoint, a.SuspendOp, a.ResumeOp, a.Retirement, a.Owner} {
		if !faultID.MatchString(id) {
			t.Fatalf("ID %q", id)
		}
	}
	for _, h := range []string{a.RetirementCommandSHA, a.OwnershipFileSHA256, a.ManifestSHA256} {
		if !hexPin.MatchString(h) {
			t.Fatalf("hash %q", h)
		}
	}
	useInstall(t, in)
	if err := m5Unpinned(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	PrintAllowlist(&out)
	if !strings.Contains(out.String(), "ABANDON w3c-f4") || strings.Contains(out.String(), "handoff-stage") {
		t.Fatalf("allowlist:\n%s", out.String())
	}
}
