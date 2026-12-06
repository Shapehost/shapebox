//go:build linux

package m3teardown

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The post-reset form of the W3″ shape (w3pp-e4-cold, runbook "M-C
// post-reset route"): the W3″ fixture after the lab host's reset. The VMM,
// its namespace, table and host link died with the old boot; the node,
// helper and network units were never started on the new boot; the lab tree
// is inside the image (fakeLab.coldImage) with no loop device and no mount,
// the mount point the empty directory below it; ip_forward is the boot
// default. Plan attaches the image read-only itself.

const (
	coldImageTree = "/fake-lab-image-tree"
	coldNewDataID = "88"
)

// useM5W3ppColdAbandon selects a deep copy of the attach route's record
// (InstallM5W3ppColdAttachAbandon), or with loss of the accept-loss route
// the command binds (InstallM5W3ppColdAbandon), whose dead jail is the
// fixture jail's runtime ID.
func useM5W3ppColdAbandon(t *testing.T, loss bool) *M5Spec {
	t.Helper()
	base := w3ppColdAttachAbandon
	if loss {
		base = w3ppColdAbandon
	}
	a := base
	a.OwnerRecords = append([]string(nil), base.OwnerRecords...)
	a.Artifacts = map[string]AbandonArtifact{}
	a.Policies = []AbandonPolicy{}
	c := *base.Cold
	c.RuntimeUID, c.RuntimeGID = jailUID, jailUID
	a.Cold = &c
	in := abandonInstallation(InstallM520261127, &a)
	useInstall(t, in)
	return in.M5
}

type coldFixture struct {
	*w3ppFixture
	// tree is the lab tree's digest before plan (what nothing may change).
	tree string
	// layout is the accept-loss fixture's service plan layout.
	layout *installLayout
}

func coldForwardingJSON(boot string) json.RawMessage {
	return json.RawMessage(`{"boot_id":"` + boot + `","kernel":"6.8.0-151-generic","values":{"ip_forward":0}}`)
}

func newM5W3ppColdFixture(t *testing.T) *coldFixture { return newColdFixture(t, false) }

func newColdFixture(t *testing.T, loss bool) *coldFixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root required for ownership fixtures; run in the bounded Linux container")
	}
	useM5W3ppColdAbandon(t, loss)
	f := newFixtureCP(t, labCPID)
	// The coordinator's recorded acceptance of the post-reset boot (MC-R.1),
	// after the fixture's own Use.
	if err := AcceptBoot(coldTestBoot, coldTestAcceptance); err != nil {
		t.Fatal(err)
	}
	oldMisc := procMisc
	procMisc = filepath.Join(t.TempDir(), "misc")
	t.Cleanup(func() { procMisc = oldMisc })
	s := selected.M5
	a := s.Abandon
	mf := &m5Fixture{fixture: f, spec: s, installed: map[string]string{}, target: map[string]string{}}
	af := &m5AbandonFixture{m5Fixture: mf, a: a, ws: labMount() + "/" + workspaceRel}
	// This boot's misc table assigns userfaultfd another minor than the
	// installation boot's (124 below): the post-reset rule must not read it.
	af.misc(" 57 memory_bandwidth\n125 userfaultfd\n183 hw_random\n236 device-mapper\n")
	af.owner = af.ws + "/fleet/" + a.Owner
	wf := &w3ppFixture{m5AbandonFixture: af, api: -1}
	cf := &coldFixture{w3ppFixture: wf}
	s.HelperA = NodeAgentSHA256
	f.host.lab = &fakeLab{mounted: true, attached: true, discard: "0", backing: s.Image, mountID: s.LabMountID, freeBase: 20 << 30,
		details: map[string]UnitDetail{}, transition: s.Transition, abandon: expectedAbandonCP(a)}
	f.host.cp.MachinesNotDeleted, f.host.cp.MachineHolds, f.host.cp.CheckpointHolds, f.host.cp.CheckpointsOpen = 1, 1, 1, 1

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
	f.dir(LabRoot, 0o755)
	f.file(ToolDir+"/apply-result-apply.json", `{"replayed":false}`, 0o600)
	f.file(ToolDir+"/apply-result-replay.json", `{"replayed":true}`, 0o600)
	mf.writeM5Receipts()
	f.writeJournal(ExpectedJournal())
	f.file(NodeState+"/revoked.json", `{"version":1,"node_id":"`+ReservedNodeID+`","certificate_sha256":"`+strings.Repeat("d", 64)+`","path":"`+NodeState+`/identity.json","observed_at":"2026-11-28T08:31:28Z"}`, 0o600)
	f.chown(NodeState+"/revoked.json", NodeUID, NodeGID)
	// The owner as W3″ left it; the jailer made userfaultfd on the
	// installation boot (124), and the VMM's API socket is stale now.
	af.misc(" 57 memory_bandwidth\n124 userfaultfd\n183 hw_random\n236 device-mapper\n")
	wf.writeLiveOwner()
	af.misc(" 57 memory_bandwidth\n125 userfaultfd\n183 hw_random\n236 device-mapper\n")
	if wf.api >= 0 {
		unix.Close(wf.api)
		wf.api = -1
	}
	_, stateName := snapshotOutputs(a)
	st, err := os.Stat(f.env.path(wf.jail() + "/" + stateName))
	if err != nil {
		t.Fatal(err)
	}
	a.Cold.SnapshotStateBytes = st.Size()

	// The reset: no process of the installation but the CP, every unit
	// never started, no network object, the lab tree back in the image.
	h := f.host
	h.id.BootID = coldTestBoot
	delete(h.procs, nodePID)
	delete(h.procs, helperPID)
	h.running = remove(remove(h.running, NodeUnit), HelperUnit)
	for _, u := range coldUnits {
		st := h.units[u]
		st.ActiveState, st.SubState, st.MainPID = "inactive", "dead", 0
		h.units[u] = st
		h.lab.details[u] = UnitDetail{Result: "success"}
	}
	os.RemoveAll(f.env.path(HelperRuntimeDir))
	os.RemoveAll(f.env.path(NodeCredentials))
	h.netns = []string{"lab-unrelated"}
	h.fw = FirewallState{}
	// /run is tmpfs: the reboot removed route-account's /run/sshd, and
	// ssh.service never started on the run boot (MC-R r3), so sshd -t and -T
	// refuse until something makes it (m5_cold_sshd.go).
	os.RemoveAll(f.env.path(RunSSHD))
	h.privsep = true
	h.fwd = "cold"
	h.lab.coldFwd = coldForwardingJSON(coldTestBoot)
	if err = os.Rename(f.env.path(labMount()), f.env.path(coldImageTree)); err != nil {
		t.Fatal(err)
	}
	f.dir(labMount(), 0o700)
	l := h.lab
	l.mounted, l.attached, l.backing, l.mountID = false, false, "", ""
	l.coldImage, l.coldDevice, l.dataMountID = coldImageTree, "/dev/loop5", coldNewDataID
	cf.tree = treeDigest(t, f.env.path(coldImageTree))
	t.Cleanup(func() {
		if wf.api >= 0 {
			unix.Close(wf.api)
		}
	})
	return cf
}

// treeDigest is every path below root with its type, owner, mode, size,
// device number and content hash: what a read-only mount keeps.
func treeDigest(t *testing.T, root string) string {
	t.Helper()
	h := sha256.New()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		var st unix.Stat_t
		if err = unix.Lstat(p, &st); err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		sum := ""
		if d.Type().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			x := sha256.Sum256(b)
			sum = hex.EncodeToString(x[:])
		}
		io.WriteString(h, rel+" "+strings.Join([]string{d.Type().String(), itoa(st.Uid), itoa(st.Gid), itoa(st.Mode), itoa(st.Size), itoa(st.Rdev), sum}, " ")+"\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func itoa[T ~int64 | ~uint64 | ~uint32](v T) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func (cf *coldFixture) planCold() (string, *Manifest, error) {
	return cf.env.Plan(context.Background(), PlanOptions{BootID: coldTestBoot, Revocation: RevocationRevoked, Database: DatabaseDrop})
}

func (cf *coldFixture) mustPlanCold() (string, *Manifest) {
	cf.t.Helper()
	sha, m, err := cf.planCold()
	if err != nil {
		cf.t.Fatal(err)
	}
	return sha, m
}

// requireReleased: no loop device, no mount, the tree back in the image
// unchanged, the mount point the empty directory, and no manifest.
func (cf *coldFixture) requireReleased(t *testing.T) {
	t.Helper()
	l := cf.host.lab
	if l.attached || l.mounted {
		t.Fatalf("a refused plan left the image attached %v or mounted %v", l.attached, l.mounted)
	}
	if names, err := readNames(cf.env.path(labMount())); err != nil || len(names) != 0 {
		t.Fatalf("the mount point is not empty after the release: %v %v", names, err)
	}
	if got := treeDigest(t, cf.env.path(coldImageTree)); got != cf.tree {
		t.Fatal("the lab tree changed")
	}
	if ok, _ := exists(cf.env.path(StateDir + "/" + manifestName)); ok {
		t.Fatal("a refused plan wrote a manifest")
	}
}

// TestM5W3ppColdEndToEnd: the post-reset shape plans on the new boot with
// the image attached read-only, binds the attach, the never-started units
// and the boot-default forwarding; apply runs no network-recover and no 02q,
// stops nothing that runs but the CP, archives the read-only tree (the owner
// at its workspace path), drops the database after the dump, then unmounts,
// detaches and removes the image. Nothing on the lab filesystem changed.
func TestM5W3ppColdEndToEnd(t *testing.T) {
	cf := newM5W3ppColdFixture(t)
	a, l := cf.a, cf.host.lab
	intent, err := os.ReadFile(cf.env.path(coldImageTree + "/" + workspaceRel + "/fleet/" + a.Owner + "/" + suspendIntentRel(a)))
	if err != nil || int64(len(intent)) != a.Cold.SuspendIntentBytes {
		t.Fatal("fixture intent", err)
	}
	// The pre-reset shape cannot plan here: its boot is gone.
	sha, m := cf.mustPlanCold()
	if l.attaches != 1 || l.mounts != 1 || !l.attached || !l.mounted || !l.readOnly || l.unmounts != 0 || l.detaches != 0 {
		t.Fatalf("plan's attach: attaches %d mounts %d", l.attaches, l.mounts)
	}
	c := m.M5.Cold
	if c == nil || c.Log != (LabLog{Tail: "1516", Head: "1520", State: "DIRTY", Transactions: 2, SuperblockItems: 2}) || c.BootID != coldTestBoot || c.BootAcceptanceSHA256 != coldTestAcceptance || c.InstallBootID != BootID || c.LoopDevice != "/dev/loop5" || c.MountOptions != coldMountOptions ||
		c.Mount.MountID != coldMountedID || c.DataMount.MountID != coldNewDataID || !reflect.DeepEqual(m.M5.LabMount, c.Mount) || c.HeldClaim != a.Owner ||
		!sameJSON(c.Forwarding, l.coldFwd) || len(c.Units) != 3 || c.MountPoint.Kind != "dir" || c.MountPoint.Mode != 0o700 {
		t.Fatalf("cold binding %+v", c)
	}
	if m.BootID != coldTestBoot || m.M5.LiveVMM != nil || m.M5.RevokedExit != RevokedExitCold || !m.M5.RevokedSeen || m.M5.Abandon == nil || m.M5.Abandon.Name != "w3pp-e4-cold" ||
		!reflect.DeepEqual(m.M5.Abandon.CP, expectedAbandonCP(a)) || m.M5.Transition != w3ppAbandonTransition {
		t.Fatalf("manifest %+v / %+v", m.M5, m.M5.Abandon)
	}
	if !reflect.DeepEqual(l.exceptSkips, [][]string{abandonSkip(a)}) || !reflect.DeepEqual(l.exceptHeld, []string{a.Owner}) || l.coldFwdReads != 1 || cf.host.heldChecks != 0 {
		t.Fatalf("plan's drain %v held %v, forwarding reads %d, held checks %d", l.exceptSkips, l.exceptHeld, l.coldFwdReads, cf.host.heldChecks)
	}
	// The userfaultfd node keeps the installation boot's minor.
	found := false
	for _, s := range m.M5.Abandon.Specials {
		if strings.HasSuffix(s.Path, "/dev/userfaultfd") {
			found = s.Major == 10 && s.Minor == 124
		}
	}
	if !found {
		t.Fatalf("specials %+v", m.M5.Abandon.Specials)
	}
	r, err := cf.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	if cf.host.recovers != 0 || cf.host.stops[NodeUnit] != 0 || cf.host.stops[HelperUnit] != 0 || cf.host.stops[NetworkUnit] != 0 || cf.host.stops[CPUnit] != 1 {
		t.Fatalf("network-recover %d, stops %v", cf.host.recovers, cf.host.stops)
	}
	if !reflect.DeepEqual(l.drainExcept, [][]string{abandonSkip(a)}) || !reflect.DeepEqual(l.drainExceptOn, []string{a.Owner}) || l.coldFwdReads != 3 {
		t.Fatalf("03's drain %v on %v, forwarding reads %d (plan, 00, 03)", l.drainExcept, l.drainExceptOn, l.coldFwdReads)
	}
	if ok, _ := exists(cf.env.path(StateDir + "/" + stepsDirName + "/" + stepQuarantine + ".intent.json")); ok {
		t.Fatal("02q ran on the read-only lab filesystem")
	}
	if r.BootID != coldTestBoot || r.M5 == nil || r.M5.HelperClose != helperCloseCold || !reflect.DeepEqual(r.M5.Cold, m.M5.Cold) || r.M5.Abandon == nil ||
		r.M5.Abandon.Quarantine != "" || len(r.M5.Abandon.Moved) != 0 || r.M5.Abandon.Quarantined != m.M5.Abandon.Owner || !r.M5.Unmounted || !r.M5.LoopDetached || !r.M5.ImageRemoved ||
		r.Database != DatabaseDrop || r.DatabasePresent || !sameJSON(r.ForwardingSnapshot, l.coldFwd) {
		t.Fatalf("receipt %+v / %+v", r.M5, r.M5.Abandon)
	}
	if l.unmounts != 1 || l.detaches != 1 || l.attached || l.mounted {
		t.Fatalf("unmounts %d detaches %d", l.unmounts, l.detaches)
	}
	// 09b and 09c name the read-only attach plan bound, not the receipt's.
	for step, want := range map[string][2]string{stepLabUnmount: {"mount_id", coldMountedID}, stepLabDetach: {"device", "/dev/loop5"}} {
		_, detail, err := cf.env.readStep(step, "intent", sha)
		var got map[string]string
		if err != nil || json.Unmarshal(detail, &got) != nil || got[want[0]] != want[1] {
			t.Fatalf("%s intent %s, want %s %s (%v)", step, detail, want[0], want[1], err)
		}
	}
	// The archive holds the owner at its workspace path.
	w := labArchiveTarget() + "/" + workspaceRel + "/fleet/" + a.Owner
	got, err := os.ReadFile(cf.env.path(w + "/" + suspendIntentRel(a)))
	if err != nil || !bytes.Equal(got, intent) {
		t.Fatal("the retained intent is not archived byte for byte", err)
	}
	memName, stateName := snapshotOutputs(a)
	wj := labArchiveTarget() + "/" + abandonJail(workspaceRel+"/fleet", a)
	for _, rel := range []string{w + "/" + suspendCaptureRel(a), wj + "/" + stateName, wj + "/vmlinux", w + "/persistent-ownership/" + a.Owner + ".prepared.json",
		labArchiveTarget() + "/service-agent/revoked.json", labArchiveTarget() + "/service-network/" + BootID + "/intent.json"} {
		if ok, _ := exists(cf.env.path(rel)); !ok {
			t.Fatalf("archive lacks %s", rel)
		}
	}
	inPlace := []string{}
	for k := range r.M5.LabArchive.VerifiedInPlace {
		if strings.HasPrefix(k, abandonJail(workspaceRel+"/fleet", a)+"/") {
			inPlace = append(inPlace, strings.TrimPrefix(k, abandonJail(workspaceRel+"/fleet", a)+"/"))
		}
	}
	sort.Strings(inPlace)
	if !reflect.DeepEqual(inPlace, []string{memName, "data.ext4", "root.ext4"}) {
		t.Fatalf("verified in place %v", inPlace)
	}
	for _, n := range inPlace {
		if ok, _ := exists(cf.env.path(wj + "/" + n)); ok {
			t.Fatalf("%s was copied", n)
		}
	}
	if ok, _ := exists(cf.env.path(labArchiveTarget() + "/" + a.Quarantine)); ok {
		t.Fatal("a quarantine is in the archive")
	}
	// The read-only tree is unchanged (09b put it back into the image).
	if got := treeDigest(t, cf.env.path(coldImageTree)); got != cf.tree {
		t.Fatal("the lab filesystem changed during the post-reset teardown")
	}
	for _, p := range []string{m5().Image, m5().ImageDir, labMount()} {
		if ok, _ := exists(cf.env.path(p)); ok {
			t.Fatalf("%s remains", p)
		}
	}
	again, err := cf.apply(sha)
	if err != nil || !bytes.Equal(canonical(again.M5), canonical(r.M5)) {
		t.Fatal("re-run of a completed apply differs", err)
	}
}

// TestM5W3ppColdPlanRefusesBeforeTheAttach: what plan checks before it
// attaches anything refuses with nothing attached.
func TestM5W3ppColdPlanRefusesBeforeTheAttach(t *testing.T) {
	cases := []struct {
		name string
		edit func(cf *coldFixture)
		want string
	}{
		{"the installation boot", func(cf *coldFixture) { cf.host.id.BootID = BootID }, "refusing boot"},
		{"another boot", func(cf *coldFixture) { cf.host.id.BootID = "00000000-0000-0000-0000-000000000000" }, "refusing boot"},
		// A boot the coordinator did not accept: the next power loss's.
		{"a boot not accepted", func(cf *coldFixture) { cf.host.id.BootID = coldOtherBoot }, "refusing boot " + coldOtherBoot + ": teardown is bound to boot " + coldTestBoot},
		// The retired post-reset boot refuses too.
		{"the first post-reset boot", func(cf *coldFixture) { cf.host.id.BootID = retiredBoots[2] }, "refusing boot"},
		{"the helper started", func(cf *coldFixture) {
			u := cf.host.units[HelperUnit]
			u.ActiveState, u.SubState, u.MainPID = "active", "running", helperPID
			cf.host.units[HelperUnit] = u
		}, "not the exact service identity"},
		{"the helper ran and stopped", func(cf *coldFixture) {
			cf.host.lab.details[HelperUnit] = UnitDetail{Result: "success", ExecMainCode: 1, ExecMainPID: 4100, ExecMainStartMonotonic: 9}
		}, "not the never-started form"},
		{"the helper failed", func(cf *coldFixture) {
			u := cf.host.units[HelperUnit]
			u.ActiveState, u.SubState = "failed", "failed"
			cf.host.units[HelperUnit] = u
		}, "unexpected"},
		{"the node ran", func(cf *coldFixture) {
			cf.host.lab.details[NodeUnit] = UnitDetail{Result: "success", ExecMainCode: 1, ExecMainStatus: 77, ExecMainPID: 4101, ExecMainStartMonotonic: 9}
		}, "not the never-started form"},
		{"the node restarted", func(cf *coldFixture) { cf.host.lab.details[NodeUnit] = UnitDetail{Result: "success", NRestarts: 1} }, "not the never-started form"},
		{"the network unit ran", func(cf *coldFixture) {
			u := cf.host.units[NetworkUnit]
			u.ActiveState, u.SubState = "active", "exited"
			cf.host.units[NetworkUnit] = u
		}, "unexpected"},
		{"the network unit's exec record", func(cf *coldFixture) {
			cf.host.lab.details[NetworkUnit] = UnitDetail{Result: "success", ExecMainCode: 1, ExecMainPID: 700, ExecMainStartMonotonic: 5}
		}, "not the never-started form"},
		{"a VMM process", func(cf *coldFixture) {
			ids := []uint32{jailUID, jailUID, jailUID, jailUID}
			cf.host.procs[5890] = Process{PID: 5890, PPID: 1, UIDs: ids, GIDs: ids, StartTicks: 1, Exe: "/firecracker"}
		}, "refusing owned or unexpected process"},
		{"the node not revoked", func(cf *coldFixture) { cf.host.cp.Nodes[0].State, cf.host.cp.Nodes[0].Revoked = "Validating", false }, "node is not revoked"},
		{"a suspend receipt row", func(cf *coldFixture) { cf.host.lab.abandon.Checkpoints[0].Suspended = true }, "(nothing attached)"},
		{"a released reservation", func(cf *coldFixture) { cf.host.lab.abandon.MachineReservations[0].ComputeReleased = true }, "(nothing attached)"},
		{"a new attempt row", func(cf *coldFixture) { cf.host.lab.abandon.Attempts = []AbandonAttempt{{Op: strings.Repeat("3", 32)}} }, "(nothing attached)"},
		{"a loop holds the image", func(cf *coldFixture) { cf.host.lab.extraLoops = []string{"/dev/loop9"} }, "no loop device holding it"},
		{"already attached", func(cf *coldFixture) {
			l := cf.host.lab
			l.attached, l.backing, l.device = true, m5().Image, "/dev/loop5"
		}, "no loop device holding it"},
		{"something mounted there", func(cf *coldFixture) { cf.host.lab.nested = []string{labMount() + "/x"} }, "nothing mounted"},
		{"an fstab line", func(cf *coldFixture) { cf.host.lab.persistent = []string{"/etc/fstab: x"} }, "nothing mounted"},
		{"the mount point not empty", func(cf *coldFixture) { cf.file(labMount()+"/service-network", "x", 0o600) }, "not the empty root 0700 directory"},
		{"the mount point 0755", func(cf *coldFixture) { os.Chmod(cf.env.path(labMount()), 0o755) }, "not the empty root 0700 directory"},
		{"the mount point gone", func(cf *coldFixture) { os.Remove(cf.env.path(labMount())) }, "m5-desktop-runtime"},
		{"the data XFS read-only", func(cf *coldFixture) { cf.host.lab.dataOptions = []string{"ro", "relatime"} }, "data XFS"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cf := newM5W3ppColdFixture(t)
			c.edit(cf)
			_, _, err := cf.planCold()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			if c.name != "already attached" && cf.host.lab.attaches != 0 {
				t.Fatalf("plan attached the image (%d) before refusing", cf.host.lab.attaches)
			}
			if c.name == "already attached" || c.name == "the mount point gone" || c.name == "the mount point not empty" {
				return
			}
			cf.requireReleased(t)
		})
	}
	t.Run("the installation boot's --boot-id", func(t *testing.T) {
		cf := newM5W3ppColdFixture(t)
		_, _, err := cf.env.Plan(context.Background(), PlanOptions{BootID: BootID, Revocation: RevocationRevoked, Database: DatabaseDrop})
		if err == nil || !strings.Contains(err.Error(), "plan is bound to boot "+coldTestBoot) || cf.host.lab.attaches != 0 {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no accepted boot", func(t *testing.T) {
		cf := newM5W3ppColdFixture(t)
		acceptedBoot, acceptedBootSHA256 = "", ""
		for _, b := range []string{coldTestBoot, ""} {
			_, _, err := cf.env.Plan(context.Background(), PlanOptions{BootID: b, Revocation: RevocationRevoked, Database: DatabaseDrop})
			if err == nil || !strings.Contains(err.Error(), "coordinator-accepted boot; none was given") || cf.host.lab.attaches != 0 {
				t.Fatalf("%q: got %v", b, err)
			}
		}
		if err := cf.env.checkIdentity(context.Background()); err == nil || !strings.Contains(err.Error(), "none was given") {
			t.Fatalf("identity without an accepted boot: %v", err)
		}
	})
	t.Run("an accepted boot lab02 is not on", func(t *testing.T) {
		cf := newM5W3ppColdFixture(t)
		acceptedBoot, acceptedBootSHA256 = "", ""
		if err := AcceptBoot(coldOtherBoot, coldTestAcceptance); err != nil {
			t.Fatal(err)
		}
		_, _, err := cf.env.Plan(context.Background(), PlanOptions{BootID: coldOtherBoot, Revocation: RevocationRevoked, Database: DatabaseDrop})
		if err == nil || !strings.Contains(err.Error(), "refusing boot "+coldTestBoot+": teardown is bound to boot "+coldOtherBoot) || cf.host.lab.attaches != 0 {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("keep or not-reached", func(t *testing.T) {
		cf := newM5W3ppColdFixture(t)
		for _, o := range []PlanOptions{{BootID: coldTestBoot, Revocation: RevocationRevoked, Database: DatabaseKeep}, {BootID: coldTestBoot, Revocation: RevocationNotReached, Database: DatabaseDrop}} {
			if _, _, err := cf.env.Plan(context.Background(), o); err == nil || cf.host.lab.attaches != 0 {
				t.Fatalf("%+v planned or attached: %v", o, err)
			}
		}
	})
}

// TestM5W3ppColdPlanReleasesOnEveryRefusal: every refusal after the attach
// unmounts and detaches the image again, so a failed plan leaves no loop
// device or mount (and changed nothing in the image).
func TestM5W3ppColdPlanReleasesOnEveryRefusal(t *testing.T) {
	owner := func(rel, body string) func(cf *coldFixture) {
		return func(cf *coldFixture) {
			p := coldImageTree + "/" + workspaceRel + "/fleet/" + cf.a.Owner + "/" + rel
			cf.dir(filepath.Dir(p), 0o700)
			cf.file(p, body, 0o600)
		}
	}
	jail := func(cf *coldFixture) string {
		return coldImageTree + "/" + abandonJail(workspaceRel+"/fleet", cf.a)
	}
	cases := []struct {
		name string
		edit func(cf *coldFixture)
		want string
	}{
		{"losetup fails", func(cf *coldFixture) { cf.host.lab.attachErr = errors.New("losetup: failed to set up loop device") }, "read-only attach of the lab image refused"},
		{"losetup prints no device", func(cf *coldFixture) { cf.host.lab.attachDevice = "loop5" }, "not a loop device"},
		{"the loop is writable", func(cf *coldFixture) { cf.host.lab.afterAttach = func(l *fakeLab) { l.readOnly = false } }, "not exactly one read-only loop device"},
		{"an inode in the log", func(cf *coldFixture) {
			cf.host.lab.coldLog = &LabLog{Tail: "8", Head: "18", State: "DIRTY", Transactions: 2, SuperblockItems: 2, OtherItems: 11, FirstOther: "INO:"}
		}, "unreplayed changes beyond the superblock"},
		{"an unknown log state", func(cf *coldFixture) { cf.host.lab.coldLog = &LabLog{Tail: "35", Head: "35", State: "UNKNOWN"} }, "unreplayed changes beyond the superblock"},
		{"the log unreadable", func(cf *coldFixture) { cf.host.lab.coldLog = &LabLog{} }, "unreplayed changes beyond the superblock"},
		{"the mount fails", func(cf *coldFixture) { cf.host.lab.mountErr = errors.New("mount: wrong fs type") }, "read-only mount of the lab filesystem refused"},
		{"the mount is rw", func(cf *coldFixture) { cf.host.lab.afterMount = func(l *fakeLab) { l.roMount = false } }, "not one read-only"},
		{"the forwarding check refuses", func(cf *coldFixture) {
			cf.host.lab.coldFwdErr = errors.New("recovery required: .../service-network/a185ab02-cb3d-4dd0-a176-66f6d902332f exists: the owned forwarding preparation ran on this boot")
		}, "ran on this boot"},
		{"the forwarding of another boot", func(cf *coldFixture) { cf.host.lab.coldFwd = coldForwardingJSON(BootID) }, "not of boot"},
		{"the drain refuses", func(cf *coldFixture) { cf.host.lab.exceptErr = errors.New("checkpoint history unresolved") }, "drain verifier"},
		{"a managed namespace", func(cf *coldFixture) { cf.host.netns = []string{"ac-persistent-" + cf.a.Owner} }, "managed network namespace"},
		{"a firewall table", func(cf *coldFixture) { cf.host.fw = FirewallState{NftablesLines: 17} }, "firewall rules present"},
		{"the intent one byte longer", func(cf *coldFixture) {
			p := coldImageTree + "/" + workspaceRel + "/fleet/" + cf.a.Owner + "/" + suspendIntentRel(cf.a)
			os.Remove(cf.env.path(p))
			cf.file(p, cf.a.SuspendCommand+"\n", 0o600)
		}, "not the 2451 M-C r2 observed"},
		{"the intent another command", func(cf *coldFixture) {
			p := coldImageTree + "/" + workspaceRel + "/fleet/" + cf.a.Owner + "/" + suspendIntentRel(cf.a)
			os.Remove(cf.env.path(p))
			cf.file(p, strings.Replace(cf.a.SuspendCommand, `"vcpus":1`, `"vcpus":2`, 1), 0o600)
		}, "differs from the control plane's suspend command"},
		{"the intent gone", func(cf *coldFixture) {
			os.Remove(cf.env.path(coldImageTree + "/" + workspaceRel + "/fleet/" + cf.a.Owner + "/" + suspendIntentRel(cf.a)))
		}, "abandoned shape differs"},
		{"a suspend receipt", owner("persistent-checkpoints/"+w3ppAbandon.SuspendOp+".suspended.json", "{}"), "not exactly the retained suspend intent"},
		{"a capture file", owner("checkpoint-captures/"+w3ppAbandon.Checkpoint+"/memory.snap", "x"), "not the one empty directory"},
		{"a manifest", owner("checkpoint-artifacts/"+w3ppAbandon.Checkpoint+"/manifest.json", "{}"), "beyond the bound shape"},
		{"the state output another size", func(cf *coldFixture) {
			_, s := snapshotOutputs(cf.a)
			cf.file(jail(cf)+"/"+s, "jail state x", 0o600)
			cf.chown(jail(cf)+"/"+s, jailUID, jailUID)
		}, "not Firecracker's"},
		{"the memory output owner", func(cf *coldFixture) {
			m, _ := snapshotOutputs(cf.a)
			cf.chown(jail(cf)+"/"+m, 0, 0)
		}, "not Firecracker's"},
		{"no revoked.json", func(cf *coldFixture) { os.Remove(cf.env.path(coldImageTree + "/service-agent/revoked.json")) }, "revoked.json"},
		{"a journal for this boot", func(cf *coldFixture) {
			cf.dir(coldImageTree+"/service-network/"+coldTestBoot, 0o700)
		}, "unexpected"},
		{"a quarantine", func(cf *coldFixture) { cf.dir(coldImageTree+"/"+cf.a.Quarantine, 0o700) }, "already exists on the lab filesystem"},
		{"an extra fleet entry", func(cf *coldFixture) {
			cf.file(coldImageTree+"/"+workspaceRel+"/fleet/"+strings.Repeat("9", 32)+".json", "{}", 0o600)
		}, "fleet holds"},
		{"userfaultfd not a misc device", func(cf *coldFixture) {
			os.Remove(cf.env.path(jail(cf) + "/dev/userfaultfd"))
			if err := unix.Mknod(cf.env.path(jail(cf)+"/dev/userfaultfd"), unix.S_IFCHR|0o600, int(unix.Mkdev(1, 124))); err != nil {
				cf.t.Fatal(err)
			}
			os.Lchown(cf.env.path(jail(cf)+"/dev/userfaultfd"), jailUID, jailUID)
		}, "differs from a stopped Firecracker jail's"},
		{"a live listener on the API socket", func(cf *coldFixture) {
			// Something listens on the dead VMM's socket.
			os.Remove(cf.env.path(jail(cf) + "/api.socket"))
			cf.api = cf.bindSocket(jail(cf)+"/api.socket", jailUID)
		}, "has a live listener"},
		{"the image another size", func(cf *coldFixture) { os.Truncate(cf.env.path(m5().Image), m5().ImageBytes-1) }, "not the root 0600 image"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cf := newM5W3ppColdFixture(t)
			c.edit(cf)
			cf.tree = treeDigest(t, cf.env.path(coldImageTree))
			_, _, err := cf.planCold()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			if strings.Contains(err.Error(), "releasing the read-only lab attach failed") {
				t.Fatal(err)
			}
			if c.name != "the image another size" && cf.host.lab.attaches != 1 {
				t.Fatalf("attaches %d", cf.host.lab.attaches)
			}
			cf.requireReleased(t)
		})
	}
	t.Run("a release that cannot unmount says so", func(t *testing.T) {
		cf := newM5W3ppColdFixture(t)
		cf.host.lab.exceptErr = errors.New("checkpoint history unresolved")
		cf.host.lab.busy = true
		_, _, err := cf.planCold()
		if err == nil || !strings.Contains(err.Error(), "drain verifier") || !strings.Contains(err.Error(), "releasing the read-only lab attach failed") || !strings.Contains(err.Error(), "coordinator review") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a release whose detach leaves the device says so", func(t *testing.T) {
		// losetup -d exits 0 on a device still in use and only sets autoclear:
		// the release must see the loop device remain.
		cf := newM5W3ppColdFixture(t)
		cf.host.lab.exceptErr = errors.New("checkpoint history unresolved")
		cf.host.lab.detachKeeps = true
		_, _, err := cf.planCold()
		if err == nil || !strings.Contains(err.Error(), "drain verifier") || !strings.Contains(err.Error(), "loop devices still hold the image") || !strings.Contains(err.Error(), "coordinator review") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a second plan after a refused one", func(t *testing.T) {
		cf := newM5W3ppColdFixture(t)
		cf.host.lab.exceptErr = errors.New("checkpoint history unresolved")
		if _, _, err := cf.planCold(); err == nil {
			t.Fatal("planned")
		}
		cf.host.lab.exceptErr = nil
		if _, _, err := cf.planCold(); err != nil {
			t.Fatal(err)
		}
		if cf.host.lab.attaches != 2 || !cf.host.lab.mounted {
			t.Fatal("the second plan did not attach")
		}
	})
}

// TestM5W3ppColdApplyRefusesDrift: apply re-checks the post-reset binding
// before every changing step.
func TestM5W3ppColdApplyRefusesDrift(t *testing.T) {
	ws := func(cf *coldFixture) string { return labMount() + "/" + workspaceRel + "/fleet/" + cf.a.Owner }
	cases := []struct {
		name string
		edit func(cf *coldFixture)
		want string
		// step, when set, is the step that must refuse (nothing journaled
		// after it).
		step string
	}{
		{"the helper started", func(cf *coldFixture) {
			cf.host.lab.details[HelperUnit] = UnitDetail{Result: "success", ExecMainCode: 1, ExecMainPID: 4200, ExecMainStartMonotonic: 3}
		}, "not the never-started form", ""},
		{"the network unit started", func(cf *coldFixture) {
			u := cf.host.units[NetworkUnit]
			u.ActiveState, u.SubState = "active", "exited"
			cf.host.units[NetworkUnit] = u
			cf.host.lab.details[NetworkUnit] = UnitDetail{Result: "success", ExecMainCode: 1, ExecMainPID: 4201, ExecMainStartMonotonic: 4}
		}, "not the never-started form", ""},
		{"the network unit active, no exec record", func(cf *coldFixture) {
			u := cf.host.units[NetworkUnit]
			u.ActiveState, u.SubState = "active", "exited"
			cf.host.units[NetworkUnit] = u
		}, "not the never-started form", ""},
		{"another boot", func(cf *coldFixture) { cf.host.id.BootID = BootID }, "refusing boot", ""},
		{"the forwarding changed", func(cf *coldFixture) {
			cf.host.lab.coldFwd = json.RawMessage(`{"boot_id":"` + coldTestBoot + `","values":{"ip_forward":1}}`)
		}, "forwarding state changed since plan", stepRecheck},
		{"remounted", func(cf *coldFixture) { cf.host.lab.mountID = "40" }, "not the planned read-only mount", ""},
		{"remounted rw", func(cf *coldFixture) { cf.host.lab.roMount = false }, "not the planned read-only mount", ""},
		{"the loop made writable", func(cf *coldFixture) { cf.host.lab.readOnly = false }, "not exactly the planned read-only", ""},
		{"the lab filesystem changed", func(cf *coldFixture) {
			p := ws(cf) + "/persistent/" + cf.a.Owner + ".intent.json"
			os.Remove(cf.env.path(p))
			cf.file(p, `{"x":1}`, 0o600)
		}, "read-only lab filesystem changed since plan", ""},
		{"a new row", func(cf *coldFixture) { cf.host.lab.abandon.Checkpoints[0].Abort = true }, "changed since plan", ""},
		{"the drain at 03", func(cf *coldFixture) {
			cf.host.lab.drainExceptErr = errors.New("owned runtime namespace blocks forwarding recovery")
		}, "runtime drain verifier", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cf := newM5W3ppColdFixture(t)
			sha, _ := cf.mustPlanCold()
			c.edit(cf)
			_, err := cf.apply(sha)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			if c.step != "" {
				if !strings.HasPrefix(err.Error(), c.step+": ") {
					t.Fatalf("refused at %v, want %s", err, c.step)
				}
				if ok, _, _ := cf.env.readStep(stepNodeStop, "intent", sha); ok {
					t.Fatal("01 began after the refusal at 00")
				}
			}
			// Nothing was removed: the image attached and mounted, the
			// database present, the CP not stopped.
			l := cf.host.lab
			if !l.attached || !l.mounted || l.unmounts != 0 || l.detaches != 0 || !cf.host.catalog.DatabaseExists || cf.host.stops[CPUnit] != 0 {
				t.Fatalf("apply changed something before refusing: attached %v mounted %v db %v cp stops %d", l.attached, l.mounted, cf.host.catalog.DatabaseExists, cf.host.stops[CPUnit])
			}
		})
	}
	// The accepted boot and its acceptance digest are the manifest's: apply
	// given another value, or none, refuses before any step.
	for name, accept := range map[string][2]string{
		"another accepted boot":     {coldOtherBoot, coldTestAcceptance},
		"another acceptance digest": {coldTestBoot, strings.Repeat("e", 64)},
		"no accepted boot":          {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			cf := newM5W3ppColdFixture(t)
			sha, _ := cf.mustPlanCold()
			acceptedBoot, acceptedBootSHA256 = "", ""
			if accept[0] != "" {
				if err := AcceptBoot(accept[0], accept[1]); err != nil {
					t.Fatal(err)
				}
				cf.host.id.BootID = accept[0]
			}
			_, err := cf.apply(sha)
			if err == nil {
				t.Fatal("applied")
			}
			if ok, _, _ := cf.env.readStep(stepRecheck, "done", sha); ok {
				t.Fatalf("00 ran: %v", err)
			}
			if l := cf.host.lab; !l.attached || !l.mounted || l.unmounts != 0 || !cf.host.catalog.DatabaseExists {
				t.Fatal("apply changed something before refusing")
			}
		})
	}
	// 00 and 03 re-check the boot: lab02 on any other boot (a power loss
	// after the plan) refuses there, with nothing removed.
	for _, step := range []string{stepRecheck, stepForwarding} {
		t.Run("a boot change before "+step, func(t *testing.T) {
			cf := newM5W3ppColdFixture(t)
			sha, _ := cf.mustPlanCold()
			if step == stepRecheck {
				cf.host.id.BootID = coldOtherBoot
			} else {
				cf.env.Fault = func(p string) error {
					if p == stepHelperStop+":after-gone" {
						cf.host.id.BootID = coldOtherBoot
					}
					return nil
				}
			}
			_, err := cf.apply(sha)
			if err == nil || !strings.HasPrefix(err.Error(), step+": ") || !strings.Contains(err.Error(), "refusing boot "+coldOtherBoot) {
				t.Fatalf("got %v, want a boot refusal at %s", err, step)
			}
			if ok, _, _ := cf.env.readStep(step, "done", sha); ok {
				t.Fatalf("%s completed on another boot", step)
			}
			if l := cf.host.lab; !l.attached || !l.mounted || l.unmounts != 0 || !cf.host.catalog.DatabaseExists || cf.host.stops[CPUnit] != 0 {
				t.Fatal("apply changed something before refusing")
			}
		})
	}
	t.Run("a manifest of the pre-reset shape", func(t *testing.T) {
		cf := newM5W3ppColdFixture(t)
		sha, _ := cf.mustPlanCold()
		// The same manifest under w3pp-e4's binding refuses.
		useInstall(t, abandonInstallation(InstallM520261127, &w3ppAbandon))
		if _, err := cf.apply(sha); err == nil {
			t.Fatal("the post-reset manifest applied under w3pp-e4")
		}
	})
	t.Run("the forwarding journal changed before 03", func(t *testing.T) {
		cf := newM5W3ppColdFixture(t)
		sha, _ := cf.mustPlanCold()
		cf.env.Fault = func(p string) error {
			if p == stepHelperStop+":after-gone" {
				cf.file(NetworkJournal+"/"+BootID+"/rollback.json", "{}", 0o600)
			}
			return nil
		}
		if _, err := cf.apply(sha); err == nil || !strings.Contains(err.Error(), "03-forwarding-rollback: network journal changed since plan") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("the forwarding changed between 00 and 03", func(t *testing.T) {
		cf := newM5W3ppColdFixture(t)
		sha, _ := cf.mustPlanCold()
		cf.env.Fault = func(p string) error {
			if p == stepHelperStop+":after-gone" {
				// Still the post-reboot form (an interface recreated with
				// another index passes the verifier), but not the plan's.
				cf.host.lab.coldFwd = json.RawMessage(`{"boot_id":"` + coldTestBoot + `","interfaces":{"ens3":9}}`)
			}
			return nil
		}
		if _, err := cf.apply(sha); err == nil || !strings.Contains(err.Error(), "03-forwarding-rollback: refusing: the forwarding state changed since plan") {
			t.Fatalf("got %v", err)
		}
		if cf.host.lab.unmounts != 0 || cf.host.stops[CPUnit] != 0 {
			t.Fatal("apply went on after 03 refused")
		}
	})
	t.Run("a tampered manifest", func(t *testing.T) {
		for name, edit := range map[string]func(m map[string]any){
			"the node exit":   func(m map[string]any) { m["revoked_node_exit"] = "collected" },
			"the node marker": func(m map[string]any) { m["revoked_marker"] = false },
			"another loop": func(m map[string]any) {
				c := m["cold"].(map[string]any)
				c["loop_device"] = "/dev/vdb"
				c["lab_mount"].(map[string]any)["source"] = "/dev/vdb"
				m["lab_mount"].(map[string]any)["source"] = "/dev/vdb"
			},
			"a started unit": func(m map[string]any) {
				m["cold"].(map[string]any)["units_never_started"].(map[string]any)[HelperUnit].(map[string]any)["exec_main_pid"] = 7
			},
			// The acceptance the coordinator's M5-H6(h) go-ahead covers.
			"another accepted boot":     func(m map[string]any) { m["cold"].(map[string]any)["boot_id"] = coldOtherBoot },
			"another acceptance digest": func(m map[string]any) { m["cold"].(map[string]any)["boot_acceptance_sha256"] = strings.Repeat("e", 64) },
			"no acceptance digest":      func(m map[string]any) { delete(m["cold"].(map[string]any), "boot_acceptance_sha256") },
		} {
			t.Run(name, func(t *testing.T) {
				cf := newM5W3ppColdFixture(t)
				cf.mustPlanCold()
				p := StateDir + "/" + manifestName
				var m map[string]any
				raw, err := os.ReadFile(cf.env.path(p))
				if err != nil || json.Unmarshal(raw, &m) != nil {
					t.Fatal(err)
				}
				edit(m["m5"].(map[string]any))
				out, _ := json.Marshal(m)
				if err = os.WriteFile(cf.env.path(p), out, 0o600); err != nil {
					t.Fatal(err)
				}
				if _, err = cf.apply(digest(out)); err == nil || !strings.Contains(err.Error(), "manifest M5 binding differs") {
					t.Fatalf("got %v", err)
				}
			})
		}
	})
	t.Run("a crash after the archive resumes", func(t *testing.T) {
		cf := newM5W3ppColdFixture(t)
		sha, _ := cf.mustPlanCold()
		cf.env.Fault = func(p string) error {
			if p == "lab-unmount:before" {
				return errors.New("injected crash")
			}
			return nil
		}
		if _, err := cf.apply(sha); err == nil || !strings.Contains(err.Error(), "injected crash") {
			t.Fatalf("got %v", err)
		}
		cf.env.Fault = nil
		if _, err := cf.apply(sha); err != nil {
			t.Fatal(err)
		}
		if cf.host.lab.attached || cf.host.lab.mounted {
			t.Fatal("the resumed apply left the attach")
		}
	})
}
