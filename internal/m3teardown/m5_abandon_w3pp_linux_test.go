//go:build linux

package m3teardown

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The W3″ abandon shape (runbook M-C): the W2″ install as W3″ left it at
// E.4. No handoff, no lab stage; the owner's launch records, the retained
// suspend intent, the empty capture, the snapshot outputs in the live jail,
// and the paused VMM with its namespace, nftables table and pool claim,
// which only r4's helper stop removes (the fake's onStop, as the helper's
// shutdown fence does).

// useM5W3ppAbandon selects a deep copy of InstallM5W3ppAbandon whose VMM runs
// as the fixture jail's runtime ID.
func useM5W3ppAbandon(t *testing.T) *M5Spec {
	t.Helper()
	a := w3ppAbandon
	a.OwnerRecords = append([]string(nil), w3ppAbandon.OwnerRecords...)
	a.Artifacts = map[string]AbandonArtifact{}
	a.Policies = []AbandonPolicy{}
	l := *w3ppAbandon.LiveVMM
	l.Cmdline = append([]string(nil), w3ppAbandon.LiveVMM.Cmdline...)
	l.UID, l.GID = jailUID, jailUID
	a.LiveVMM = &l
	in := abandonInstallation(InstallM520261127, &a)
	useInstall(t, in)
	return in.M5
}

type w3ppFixture struct {
	*m5AbandonFixture
	// api is the live VMM's API listener (closed by the fenced stop).
	api int
}

const fixtureNftLines = 17

func newM5W3ppAbandonFixture(t *testing.T) *w3ppFixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root required for ownership fixtures; run in the bounded Linux container")
	}
	useM5W3ppAbandon(t)
	f := newFixtureCP(t, labCPID)
	oldMisc := procMisc
	procMisc = filepath.Join(t.TempDir(), "misc")
	t.Cleanup(func() { procMisc = oldMisc })
	s := selected.M5
	a := s.Abandon
	mf := &m5Fixture{fixture: f, spec: s, installed: map[string]string{}, target: map[string]string{}}
	af := &m5AbandonFixture{m5Fixture: mf, a: a, ws: labMount() + "/" + workspaceRel}
	af.misc(" 57 memory_bandwidth\n124 userfaultfd\n183 hw_random\n236 device-mapper\n")
	af.owner = af.ws + "/fleet/" + a.Owner
	wf := &w3ppFixture{m5AbandonFixture: af, api: -1}
	// Release A3 runs (no handoff).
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
		transition: s.Transition, abandon: expectedAbandonCP(a),
		// The helper's fence returns ErrRecoveryRequired: exit status 1.
		helperClose: UnitDetail{Result: "exit-code", ExecMainCode: 1, ExecMainStatus: 1}}
	f.host.cp.MachinesNotDeleted, f.host.cp.MachineHolds, f.host.cp.CheckpointHolds, f.host.cp.CheckpointsOpen = 1, 1, 1, 1
	claim := af.ws + "/persistent-network/" + a.Owner
	// The product drain at 03 refuses the owner in place and the claim held.
	f.host.lab.runtimeDrained = func() error {
		if ok, _ := exists(f.env.path(af.owner)); ok {
			return errors.New("checkpoint history unresolved")
		}
		if ok, _ := exists(f.env.path(claim + ".released.json")); !ok {
			return errors.New("network allocation held")
		}
		return nil
	}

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
	// No stage: only the install tool's two service-apply results.
	f.dir(LabRoot, 0o755)
	f.file(ToolDir+"/apply-result-apply.json", `{"replayed":false}`, 0o600)
	f.file(ToolDir+"/apply-result-replay.json", `{"replayed":true}`, 0o600)
	mf.writeM5Receipts()
	f.writeJournal(ExpectedJournal())
	f.revokedNodeDown("inactive", "dead")
	f.file(NodeState+"/revoked.json", `{"version":1,"node_id":"`+ReservedNodeID+`","certificate_sha256":"`+strings.Repeat("d", 64)+`","path":"`+NodeState+`/identity.json","observed_at":"2026-11-28T12:00:00Z"}`, 0o600)
	f.chown(NodeState+"/revoked.json", NodeUID, NodeGID)
	wf.writeLiveOwner()

	// The live paused VMM, its namespace and the pool's nftables table.
	l := a.LiveVMM
	ids4 := []uint32{l.UID, l.UID, l.UID, l.UID}
	f.host.procs[l.PID] = Process{PID: l.PID, PPID: helperPID, UIDs: ids4, GIDs: []uint32{l.GID, l.GID, l.GID, l.GID}, StartTicks: l.StartTicks, Exe: "/firecracker",
		Cmdline: append([]string(nil), l.Cmdline...), Cgroup: l.Cgroup}
	f.host.exeSHA[l.PID] = FirecrackerSHA256
	f.host.netns = []string{l.Netns, "lab-unrelated"}
	f.host.fw = FirewallState{NftablesLines: fixtureNftLines}
	// Its host link is the one interface beyond the boot's forwarding
	// record (what refused M-C r2's plan before the held exemption).
	held := fixtureHeldNetwork(l)
	f.host.fwdHeld = &held
	f.host.fwdExtra = []string{held.HostLink}
	// The helper's shutdown fence: the VMM ends, its session's namespace,
	// table and tap go, the pool records the release; the jail stays.
	f.host.lab.onStop = map[string]func(){HelperUnit: func() {
		delete(f.host.procs, l.PID)
		f.host.netns = []string{"lab-unrelated"}
		f.host.fw = FirewallState{}
		f.host.fwdHeld, f.host.fwdExtra = nil, nil
		if wf.api >= 0 {
			unix.Close(wf.api)
			wf.api = -1
		}
		f.file(claim+".released.json", `{"released":true}`, 0o600)
	}}
	t.Cleanup(func() {
		if wf.api >= 0 {
			unix.Close(wf.api)
		}
	})
	return wf
}

// fixtureHeldNetwork is the live VMM's pool allocation as the product
// creates it (slot 1, as W3″'s suspend command records).
func fixtureHeldNetwork(l *LiveVMMForm) HeldNetwork {
	return HeldNetwork{ID: l.HeldClaim, Namespace: l.Netns, Slot: 1, HostLink: "acpo" + l.HeldClaim[:10], HostIfIndex: 9, HostAddress: "10.253.0.5/30",
		HostTable: "acpn_" + l.HeldClaim[:12], HostPolicySHA256: strings.Repeat("a", 64), NamespacePolicySHA256: strings.Repeat("b", 64), GuestRoute: "10.252.0.4/30 via 10.253.0.6"}
}

// writeLiveOwner writes the owner's tree as W3″ left it: the launch records,
// the retained intent (the CP's suspend command), the empty capture, and the
// live jail with Firecracker's snapshot outputs; the route and the held claim.
func (wf *w3ppFixture) writeLiveOwner() {
	f, a, w := wf.fixture, wf.a, wf.owner
	for _, d := range []string{w, w + "/checkpoint-artifacts", w + "/checkpoint-captures", w + "/checkpoint-captures/" + a.Checkpoint,
		w + "/persistent", w + "/persistent-checkpoints", w + "/persistent-disks", w + "/persistent-disks/" + a.Owner, w + "/persistent-ownership"} {
		f.dir(d, 0o700)
	}
	f.file(w+"/persistent/"+a.Owner+".intent.json", "{}", 0o600)
	f.file(w+"/persistent/"+a.Owner+".started.json", "{}", 0o600)
	for _, r := range a.OwnerRecords {
		f.file(w+"/"+r, `{"operation_id":"`+a.Owner+`"}`, 0o600)
	}
	f.file(w+"/"+suspendIntentRel(a), a.SuspendCommand, 0o600)
	// The jail: a launched run's tree, with the API socket still listening.
	work := w + "/persistent-disks/" + a.Owner
	f.file(work+"/firecracker", "firecracker", 0o555)
	f.file(work+"/jailer", "jailer", 0o555)
	for _, d := range []string{work + "/jails", work + "/jails/firecracker", work + "/jails/firecracker/" + a.Owner} {
		f.dir(d, 0o700)
		f.chown(d, 0, NodeGID)
	}
	j := wf.jail()
	for _, d := range []string{j, j + "/dev", j + "/dev/net", j + "/run"} {
		f.dir(d, 0o700)
		f.chown(d, jailUID, jailUID)
	}
	memName, stateName := snapshotOutputs(a)
	for n, mode := range map[string]os.FileMode{"vmlinux": 0o600, "initrd": 0o600, "root.ext4": 0o600, "data.ext4": 0o600, "firecracker": 0o500, memName: 0o600, stateName: 0o600} {
		body := "jail " + n
		f.file(j+"/"+n, body, mode)
		f.chown(j+"/"+n, jailUID, jailUID)
		switch n {
		case "root.ext4", "data.ext4":
			a.Artifacts[n] = AbandonArtifact{Bytes: int64(len(body))}
		case memName:
			a.SnapshotMemoryBytes = int64(len(body))
		}
	}
	f.file(j+"/firecracker.pid", "5890", 0o600)
	f.chown(j+"/firecracker.pid", 0, NodeGID)
	wf.api = wf.bindSocket(j+"/api.socket", jailUID)
	wf.staleSocket(j + "/vsock.sock")
	for n, dev := range map[string][2]uint32{"dev/kvm": {10, 232}, "dev/net/tun": {10, 200}, "dev/urandom": {1, 9}, "dev/userfaultfd": {10, 124}} {
		wf.device(j+"/"+n, unix.S_IFCHR, dev[0], dev[1], 0o600, jailUID)
	}
	f.file(wf.ws+"/fleet/"+a.Owner+".json", `{"version":1,"owner":"`+a.Owner+`","operation_id":"`+a.Owner+`"}`, 0o600)
	for _, n := range []string{".intent.json", ".active.json"} {
		f.file(wf.ws+"/persistent-network/"+a.Owner+n, "{}", 0o600)
	}
}

func (wf *w3ppFixture) mustPlan() (string, *Manifest) {
	wf.t.Helper()
	sha, m, err := wf.planM5()
	if err != nil {
		wf.t.Fatal(err)
	}
	return sha, m
}

// TestM5W3ppAbandonEndToEnd: the W3″ shape plans with the live VMM bound and
// its claim held; apply fences the VMM at 02 (status 1), moves the owner and
// its route before 03, archives the intent and state.bin, verifies the jail's
// disks and memory in place, then drops the database and removes the lab
// filesystem.
func TestM5W3ppAbandonEndToEnd(t *testing.T) {
	wf := newM5W3ppAbandonFixture(t)
	a := wf.a
	intent, _ := os.ReadFile(wf.env.path(wf.owner + "/" + suspendIntentRel(a)))
	// The unmodified forwarding check refuses the live shape (M-C r2).
	if err := wf.host.ForwardingPrepared(context.Background()); err == nil || !strings.Contains(err.Error(), "acpo833f570589") {
		t.Fatalf("the unmodified forwarding check passed the live VMM's host link: %v", err)
	}
	sha, m := wf.mustPlan()
	if held := fixtureHeldNetwork(a.LiveVMM); m.M5.LiveVMM == nil || m.M5.LiveVMM.HeldNetwork == nil || *m.M5.LiveVMM.HeldNetwork != held || wf.host.heldChecks != 1 {
		t.Fatalf("plan's held network %+v (checks %d)", m.M5.LiveVMM, wf.host.heldChecks)
	}
	if m.M5.Abandon == nil || m.M5.Abandon.Name != "w3pp-e4" || len(m.M5.Handoff) != 0 || !reflect.DeepEqual(m.M5.Abandon.CP, expectedAbandonCP(a)) || m.M5.Transition != w3ppAbandonTransition {
		t.Fatalf("manifest abandon binding %+v", m.M5.Abandon)
	}
	if !reflect.DeepEqual(wf.host.lab.exceptSkips, [][]string{abandonSkip(a)}) || !reflect.DeepEqual(wf.host.lab.exceptHeld, []string{a.Owner}) {
		t.Fatalf("plan's drain %v held %v", wf.host.lab.exceptSkips, wf.host.lab.exceptHeld)
	}
	l := m.M5.LiveVMM
	if l == nil || l.PID != a.LiveVMM.PID || l.StartTicks != a.LiveVMM.StartTicks || l.PPID != helperPID || l.ExeSHA256 != FirecrackerSHA256 || !reflect.DeepEqual(l.Netns, []string{a.LiveVMM.Netns}) ||
		l.Firewall != (FirewallState{NftablesLines: fixtureNftLines}) || l.HeldClaim != a.Owner {
		t.Fatalf("live VMM binding %+v", l)
	}
	if m.M5.FaultRecord != "" || len(m.M5.FaultSettled) != 0 || m.M5.RevokedExit != "exit-77" || !m.M5.RevokedSeen {
		t.Fatalf("fault %q settled %v revoked %s %v", m.M5.FaultRecord, m.M5.FaultSettled, m.M5.RevokedExit, m.M5.RevokedSeen)
	}
	for _, en := range m.Entries {
		if strings.Contains(en.Source, "m5-delivery-") || strings.Contains(en.Source, "m5-handoff-") || strings.Contains(en.Source, "m5-g4-fault") {
			t.Fatalf("a stage is allowlisted: %s", en.Source)
		}
	}
	r, err := wf.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	// 00 re-ran the held variant once; 02q and 03 ran the unmodified check.
	if wf.host.heldChecks != 2 {
		t.Fatalf("held-network forwarding checks %d, want plan and 00", wf.host.heldChecks)
	}
	if r.M5 == nil || r.M5.Abandon == nil || r.M5.HelperClose != helperCloseRecovery || !r.M5.Unmounted || !r.M5.ImageRemoved || len(r.M5.Abandon.Moved) != 2 || len(r.M5.Abandon.Added) != 0 ||
		!reflect.DeepEqual(r.M5.LiveVMM, m.M5.LiveVMM) || r.Database != DatabaseDrop || r.DatabasePresent {
		t.Fatalf("receipt %+v / %+v", r.M5, r.M5.Abandon)
	}
	if wf.host.stops[HelperUnit] != 1 {
		t.Fatalf("helper stops %d", wf.host.stops[HelperUnit])
	}
	q := labArchiveTarget() + "/" + a.Quarantine + "/fleet/" + a.Owner
	got, err := os.ReadFile(wf.env.path(q + "/" + suspendIntentRel(a)))
	if err != nil || !bytes.Equal(got, intent) {
		t.Fatal("the retained intent is not archived byte for byte", err)
	}
	_, stateName := snapshotOutputs(a)
	memName, _ := snapshotOutputs(a)
	qj := labArchiveTarget() + "/" + abandonJail(a.Quarantine+"/fleet", a)
	for _, rel := range []string{q + "/" + suspendCaptureRel(a), qj + "/" + stateName, qj + "/vmlinux", q + "/persistent-ownership/" + a.Owner + ".prepared.json"} {
		if ok, _ := exists(wf.env.path(rel)); !ok {
			t.Fatalf("archive lacks %s", rel)
		}
	}
	inPlace := []string{}
	for k := range m.M5.Abandon.InPlace {
		inPlace = append(inPlace, strings.TrimPrefix(k, abandonJail(workspaceRel+"/fleet", a)+"/"))
	}
	sort.Strings(inPlace)
	if !reflect.DeepEqual(inPlace, []string{memName, "data.ext4", "root.ext4"}) {
		t.Fatalf("verified in place %v", inPlace)
	}
	for _, n := range inPlace {
		if ok, _ := exists(wf.env.path(qj + "/" + n)); ok {
			t.Fatalf("%s was copied", n)
		}
		if _, ok := r.M5.LabArchive.VerifiedInPlace[abandonJail(a.Quarantine+"/fleet", a)+"/"+n]; !ok {
			t.Fatalf("archive record lacks verified-in-place %s", n)
		}
	}
	var specials []string
	for _, s := range r.M5.LabArchive.SpecialNotCopied {
		specials = append(specials, strings.TrimPrefix(s.Path, abandonJail(a.Quarantine+"/fleet", a)+"/"))
	}
	if strings.Join(specials, ",") != strings.Join(jailSpecialPaths, ",") {
		t.Fatalf("special files recorded %v", specials)
	}
	again, err := wf.apply(sha)
	if err != nil || !bytes.Equal(canonical(again.M5), canonical(r.M5)) {
		t.Fatal("re-run of a completed apply differs", err)
	}
}

// TestM5W3ppAbandonPlanRefusesMutations: every change of the W3″ shape
// refuses at plan, before anything changes.
func TestM5W3ppAbandonPlanRefusesMutations(t *testing.T) {
	type edit func(wf *w3ppFixture)
	cp := func(f func(c *AbandonCP)) edit { return func(wf *w3ppFixture) { f(&wf.host.lab.abandon) } }
	tr := func(f func(t *TransitionState)) edit { return func(wf *w3ppFixture) { f(&wf.host.lab.transition) } }
	owner := func(rel, body string) edit {
		return func(wf *w3ppFixture) {
			wf.dir(filepath.Dir(wf.owner+"/"+rel), 0o700)
			wf.file(wf.owner+"/"+rel, body, 0o600)
		}
	}
	vmm := func(f func(p *Process)) edit {
		return func(wf *w3ppFixture) {
			p := wf.host.procs[wf.a.LiveVMM.PID]
			f(&p)
			wf.host.procs[wf.a.LiveVMM.PID] = p
		}
	}
	intent := func(f func(s string) string) edit {
		return func(wf *w3ppFixture) {
			p := wf.owner + "/" + suspendIntentRel(wf.a)
			os.Remove(wf.env.path(p))
			wf.file(p, f(wf.a.SuspendCommand), 0o600)
		}
	}
	jail := func(rel string) string {
		return "persistent-disks/" + w3ppAbandon.Owner + "/jails/firecracker/" + w3ppAbandon.Owner + "/root/" + rel
	}
	cpID, susp := w3ppAbandon.Checkpoint, w3ppAbandon.SuspendOp
	cases := []struct {
		name string
		edit edit
		want string
	}{
		// The open rows.
		{"machine observed suspended", cp(func(c *AbandonCP) { c.Machines[0].Observed = "suspended" }), "open control-plane rows"},
		{"machine desired running", cp(func(c *AbandonCP) { c.Machines[0].Desired = "running" }), "open control-plane rows"},
		{"machine on the suspend operation", cp(func(c *AbandonCP) { c.Machines[0].CurrentOp = susp }), "open control-plane rows"},
		{"machine generation 2", cp(func(c *AbandonCP) { c.Machines[0].Generation = 2 }), "open control-plane rows"},
		{"machine on another node", cp(func(c *AbandonCP) { c.Machines[0].Node = strings.Repeat("1", 32) }), "open control-plane rows"},
		{"compute released", cp(func(c *AbandonCP) { c.MachineReservations[0].ComputeReleased = true }), "open control-plane rows"},
		{"reboot release", cp(func(c *AbandonCP) { c.MachineReservations[0].RebootReleased = true }), "open control-plane rows"},
		{"checkpoint suspended", cp(func(c *AbandonCP) { c.Checkpoints[0].State = "suspended" }), "open control-plane rows"},
		{"suspend receipt", cp(func(c *AbandonCP) { c.Checkpoints[0].Suspended = true }), "open control-plane rows"},
		{"abort issued", cp(func(c *AbandonCP) { c.Checkpoints[0].Abort = true }), "open control-plane rows"},
		{"collect issued", cp(func(c *AbandonCP) { c.Checkpoints[0].Collect = true }), "open control-plane rows"},
		{"a cold recovery", cp(func(c *AbandonCP) { c.Checkpoints[0].ColdRecoveries = 1 }), "open control-plane rows"},
		{"a resume op", cp(func(c *AbandonCP) { c.Checkpoints[0].ResumeOp = strings.Repeat("2", 32) }), "open control-plane rows"},
		{"checkpoint reservation W3c's size", cp(func(c *AbandonCP) { c.CheckpointReservations[0].DiskMiB = 7296 }), "open control-plane rows"},
		{"checkpoint reservation release recorded", cp(func(c *AbandonCP) { c.CheckpointReservations[0].ReleaseRecorded = true }), "open control-plane rows"},
		{"an attempt", cp(func(c *AbandonCP) { c.Attempts = []AbandonAttempt{{Op: strings.Repeat("3", 32)}} }), "open control-plane rows"},
		{"a retirement", cp(func(c *AbandonCP) { c.OpenRetirements = []AbandonRetirement{{Op: strings.Repeat("4", 32)}} }), "open control-plane rows"},
		{"a policy", cp(func(c *AbandonCP) { c.Policies = []AbandonPolicy{{ID: strings.Repeat("5", 32)}} }), "open control-plane rows"},
		{"a second machine", cp(func(c *AbandonCP) { c.Machines = append(c.Machines, AbandonMachine{ID: strings.Repeat("6", 32)}) }), "open control-plane rows"},
		// r3's counts and the lifecycle.
		{"machine deleted", func(wf *w3ppFixture) { wf.host.cp.MachinesNotDeleted = 0 }, "not deleted"},
		{"a snapshot hold", func(wf *w3ppFixture) { wf.host.cp.SnapshotHolds = 1 }, "holds are not zero"},
		{"a resume attempt row", tr(func(t *TransitionState) { t.ResumeAttempts = 1 }), "differs from the installation's recorded run"},
		{"a second checkpoint", tr(func(t *TransitionState) { t.Checkpoints = 2 }), "differs from the installation's recorded run"},
		{"checkpoint retired", tr(func(t *TransitionState) { t.CheckpointsNotRetired = 0 }), "exactly one unretired checkpoint"},
		{"an open retirement", tr(func(t *TransitionState) { t.ResumeRetirements, t.ResumeRetirementsOpen = 1, 1 }), "with 0 incomplete retirement"},
		// The helper's records.
		{"suspend receipt file", owner("persistent-checkpoints/"+susp+".suspended.json", "{}"), "not exactly the retained suspend intent"},
		{"a resume intent", owner("persistent-checkpoints/"+strings.Repeat("7", 32)+".resume-intent.json", "{}"), "not exactly the retained suspend intent"},
		{"no intent", func(wf *w3ppFixture) { os.Remove(wf.env.path(wf.owner + "/" + suspendIntentRel(wf.a))) }, "abandoned shape differs"},
		{"a capture file", owner("checkpoint-captures/"+cpID+"/memory.snap", "x"), "not the one empty directory"},
		// A capture file with an artifact's name is refused by the in-place check first.
		{"a capture artifact", owner("checkpoint-captures/"+cpID+"/root.ext4", "x"), "differs from the manifest's"},
		{"no capture", func(wf *w3ppFixture) { os.Remove(wf.env.path(wf.owner + "/" + suspendCaptureRel(wf.a))) }, "not the one empty directory"},
		{"another capture", func(wf *w3ppFixture) { wf.dir(wf.owner+"/checkpoint-captures/"+strings.Repeat("8", 32), 0o700) }, "not the one empty directory"},
		{"a manifest", owner("checkpoint-artifacts/"+cpID+"/manifest.json", "{}"), "beyond the bound shape"},
		{"an ownership record", owner("checkpoint-artifacts/"+cpID+".ownership.json", "{}"), "beyond the bound shape"},
		{"a suspend-named record", owner("persistent/"+susp+".intent.json", "{}"), "beyond the bound shape"},
		{"a stopped record", owner("persistent-ownership/"+w3ppAbandon.Owner+".stopped.json", "{}"), "persistent-ownership holds"},
		{"launch record missing", func(wf *w3ppFixture) { os.Remove(wf.env.path(wf.owner + "/" + wf.a.OwnerRecords[0])) }, "abandoned shape differs"},
		{"memory output size", func(wf *w3ppFixture) {
			m, _ := snapshotOutputs(wf.a)
			wf.file(wf.jail()+"/"+m, "jail x", 0o600)
			wf.chown(wf.jail()+"/"+m, jailUID, jailUID)
		}, "from the guest's memory size"}, // the in-place check refuses it first
		{"memory output owner", func(wf *w3ppFixture) {
			m, _ := snapshotOutputs(wf.a)
			wf.chown(wf.jail()+"/"+m, 0, 0)
		}, "not Firecracker's"},
		{"state output missing", func(wf *w3ppFixture) {
			_, s := snapshotOutputs(wf.a)
			os.Remove(wf.env.path(wf.jail() + "/" + s))
		}, "not Firecracker's"},
		{"state output empty", func(wf *w3ppFixture) {
			_, s := snapshotOutputs(wf.a)
			wf.file(wf.jail()+"/"+s, "", 0o600)
			wf.chown(wf.jail()+"/"+s, jailUID, jailUID)
		}, "not Firecracker's"},
		{"state output writable", func(wf *w3ppFixture) {
			_, s := snapshotOutputs(wf.a)
			os.Chmod(wf.env.path(wf.jail()+"/"+s), 0o620)
		}, "not Firecracker's"},
		{"a second snapshot file", owner(jail("checkpoint-"+cpID+"-memory.bin.tmp"), "x"), "beyond the bound shape"},
		{"an extra fleet entry", func(wf *w3ppFixture) { wf.file(wf.ws+"/fleet/"+strings.Repeat("9", 32)+".json", "{}", 0o600) }, "not exactly the abandoned owner"},
		{"route missing", func(wf *w3ppFixture) { os.Remove(wf.env.path(wf.ws + "/fleet/" + wf.a.Owner + ".json")) }, "not exactly the abandoned owner"},
		// The intent's bytes.
		{"intent field changed", intent(func(s string) string { return strings.Replace(s, `"slot":1`, `"slot":2`, 1) }), "differs from the control plane's suspend command"},
		{"intent key missing", intent(func(s string) string { return strings.Replace(s, `"ifindex":2,`, ``, 1) }), "differs from the control plane's suspend command"},
		{"intent key added", intent(func(s string) string {
			return strings.Replace(s, `{"checkpoint_id"`, `{"cold_origin":null,"checkpoint_id"`, 1)
		}), "differs from the control plane's suspend command"},
		{"intent trailing data", intent(func(s string) string { return s + "{}" }), "not one JSON value"},
		{"intent mode", func(wf *w3ppFixture) { os.Chmod(wf.env.path(wf.owner+"/"+suspendIntentRel(wf.a)), 0o640) }, "root 0600 journal record"},
		{"intent owner", func(wf *w3ppFixture) { wf.chown(wf.owner+"/"+suspendIntentRel(wf.a), jailUID, jailUID) }, "root 0600 journal record"},
		// The live VMM.
		{"vmm pid gone", func(wf *w3ppFixture) { delete(wf.host.procs, wf.a.LiveVMM.PID) }, "not the bound live process"},
		{"vmm restarted", vmm(func(p *Process) { p.StartTicks++ }), "not the bound live process"},
		{"vmm parent", vmm(func(p *Process) { p.PPID = 1 }), "not the bound live process"},
		{"vmm uid", vmm(func(p *Process) { p.UIDs[2] = jailUID + 1 }), "not the bound live process"},
		{"vmm gid", vmm(func(p *Process) { p.GIDs[0] = 0 }), "not the bound live process"},
		{"vmm cgroup", vmm(func(p *Process) { p.Cgroup = "/system.slice/agents-cloud-helper.service/persistent" }), "not the bound live process"},
		{"vmm argv", vmm(func(p *Process) { p.Cmdline = append(append([]string(nil), p.Cmdline...), "--no-seccomp") }), "not the bound live process"},
		{"vmm executable name", vmm(func(p *Process) { p.Exe = "/jailer" }), "not the bound live process"},
		{"vmm executable bytes", func(wf *w3ppFixture) { wf.host.exeSHA[wf.a.LiveVMM.PID] = strings.Repeat("a", 64) }, "pinned Firecracker"},
		{"a second VMM", func(wf *w3ppFixture) {
			p := wf.host.procs[wf.a.LiveVMM.PID]
			p.PID, p.StartTicks = p.PID+1, 7
			wf.host.procs[p.PID] = p
		}, "refusing owned or unexpected process"},
		{"helper not running", func(wf *w3ppFixture) {
			u := wf.host.units[HelperUnit]
			u.ActiveState, u.SubState = "activating", "start"
			wf.host.units[HelperUnit] = u
		}, ""},
		{"another managed namespace", func(wf *w3ppFixture) { wf.host.netns = append(wf.host.netns, "ac-persistent-"+strings.Repeat("a", 32)) }, "managed network namespaces"},
		{"no namespace", func(wf *w3ppFixture) { wf.host.netns = nil }, "managed network namespaces"},
		{"no nftables table", func(wf *w3ppFixture) { wf.host.fw = FirewallState{} }, "host firewall"},
		{"an iptables rule", func(wf *w3ppFixture) { wf.host.fw.IPv4Rules = 1 }, "host firewall"},
		{"drain refuses the rest", func(wf *w3ppFixture) { wf.host.lab.exceptErr = errors.New("another owner") }, "without the abandoned"},
		// The forwarding check's one exemption: exactly the held link.
		{"an extra host interface", func(wf *w3ppFixture) { wf.host.fwdExtra = append(wf.host.fwdExtra, "veth9") }, "first at interface veth9"},
		{"an extra interface before the held link", func(wf *w3ppFixture) { wf.host.fwdExtra = append([]string{"acpo0000000000"}, wf.host.fwdExtra...) }, "first at interface acpo0000000000"},
		{"the held link absent", func(wf *w3ppFixture) { wf.host.fwdExtra = nil }, "is not on the host"},
		{"another allocation held", func(wf *w3ppFixture) { wf.host.fwdHeld.ID = strings.Repeat("e", 32) }, "exempting only the abandoned VMM's held network"},
		{"no allocation held", func(wf *w3ppFixture) { wf.host.fwdHeld = nil }, "exempting only the abandoned VMM's held network"},
		{"held network in another namespace", func(wf *w3ppFixture) { wf.host.fwdHeld.Namespace = "ac-persistent-" + strings.Repeat("e", 32) }, "not the abandoned VMM's allocation"},
		{"held network another link name", func(wf *w3ppFixture) {
			wf.host.fwdHeld.HostLink = "acpo9999999999"
			wf.host.fwdExtra = []string{"acpo9999999999"}
		}, "not the abandoned VMM's allocation"},
		{"held network another table", func(wf *w3ppFixture) { wf.host.fwdHeld.HostTable = "acpn_" + strings.Repeat("e", 12) }, "not the abandoned VMM's allocation"},
		{"held network another slot's address", func(wf *w3ppFixture) { wf.host.fwdHeld.HostAddress = "10.253.0.9/30" }, "not the abandoned VMM's allocation"},
		{"held network another guest route", func(wf *w3ppFixture) { wf.host.fwdHeld.GuestRoute = "10.252.0.8/30 via 10.253.0.6" }, "not the abandoned VMM's allocation"},
		{"held network no ifindex", func(wf *w3ppFixture) { wf.host.fwdHeld.HostIfIndex = 0 }, "not the abandoned VMM's allocation"},
		{"held network policy digest", func(wf *w3ppFixture) { wf.host.fwdHeld.HostPolicySHA256 = "x" }, "not the abandoned VMM's allocation"},
		{"forwarding not prepared", func(wf *w3ppFixture) { wf.host.fwd = "rolled_back" }, "same-boot forwarding preparation not verified"},
		// The jail held by a process other than the VMM.
		{"a jail device held by another process", func(wf *w3ppFixture) {
			requireOpenableDevices(wf.t, wf.env.path(wf.jail()+"/dev"))
			fd, err := unix.Open(wf.env.path(wf.jail()+"/dev/urandom"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				wf.t.Fatal(err)
			}
			wf.t.Cleanup(func() { unix.Close(fd) })
		}, "holds the abandoned jail's device"},
		// No stage may exist.
		{"a delivery stage", func(wf *w3ppFixture) { wf.dir(LabRoot+"/m5-delivery-ec0c3532-20261127", 0o700) }, "ran no F.0, F.2 or H.1"},
		{"a G4 fault state", func(wf *w3ppFixture) { wf.dir(LabRoot+"/m5-g4-fault", 0o700) }, "ran no F.0, F.2 or H.1"},
		{"a handoff stage", func(wf *w3ppFixture) { wf.dir(LabRoot+"/m5-handoff-407fc408-20261127", 0o700) }, "ran no F.0, F.2 or H.1"},
		{"quarantine exists", func(wf *w3ppFixture) { wf.dir(labMount()+"/"+wf.a.Quarantine, 0o700) }, "quarantine"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wf := newM5W3ppAbandonFixture(t)
			c.edit(wf)
			_, _, err := wf.planM5()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("plan: %v (want %q)", err, c.want)
			}
			if ok, _ := exists(wf.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("a refused plan wrote a manifest")
			}
		})
	}
}

// requireOpenableDevices skips a test that opens a fixture device node when
// the fixture's filesystem is mounted nodev: the kernel refuses to open any
// device node there (EACCES, "permission denied"), whatever the node's
// mode, owner or the container's device rules. The lab runner's /tmp is such
// a tmpfs (Docker mounts --tmpfs nodev); run these with TMPDIR on a
// filesystem without nodev (the container's own root, for example).
func requireOpenableDevices(t *testing.T, dir string) {
	t.Helper()
	var s unix.Statfs_t
	if err := unix.Statfs(dir, &s); err != nil {
		t.Fatal(err)
	}
	if s.Flags&unix.ST_NODEV != 0 {
		t.Skipf("%s is on a filesystem mounted nodev, where no device node can be opened; set TMPDIR to a filesystem without nodev to run this test", dir)
	}
}

// TestM5W3ppAbandonLiveHolderProbe: the plan's probe accepts the jail held
// by the bound VMM only: with this test process as the bound VMM, its open
// jail device passes.
func TestM5W3ppAbandonLiveHolderProbe(t *testing.T) {
	wf := newM5W3ppAbandonFixture(t)
	l := wf.a.LiveVMM
	p := wf.host.procs[l.PID]
	delete(wf.host.procs, l.PID)
	delete(wf.host.exeSHA, l.PID)
	l.PID, p.PID = os.Getpid(), os.Getpid()
	wf.host.procs[l.PID], wf.host.exeSHA[l.PID] = p, FirecrackerSHA256
	requireOpenableDevices(t, wf.env.path(wf.jail()+"/dev"))
	fd, err := unix.Open(wf.env.path(wf.jail()+"/dev/urandom"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if _, _, err := wf.planM5(); err != nil {
		t.Fatal(err)
	}
}

// TestM5W3ppAbandonApplyRefusesDrift: the VMM ended, restarted or changed
// before r4's helper stop, or its network changed, refuses before the step;
// a VMM or network object left after the helper stop refuses before 02q.
func TestM5W3ppAbandonApplyRefusesDrift(t *testing.T) {
	for _, c := range []struct {
		name   string
		drift  func(wf *w3ppFixture)
		helper bool // the helper must still be running (refused before 02)
		want   string
	}{
		{"vmm ended before 00", func(wf *w3ppFixture) { delete(wf.host.procs, wf.a.LiveVMM.PID) }, true, "ended before r4's helper stop"},
		{"vmm replaced", func(wf *w3ppFixture) {
			p := wf.host.procs[wf.a.LiveVMM.PID]
			p.StartTicks++
			wf.host.procs[p.PID] = p
		}, true, "no longer the planned abandoned VMM"},
		{"vmm executable changed", func(wf *w3ppFixture) { wf.host.exeSHA[wf.a.LiveVMM.PID] = strings.Repeat("b", 64) }, true, "executable changed"},
		{"another namespace", func(wf *w3ppFixture) { wf.host.netns = append(wf.host.netns, "ac-persistent-"+strings.Repeat("c", 32)) }, true, "differ from the abandoned VMM's planned"},
		{"firewall changed", func(wf *w3ppFixture) { wf.host.fw.NftablesLines++ }, true, "firewall rules differ"},
		{"rows changed", func(wf *w3ppFixture) { wf.host.lab.abandon.Checkpoints[0].Abort = true }, true, "changed since plan"},
		{"an extra host interface before 00", func(wf *w3ppFixture) { wf.host.fwdExtra = append(wf.host.fwdExtra, "veth9") }, true, "first at interface veth9"},
		{"held link recreated before 00", func(wf *w3ppFixture) { wf.host.fwdHeld.HostIfIndex++ }, true, "held network changed since plan"},
		{"held link gone before 00", func(wf *w3ppFixture) { wf.host.fwdExtra = nil }, true, "is not on the host"},
		{"host link left after the helper stop", func(wf *w3ppFixture) {
			stop := wf.host.lab.onStop[HelperUnit]
			wf.host.lab.onStop[HelperUnit] = func() { stop(); wf.host.fwdExtra = []string{"acpo833f570589"} }
		}, false, "after r4's helper stop (unmodified check, no exemption; nothing moved)"},
		{"held claim still active after the helper stop", func(wf *w3ppFixture) {
			stop := wf.host.lab.onStop[HelperUnit]
			wf.host.lab.onStop[HelperUnit] = func() { h := *wf.host.fwdHeld; stop(); wf.host.fwdHeld, wf.host.fwdExtra = &h, []string{h.HostLink} }
		}, false, "unmodified check, no exemption"},
		{"vmm survives the helper stop", func(wf *w3ppFixture) {
			stop := wf.host.lab.onStop[HelperUnit]
			wf.host.lab.onStop[HelperUnit] = func() {
				p := wf.host.procs[wf.a.LiveVMM.PID]
				stop()
				wf.host.procs[p.PID] = p
			}
		}, false, "remains"},
		{"namespace left after the helper stop", func(wf *w3ppFixture) {
			stop := wf.host.lab.onStop[HelperUnit]
			wf.host.lab.onStop[HelperUnit] = func() { stop(); wf.host.netns = []string{wf.a.LiveVMM.Netns} }
		}, false, "managed network namespace"},
		{"table left after the helper stop", func(wf *w3ppFixture) {
			stop := wf.host.lab.onStop[HelperUnit]
			wf.host.lab.onStop[HelperUnit] = func() { stop(); wf.host.fw = FirewallState{NftablesLines: fixtureNftLines} }
		}, false, "firewall rules present"},
		{"api socket still listening after the stop", func(wf *w3ppFixture) {
			stop := wf.host.lab.onStop[HelperUnit]
			wf.host.lab.onStop[HelperUnit] = func() {
				api := wf.api
				wf.api = -1
				stop()
				wf.api = api
			}
		}, false, "has a live listener"},
	} {
		t.Run(c.name, func(t *testing.T) {
			wf := newM5W3ppAbandonFixture(t)
			sha, _ := wf.mustPlan()
			c.drift(wf)
			_, err := wf.apply(sha)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("apply: %v (want %q)", err, c.want)
			}
			if c.helper && wf.host.stops[HelperUnit] != 0 {
				t.Fatal("the helper stopped after the drift")
			}
			if ok, _ := exists(wf.env.path(wf.owner)); !ok {
				t.Fatal("the owner moved after the refusal")
			}
		})
	}
}

// TestM5W3ppAbandonVMMAllowedThroughTheNodeStop: after 01 the live VMM is
// still the planned one, accepted; a crash inside 02 after the stop resumes
// with the VMM gone.
func TestM5W3ppAbandonVMMAllowedThroughTheNodeStop(t *testing.T) {
	wf := newM5W3ppAbandonFixture(t)
	sha, _ := wf.mustPlan()
	wf.env.Fault = func(p string) error {
		if p == stepHelperStop+":after-stop" {
			return errors.New("injected crash")
		}
		return nil
	}
	if _, err := wf.apply(sha); err == nil || !strings.Contains(err.Error(), "injected crash") {
		t.Fatalf("apply: %v", err)
	}
	if ok, _, _ := wf.env.readStep(stepNodeStop, "done", sha); !ok {
		t.Fatal("01 did not complete with the VMM live")
	}
	if _, live := wf.host.procs[wf.a.LiveVMM.PID]; live {
		t.Fatal("the fenced stop left the VMM")
	}
	wf.env.Fault = nil
	r, err := wf.apply(sha)
	if err != nil || r.M5.HelperClose != helperCloseRecovery {
		t.Fatalf("resumed apply: %v", err)
	}
}

// TestM5W3ppAbandonHelperCloseForms: clean and status 1 are accepted; a
// signal or a timeout is not.
func TestM5W3ppAbandonHelperCloseForms(t *testing.T) {
	for _, c := range []struct {
		name string
		d    UnitDetail
		want string
	}{
		{"clean", UnitDetail{Result: "success", ExecMainCode: 1}, "clean"},
		{"status 1", UnitDetail{Result: "exit-code", ExecMainCode: 1, ExecMainStatus: 1}, helperCloseRecovery},
		{"signal", UnitDetail{Result: "signal", ExecMainCode: 2, ExecMainStatus: 9}, ""},
		{"timeout", UnitDetail{Result: "timeout", ExecMainCode: 1, ExecMainStatus: 1}, ""},
		{"status 2", UnitDetail{Result: "exit-code", ExecMainCode: 1, ExecMainStatus: 2}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			wf := newM5W3ppAbandonFixture(t)
			sha, _ := wf.mustPlan()
			wf.host.lab.helperClose = c.d
			r, err := wf.apply(sha)
			if c.want == "" {
				if err == nil || !strings.Contains(err.Error(), "unaccepted form") {
					t.Fatalf("accepted %+v: %v", c.d, err)
				}
				return
			}
			if err != nil || r.M5.HelperClose != c.want {
				t.Fatalf("close %+v: %v", c.d, err)
			}
		})
	}
}

// TestM5W3ppAbandonBinding: a W3″ manifest applies only under its own
// binding: the success path, w5-i2 and w3c-f4 refuse it, and the W3″ shape
// refuses a manifest whose live VMM binding was removed or edited.
func TestM5W3ppAbandonBinding(t *testing.T) {
	wf := newM5W3ppAbandonFixture(t)
	sha, m := wf.mustPlan()
	a := wf.spec.Abandon
	for name, other := range map[string]*AbandonSpec{"success path": nil, "w5-i2": &w5Abandon, "w3c-f4": &w3cAbandon} {
		wf.spec.Abandon = other
		if _, err := wf.apply(sha); err == nil {
			t.Fatalf("%s applied a W3″ manifest", name)
		}
	}
	wf.spec.Abandon = a
	if !m5ManifestConsistentFor(t, m) {
		t.Fatal("the planned manifest is not consistent")
	}
	for name, edit := range map[string]func(x *M5Manifest){
		"no live VMM":      func(x *M5Manifest) { x.LiveVMM = nil },
		"another pid":      func(x *M5Manifest) { x.LiveVMM.PID++ },
		"another start":    func(x *M5Manifest) { x.LiveVMM.StartTicks++ },
		"another exe":      func(x *M5Manifest) { x.LiveVMM.ExeSHA256 = strings.Repeat("d", 64) },
		"no nftables":      func(x *M5Manifest) { x.LiveVMM.Firewall = FirewallState{} },
		"another netns":    func(x *M5Manifest) { x.LiveVMM.Netns = []string{"ac-x"} },
		"another claim":    func(x *M5Manifest) { x.LiveVMM.HeldClaim = strings.Repeat("e", 32) },
		"a fault record":   func(x *M5Manifest) { x.FaultRecord = LabRoot + "/m5-g4-fault/" + a.Checkpoint },
		"parent pid 1":     func(x *M5Manifest) { x.LiveVMM.PPID = 1 },
		"iptables counted": func(x *M5Manifest) { x.LiveVMM.Firewall.IPv4Rules = 1 },
		"no held network":  func(x *M5Manifest) { x.LiveVMM.HeldNetwork = nil },
		"held link":        func(x *M5Manifest) { x.LiveVMM.HeldNetwork.HostLink = "acpo0000000000" },
		"held claim":       func(x *M5Manifest) { x.LiveVMM.HeldNetwork.ID = strings.Repeat("e", 32) },
		"held slot":        func(x *M5Manifest) { x.LiveVMM.HeldNetwork.Slot = 2 },
		"held ifindex":     func(x *M5Manifest) { x.LiveVMM.HeldNetwork.HostIfIndex = -1 },
		"held netns":       func(x *M5Manifest) { x.LiveVMM.HeldNetwork.Namespace = "ac-x" },
	} {
		var x M5Manifest
		raw, _ := json.Marshal(m.M5)
		json.Unmarshal(raw, &x)
		edit(&x)
		mm := *m
		mm.M5 = &x
		if m5ManifestConsistentFor(t, &mm) {
			t.Errorf("%s: the edited manifest is consistent", name)
		}
	}
	if _, err := wf.apply(sha); err != nil {
		t.Fatal(err)
	}
}

func m5ManifestConsistentFor(t *testing.T, m *Manifest) bool {
	t.Helper()
	return m5ManifestConsistent(m)
}

// TestM5W3ppAbandonAllowlist: the allowlist states the binding.
func TestM5W3ppAbandonAllowlist(t *testing.T) {
	useM5W3ppAbandon(t)
	var b bytes.Buffer
	PrintAllowlist(&b)
	for _, want := range []string{"ABANDON w3pp-e4", "suspending", "live paused source VMM", "no G4 fault record, delivery or handoff stage", "without exactly that allocation's host link acpo833f570589", "unmodified at 02q and 03"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("allowlist lacks %q:\n%s", want, b.String())
		}
	}
}

// TestM5ForwardingExemptionOnlyForTheLiveVMM: a shape that binds no live VMM
// (the success path, w3c-f4, w5-i2) has no held-network exemption: a pool
// host link left beyond the boot's forwarding record refuses at plan with the
// unmodified check, which names it, and the held variant never runs, even
// when a pool allocation is still held.
func TestM5ForwardingExemptionOnlyForTheLiveVMM(t *testing.T) {
	owner := strings.Repeat("a", 32)
	held := HeldNetwork{ID: owner, Namespace: "ac-persistent-" + owner, Slot: 1, HostLink: "acpo" + owner[:10], HostIfIndex: 9, HostAddress: "10.253.0.5/30",
		HostTable: "acpn_" + owner[:12], HostPolicySHA256: strings.Repeat("a", 64), NamespacePolicySHA256: strings.Repeat("b", 64), GuestRoute: "10.252.0.4/30 via 10.253.0.6"}
	for name, plan := range map[string]func(t *testing.T) (*fakeHost, error){
		"success path": func(t *testing.T) (*fakeHost, error) {
			mf := newM5Fixture(t)
			mf.host.fwdHeld, mf.host.fwdExtra = &held, []string{held.HostLink}
			_, _, err := mf.planM5()
			return mf.host, err
		},
		"w3c-f4": func(t *testing.T) (*fakeHost, error) {
			af := newM5AbandonFixture(t)
			af.host.fwdHeld, af.host.fwdExtra = &held, []string{held.HostLink}
			_, _, err := af.planM5()
			return af.host, err
		},
		"w5-i2": func(t *testing.T) (*fakeHost, error) {
			af := newM5W5AbandonFixture(t)
			af.host.fwdHeld, af.host.fwdExtra = &held, []string{held.HostLink}
			_, _, err := af.planM5()
			return af.host, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, err := plan(t)
			if err == nil || !strings.Contains(err.Error(), "same-boot forwarding preparation not verified: ") || !strings.Contains(err.Error(), "interface "+held.HostLink) {
				t.Fatalf("plan: %v", err)
			}
			if h.heldChecks != 0 {
				t.Fatalf("the held-network variant ran %d times for a shape without a live VMM", h.heldChecks)
			}
		})
	}
}
