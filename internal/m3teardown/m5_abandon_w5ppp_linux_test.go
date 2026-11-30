//go:build linux

package m3teardown

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The W5‴ abandon shape (runbook M-D): the W2‴ install after the W4‴ handoff,
// W5‴ stopped at I.5. The fixture is the success path's M5 fixture (handoff,
// release B, units and preflight at the target bytes, the delivery stage and
// the G4 record) over the abandon installation, plus the W5‴ open rows, the
// owner's records with W3‴'s retired and disposed resume, the stopped source
// jail, everything the transition launch prepared (its route, records, work
// directory with the payload copies, network request and prepared record),
// the staged pool allocation with its namespace and tables, and the empty
// runtime cgroup, which only the helper's systemd stop removes.

// useM5W5pppAbandon selects a deep copy of InstallM5W5pppAbandon: the
// fixture rewrites the hashes it binds (manifest, artifacts, backups) to its
// own bytes, never the package's values.
func useM5W5pppAbandon(t *testing.T) *M5Spec {
	t.Helper()
	a := w5pppAbandon
	a.ResumeRecords = append([]string(nil), w5pppAbandon.ResumeRecords...)
	a.OwnerRecords = append([]string(nil), w5pppAbandon.OwnerRecords...)
	a.Policies = append([]AbandonPolicy(nil), w5pppAbandon.Policies...)
	a.Artifacts, a.HandoffBackups = map[string]AbandonArtifact{}, map[string]string{}
	l := *w5pppAbandon.Launch
	a.Launch = &l
	d := *w5pppAbandon.Delivery
	d.Inputs = map[string]string{}
	for k, v := range w5pppAbandon.Delivery.Inputs {
		d.Inputs[k] = v
	}
	d.Runs = append([]AbandonDeliveryRun(nil), w5pppAbandon.Delivery.Runs...)
	a.Delivery = &d
	in := abandonInstallation(InstallM520261130, &a)
	useInstall(t, in)
	return in.M5
}

type w5pppFixture struct {
	*m5AbandonFixture
	op string
}

const w5pppNftLines = 23

// fixtureStagedNetwork is the transition's staged allocation as the product
// stages it (slot 2: the source's slot 1 was released at its suspend, and
// the restore prefers a fresh slot).
func fixtureStagedNetwork(op string) StagedNetwork {
	return StagedNetwork{ID: op, Namespace: "ac-persistent-" + op, Slot: 2, Owner: strings.Repeat("f", 64), HostLink: "acpo" + op[:10], HostIfIndex: 31,
		HostAddress: "10.253.0.9/30", HostTable: "acpn_" + op[:12], InnerIfIndex: 3, TapIfIndex: 4, TapMAC: "06:11:22:33:44:55",
		NamespaceDevice: 4, NamespaceInode: 4026533017, HostPolicySHA256: strings.Repeat("1", 64), NamespacePolicySHA256: strings.Repeat("2", 64), ClaimSHA256: strings.Repeat("3", 64)}
}

func newM5W5pppAbandonFixture(t *testing.T) *w5pppFixture {
	t.Helper()
	mf := newM5FixtureWith(t, useM5W5pppAbandon)
	f, s := mf.fixture, mf.spec
	a := s.Abandon
	l := a.Launch
	oldMisc := procMisc
	procMisc = t.TempDir() + "/misc"
	t.Cleanup(func() { procMisc = oldMisc })
	af := &m5AbandonFixture{m5Fixture: mf, a: a, ws: labMount() + "/" + workspaceRel}
	af.misc(" 57 memory_bandwidth\n124 userfaultfd\n183 hw_random\n236 device-mapper\n")
	af.owner = af.ws + "/fleet/" + a.Owner
	wf := &w5pppFixture{m5AbandonFixture: af, op: l.Op}
	for dest, sha := range mf.installed {
		a.HandoffBackups[dest] = sha
	}
	f.host.lab.abandon = expectedAbandonCP(a)
	f.host.cp.MachinesNotDeleted, f.host.cp.MachineHolds, f.host.cp.CheckpointHolds, f.host.cp.CheckpointsOpen = 1, 1, 1, 1
	// The helper's shutdown sees the unsettled transition: exit status 1.
	f.host.lab.helperClose = UnitDetail{Result: "exit-code", ExecMainCode: 1, ExecMainStatus: 1}
	af.writeOwner()
	wf.writeTransition()

	// The staged allocation: its namespace, its two tables (nftables lines)
	// and its host end, the one interface beyond the forwarding record.
	st := fixtureStagedNetwork(l.Op)
	f.host.lab.staged = &st
	f.host.netns = []string{st.Namespace, "lab-unrelated"}
	f.host.fw = FirewallState{NftablesLines: w5pppNftLines}
	f.host.fwdExtra = []string{st.HostLink}
	claim := af.ws + "/persistent-network/" + l.Op
	f.file(claim+".intent.json", "{}", 0o600)
	f.file(claim+".staged.json", "{}", 0o600)
	f.host.lab.onRelease = func() { f.file(claim+".released.json", "{}", 0o600) }
	// The empty runtime cgroup, which systemd's stop of the helper removes.
	f.host.lab.cgroups = map[string]CgroupState{l.RuntimeCgroup: {Path: l.RuntimeCgroup, Exists: true, Inode: l.RuntimeCgroupInode, Children: []string{}}}
	f.host.lab.onStop = map[string]func(){HelperUnit: func() { delete(f.host.lab.cgroups, l.RuntimeCgroup) }}
	// The product drain at 03 refuses the owner in place, the staged claim
	// unreleased and the namespace present (TestStagedAllocationRefusedBy...).
	f.host.lab.runtimeDrained = func() error {
		if ok, _ := exists(f.env.path(af.owner)); ok {
			return errors.New("checkpoint history unresolved")
		}
		if ok, _ := exists(f.env.path(claim + ".released.json")); !ok {
			return errors.New("recovery required: unreleased pool allocation")
		}
		for _, n := range f.host.netns {
			if strings.HasPrefix(n, "ac-") {
				return errors.New("owned runtime namespace blocks forwarding recovery")
			}
		}
		return nil
	}
	return wf
}

// targetJailPath is the transition's jail root (fixture logical path).
func (wf *w5pppFixture) targetJailPath() string {
	return labMount() + "/" + targetJail(workspaceRel+"/fleet", wf.a)
}

// writeTransition writes what the I.5 launch prepared before its spawn
// guard refused, and binds the decoded ownership and the sizes to it.
func (wf *w5pppFixture) writeTransition() {
	f, a, w, op := wf.fixture, wf.a, wf.owner, wf.op
	l := a.Launch
	l.ManifestSHA256 = a.ManifestSHA256
	// The v3 claim (ClaimTransitionResume): the prior v2 record inside.
	f.file(w+"/checkpoint-artifacts/"+a.Checkpoint+".ownership.json", `{"version":3,"checkpoint_id":"`+a.Checkpoint+`","manifest_sha256":"`+a.ManifestSHA256+
		`","revision":4,"phase":"transition_claimed","prior_ownership":{"version":2,"revision":3},"transition":{"operation_id":"`+op+`","transition_id":"`+l.TransitionID+
		`"},"resume":{"operation_id":"`+op+`"}}`+"\n", 0o600)
	f.dir(w+"/checkpoint-network", 0o700)
	f.file(w+"/checkpoint-network/"+op+".request.json", `{"version":1}`, 0o600)
	f.file(w+"/persistent-checkpoints/"+op+".transition-execution.json", `{"operation_id":"`+op+`"}`, 0o600)
	f.file(w+"/persistent-checkpoints/"+op+".transition-resume-intent.json", `{"operation_id":"`+op+`"}`, 0o600)
	prepared := `{"operation_id":"` + op + `","prepared":true}`
	f.file(w+"/persistent-ownership/"+op+".prepared.json", prepared, 0o600)
	l.PreparedBytes = int64(len(prepared))
	route := `{"version":1,"owner":"` + a.Owner + `","operation_id":"` + op + `"}`
	f.file(wf.ws+"/fleet/"+op+".json", route, 0o600)
	l.RouteBytes = int64(len(route))
	work := w + "/persistent-disks/" + op
	f.dir(work, 0o700)
	f.file(work+"/firecracker", "firecracker", 0o555)
	f.file(work+"/jailer", "jailer", 0o555)
	for _, d := range []string{work + "/jails", work + "/jails/firecracker", work + "/jails/firecracker/" + op} {
		f.dir(d, 0o700)
		f.chown(d, 0, NodeGID)
	}
	j := wf.targetJailPath()
	f.dir(j, 0o700)
	f.chown(j, 0, NodeGID)
	// The payload copies at the manifest's bytes, the boot artifacts' copies.
	for name, artifact := range targetPayload {
		f.file(j+"/"+name, "checkpoint "+artifact, 0o600)
		if name != "checkpoint-memory.bin" {
			f.chown(j+"/"+name, jailUID, jailUID)
		}
	}
	os.Chmod(f.env.path(j+"/checkpoint-memory.bin"), 0o444)
	f.file(j+"/checkpoint-state.bin", "checkpoint state.bin", 0o444)
	f.file(j+"/vmlinux", "jail vmlinux", 0o600)
	f.chown(j+"/vmlinux", jailUID, jailUID)
}

// TestM5W5pppAbandonEndToEnd: plan binds the W5‴ rows, the transition's
// records and work directory, the claimed ownership, the runtime cgroup and
// the staged allocation; apply stops the helper (status 1 only), releases
// exactly the staged allocation at 02n, moves the four abandoned entries
// before 03, archives everything (the target's payload copies verified in
// place) before the database drop, and removes the lab filesystem. A rerun
// only re-verifies.
func TestM5W5pppAbandonEndToEnd(t *testing.T) {
	wf := newM5W5pppAbandonFixture(t)
	a, h := wf.a, wf.host
	sha, m, err := wf.planM5()
	if err != nil {
		t.Fatal(err)
	}
	if m.M5.Abandon == nil || m.M5.Abandon.Name != "w5ppp-i5" || len(m.M5.Handoff) != 3 || !reflect.DeepEqual(m.M5.Abandon.CP, expectedAbandonCP(a)) ||
		m.M5.Transition != w5pppAbandonTransition || m.M5.LiveVMM != nil || m.M5.Cold != nil {
		t.Fatalf("manifest abandon binding %+v", m.M5.Abandon)
	}
	tm := m.M5.Transitioning
	if tm == nil || tm.Staged != *h.lab.staged || !reflect.DeepEqual(tm.Netns, []string{"ac-persistent-" + wf.op}) || tm.Firewall.NftablesLines != w5pppNftLines ||
		!tm.RuntimeCgroup.Exists || tm.RuntimeCgroup.Inode != 24035 {
		t.Fatalf("transitioning binding %+v", tm)
	}
	if want := [][]string{abandonSkip(a)}; !reflect.DeepEqual(h.lab.stagedSkips, want) || len(h.lab.exceptSkips) != 0 || !reflect.DeepEqual(h.lab.stagedOn, []string{wf.op}) {
		t.Fatalf("plan's drain: staged %v on %v, held %v", h.lab.stagedSkips, h.lab.stagedOn, h.lab.exceptSkips)
	}
	if len(abandonSkip(a)) != 4 {
		t.Fatalf("exempted %v", abandonSkip(a))
	}
	// The target's payload copies are verified in place, at the manifest's
	// digests; its state file is archived.
	tj := targetJail(workspaceRel+"/fleet", a)
	for _, n := range []string{"root.ext4", "data.ext4", "checkpoint-memory.bin"} {
		if _, ok := m.M5.Abandon.InPlace[tj+"/"+n]; !ok {
			t.Fatalf("plan does not verify the target's %s in place: %v", n, m.M5.Abandon.InPlace)
		}
	}
	if _, ok := m.M5.Abandon.InPlace[tj+"/checkpoint-state.bin"]; ok {
		t.Fatal("the target's state file is verified in place instead of archived")
	}
	r, err := wf.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	if r.M5 == nil || r.M5.Abandon == nil || r.M5.HelperClose != helperCloseRecovery || !r.M5.Unmounted || !r.M5.ImageRemoved || len(r.M5.Abandon.Moved) != 4 || len(r.M5.Abandon.Added) != 0 {
		t.Fatalf("receipt %+v / %+v", r.M5, r.M5.Abandon)
	}
	if h.lab.stagedReleases != 1 || h.lab.staged != nil || len(h.fwdExtra) != 0 || !reflect.DeepEqual(h.netns, []string{"lab-unrelated"}) || h.fw != (FirewallState{}) {
		t.Fatalf("staged release: %d releases, staged %v, netns %v, fw %+v", h.lab.stagedReleases, h.lab.staged, h.netns, h.fw)
	}
	if r.Database != DatabaseDrop || r.DatabasePresent {
		t.Fatalf("database %s present %v", r.Database, r.DatabasePresent)
	}
	// The delivery stage, the handoff stage and the G4 record are archived.
	for _, p := range []string{"/delivery-stage/runs/launch-r1/receipt.json", "/delivery-stage/runs/retire/output.json", "/delivery-stage/inputs/selectors-r1.json",
		"/handoff-stage/runs/" + wf.spec.HandoffWork + "/handoff.json", "/g4-fault/" + a.Checkpoint + "/cleared"} {
		if ok, _ := exists(wf.env.path(Anchors[1] + p)); !ok {
			t.Fatalf("archive lacks %s", p)
		}
	}
	q := labArchiveTarget() + "/" + a.Quarantine + "/fleet"
	keep := []string{a.Owner + ".json", a.ResumeOp + ".json", wf.op + ".json", a.Owner + "/checkpoint-artifacts/" + a.Checkpoint + ".ownership.json"}
	for _, rel := range append(append(keep, prefixed(a.Owner+"/", a.ResumeRecords)...), prefixed(a.Owner+"/", transitionRecords(a))...) {
		if ok, _ := exists(wf.env.path(q + "/" + rel)); !ok {
			t.Fatalf("archive lacks quarantined %s", rel)
		}
	}
	tq := labArchiveTarget() + "/" + targetJail(a.Quarantine+"/fleet", a)
	for n, copied := range map[string]bool{"root.ext4": false, "data.ext4": false, "checkpoint-memory.bin": false, "checkpoint-state.bin": true, "vmlinux": true} {
		if ok, _ := exists(wf.env.path(tq + "/" + n)); ok != copied {
			t.Fatalf("the target jail's %s archived=%v, want %v", n, ok, copied)
		}
	}
	if ok, _ := exists(wf.env.path(labArchiveTarget() + "/" + workspaceRel + "/persistent-network/" + wf.op + ".released.json")); !ok {
		t.Fatal("the archive lacks the staged allocation's released record")
	}
	again, err := wf.apply(sha)
	if err != nil || !bytes.Equal(canonical(again.M5), canonical(r.M5)) || h.lab.stagedReleases != 1 {
		t.Fatal("re-run of a completed apply differs or released again", err, h.lab.stagedReleases)
	}
}

// TestM5W5pppAbandonPlanRefusesMutations: every change of the W5‴ shape
// refuses at plan, before anything changes.
func TestM5W5pppAbandonPlanRefusesMutations(t *testing.T) {
	type edit func(wf *w5pppFixture)
	cp := func(f func(c *AbandonCP)) edit { return func(wf *w5pppFixture) { f(&wf.host.lab.abandon) } }
	tr := func(f func(t *TransitionState)) edit {
		return func(wf *w5pppFixture) { f(&wf.host.lab.transition) }
	}
	owner := func(rel, body string) edit {
		return func(wf *w5pppFixture) { wf.file(wf.owner+"/"+rel, body, 0o600) }
	}
	gone := func(rel string) edit {
		return func(wf *w5pppFixture) { os.RemoveAll(wf.env.path(wf.owner + "/" + rel)) }
	}
	ownership := func(from, to string) edit {
		return func(wf *w5pppFixture) {
			p := wf.owner + "/checkpoint-artifacts/" + wf.a.Checkpoint + ".ownership.json"
			raw, _ := os.ReadFile(wf.env.path(p))
			wf.file(p, strings.Replace(string(raw), from, to, 1), 0o600)
		}
	}
	op := w5pppAbandon.Launch.Op
	for name, c := range map[string]struct {
		e    edit
		want string
	}{
		// The open rows, field by field.
		"checkpoint not transitioning": {cp(func(c *AbandonCP) { c.Checkpoints[0].State = "resume_retryable" }), "open control-plane rows differ"},
		"machine on another op":        {cp(func(c *AbandonCP) { c.Machines[0].CurrentOp = c.Attempts[0].Op }), "open control-plane rows differ"},
		"a resume recorded":            {cp(func(c *AbandonCP) { c.Attempts[1].ResumeRecorded = true }), "open control-plane rows differ"},
		"the copy hold released":       {cp(func(c *AbandonCP) { c.Attempts[1].CopyReleases = 1 }), "open control-plane rows differ"},
		"a transition result":          {cp(func(c *AbandonCP) { c.TransitionAttempts[0].Result = true }), "open control-plane rows differ"},
		"a second grant": {cp(func(c *AbandonCP) {
			c.TransitionAttempts[0].Grants = append(c.TransitionAttempts[0].Grants, strings.Repeat("e", 64))
		}), "open control-plane rows differ"},
		"an unexpired grant":         {cp(func(c *AbandonCP) { c.TransitionAttempts[0].GrantsUnexpired = 1 }), "open control-plane rows differ"},
		"a terminal (lifecycle) row": {cp(func(c *AbandonCP) { c.TransitionAttempts[0].Lifecycle = 1 }), "open control-plane rows differ"},
		"an owner observation":       {cp(func(c *AbandonCP) { c.TransitionAttempts[0].OwnerObservations = 1 }), "open control-plane rows differ"},
		"a G18 cancellation row":     {cp(func(c *AbandonCP) { c.TransitionAttempts[0].Cancellations = 1 }), "open control-plane rows differ"},
		"no command receipt": {cp(func(c *AbandonCP) {
			c.TransitionAttempts[0].ReceiptCommandSHA256, c.TransitionAttempts[0].ReceiptAssignment = "", ""
		}), "open control-plane rows differ"},
		"another command receipt":         {cp(func(c *AbandonCP) { c.TransitionAttempts[0].ReceiptCommandSHA256 = strings.Repeat("e", 64) }), "open control-plane rows differ"},
		"a receipt on another assignment": {cp(func(c *AbandonCP) { c.TransitionAttempts[0].ReceiptAssignment = strings.Repeat("e", 32) }), "open control-plane rows differ"},
		"launch preparation unexpired":    {cp(func(c *AbandonCP) { c.TransitionAttempts[0].LaunchPreparationExpired = false }), "open control-plane rows differ"},
		"preparation unexpired":           {cp(func(c *AbandonCP) { c.Preparations[0].Expired = false }), "open control-plane rows differ"},
		"policy unexpired":                {cp(func(c *AbandonCP) { c.Policies[0].Expired = false }), "open control-plane rows differ"},
		"a second preparation":            {cp(func(c *AbandonCP) { c.Preparations = append(c.Preparations, c.Preparations[0]) }), "open control-plane rows differ"},
		"the retirement incomplete":       {cp(func(c *AbandonCP) { c.OpenRetirements[0].Result = false }), "open control-plane rows differ"},
		"the checkpoint hold released":    {cp(func(c *AbandonCP) { c.CheckpointReservations = nil }), "open control-plane rows differ"},
		"counts: a lifecycle row":         {tr(func(t *TransitionState) { t.LifecycleOther = 1; t.LifecycleOpen = 1 }), ""},
		"counts: the attempt complete":    {tr(func(t *TransitionState) { t.TransitionAttemptsOpen = 0 }), ""},
		"counts: a cancellation":          {tr(func(t *TransitionState) { t.TransitionCancellations = 1 }), "outside r4"},
		"counts: a second preparation":    {tr(func(t *TransitionState) { t.Preparations = 2 }), ""},
		"counts: an unexpired grant":      {tr(func(t *TransitionState) { t.GrantsUnexpired = 1 }), ""},
		// The helper's records: the quarantine allowlist.
		"the transition launched":         {owner("persistent-ownership/"+op+".launched.json", "{}"), "persistent-ownership holds"},
		"the transition resumed":          {owner("persistent-checkpoints/"+op+".transition-resumed.json", "{}"), "beyond the quarantine allowlist"},
		"a terminal record":               {owner("persistent-checkpoints/"+op+".transition-terminal-intent.json", "{}"), "beyond the quarantine allowlist"},
		"a status record":                 {owner("persistent/"+op+".stopped.json", "{}"), "beyond the quarantine allowlist"},
		"a network ack":                   {owner("checkpoint-network/"+op+".ack.json", "{}"), "beyond the quarantine allowlist"},
		"no network request":              {gone("checkpoint-network/" + op + ".request.json"), "missing or not a file"},
		"no execution record":             {gone("persistent-checkpoints/" + op + ".transition-execution.json"), "missing or not a file"},
		"no prepared record":              {gone("persistent-ownership/" + op + ".prepared.json"), "differs at"},
		"another prepared size":           {owner("persistent-ownership/"+op+".prepared.json", "{}"), "is not the"},
		"no payload copy":                 {gone("persistent-disks/" + op + "/jails/firecracker/" + op + "/root/checkpoint-memory.bin"), "missing or not a file"},
		"an extra file in the work dir":   {owner("persistent-disks/"+op+"/jails/firecracker/"+op+"/root/firecracker.pid", "1"), "not in the quarantine allowlist"},
		"a changed payload copy":          {owner("persistent-disks/"+op+"/jails/firecracker/"+op+"/root/data.ext4", "Checkpoint data.ext4"), "differs from the manifest"},
		"a retired resume record missing": {gone("persistent-checkpoints/620316c82f3392c70a8b6dadf280feee.resume-retired.json"), "differs at"},
		"the manifest changed":            {owner("checkpoint-artifacts/85953374cbc838f3298516bfaba61ff1/manifest.json", "{}"), "differs at"},
		// The decoded claim.
		"ownership phase running":    {ownership(`"transition_claimed"`, `"transition_running"`), "not the v3 transition_claimed claim"},
		"ownership revision":         {ownership(`"revision":4`, `"revision":5`), "not the v3 transition_claimed claim"},
		"ownership another resume":   {ownership(`"resume":{"operation_id":"`+op, `"resume":{"operation_id":"`+strings.Repeat("e", 32)), "not the v3 transition_claimed claim"},
		"ownership with a runtime":   {ownership(`"phase"`, `"runtime":{},"phase"`), "a later transition phase"},
		"ownership trailing data":    {ownership("}\n", "}{}\n"), "not one JSON value"},
		"ownership v2 (not claimed)": {ownership(`"version":3`, `"version":2`), "not the v3 transition_claimed claim"},
		// The fleet.
		"an extra route": {func(wf *w5pppFixture) { wf.file(wf.ws+"/fleet/"+strings.Repeat("e", 32)+".json", "{}", 0o600) }, "fleet holds"},
		"another route size": {func(wf *w5pppFixture) {
			wf.file(wf.ws+"/fleet/"+op+".json", `{"version":1,"owner":"`+wf.a.Owner+`","operation_id":"`+op+`","x":1}`, 0o600)
		}, "is not the helper's"},
		"no transition route": {func(wf *w5pppFixture) { os.Remove(wf.env.path(wf.ws + "/fleet/" + op + ".json")) }, "fleet holds"},
		// The staged allocation and its host objects.
		"no staged allocation": {func(wf *w5pppFixture) { wf.host.lab.staged = nil }, "not exactly the product's closed stage"},
		"staged check refuses": {func(wf *w5pppFixture) { wf.host.lab.stagedErr = errors.New("gate opened") }, "gate opened"},
		"another interface":    {func(wf *w5pppFixture) { wf.host.fwdExtra = append(wf.host.fwdExtra, "eth9") }, "first at interface eth9"},
		"staged slot mismatch": {func(wf *w5pppFixture) { wf.host.lab.staged.HostAddress = "10.253.0.5/30" }, "not the abandoned transition's allocation"},
		"another namespace": {func(wf *w5pppFixture) {
			wf.host.netns = append(wf.host.netns, "ac-persistent-"+strings.Repeat("e", 32))
		}, "not exactly the staged allocation's"},
		"an iptables rule":     {func(wf *w5pppFixture) { wf.host.fw.IPv4Rules = 1 }, "not the staged allocation's nftables table alone"},
		"staged drain refuses": {func(wf *w5pppFixture) { wf.host.lab.stagedDrainErr = errors.New("checkpoint history unresolved") }, "with exactly the staged allocation"},
		// The delivery stage, exactly (coordinator decision 3).
		"an extra delivery run": {func(wf *w5pppFixture) { wf.file(wf.spec.DeliveryStage+"/runs/extra.delivery.json", "{}", 0o600) }, "unexpected delivery stage path"},
		"an extra input":        {func(wf *w5pppFixture) { wf.file(wf.spec.DeliveryStage+"/inputs/selectors-r2.json", "{}", 0o600) }, "unexpected delivery stage path"},
		"a run missing": {func(wf *w5pppFixture) {
			os.RemoveAll(wf.env.path(wf.spec.DeliveryStage + "/runs/accept-r1"))
		}, "delivery stage path missing"},
		"a receipt changed": {func(wf *w5pppFixture) {
			wf.file(wf.spec.DeliveryStage+"/runs/retire/receipt.json", "{}", 0o600)
		}, "delivery stage path differs"},
		"a passed run's output changed": {func(wf *w5pppFixture) {
			wf.file(wf.spec.DeliveryStage+"/runs/evidence-r1/output.json", `{"run":"evidence-r2"}`, 0o600)
		}, "delivery stage path differs"},
		"the launch run passed": {func(wf *w5pppFixture) {
			r := &wf.a.Delivery.Runs[4]
			rc := deliveryReceipt(r.Command, r.NodeUnitSHA256, "restored", "0", r.ErrorSHA256, int64(len("node agent failed: "+r.Name+"\n")))
			r.ReceiptSHA256 = wf.writeJSON(wf.spec.DeliveryStage+"/runs/launch-r1/receipt.json", rc, 0o600)
		}, "whose CLI exited 1"},
		"a passed run that exited 1": {func(wf *w5pppFixture) {
			r := &wf.a.Delivery.Runs[0]
			rc := deliveryReceipt(r.Command, r.NodeUnitSHA256, "restored", "1", r.ErrorSHA256, 0)
			rc["output"].(map[string]any)["output.json"] = map[string]any{"bytes": r.OutputBytes, "sha256": r.OutputSHA256}
			r.ReceiptSHA256 = wf.writeJSON(wf.spec.DeliveryStage+"/runs/retire/receipt.json", rc, 0o600)
		}, "exited 0 with its output"},
		"a receipt naming another error": {func(wf *w5pppFixture) {
			r := &wf.a.Delivery.Runs[4]
			rc := deliveryReceipt(r.Command, r.NodeUnitSHA256, "restored", "1", strings.Repeat("e", 64), int64(len("node agent failed: "+r.Name+"\n")))
			r.ReceiptSHA256 = wf.writeJSON(wf.spec.DeliveryStage+"/runs/launch-r1/receipt.json", rc, 0o600)
		}, "whose CLI exited 1"},
		"a passed run with an error": {func(wf *w5pppFixture) {
			r := &wf.a.Delivery.Runs[1]
			r.ErrorSHA256 = wf.file(wf.spec.DeliveryStage+"/runs/dispose/error.txt", "x", 0o600)
		}, "binds no output or an error"},
		// The runtime cgroup.
		"no runtime cgroup": {func(wf *w5pppFixture) { wf.host.lab.cgroups = nil }, "runtime cgroup is not the empty cgroup"},
		"runtime cgroup inode": {func(wf *w5pppFixture) {
			c := wf.host.lab.cgroups[w5pppAbandon.Launch.RuntimeCgroup]
			c.Inode++
			wf.host.lab.cgroups[c.Path] = c
		}, "runtime cgroup is not the empty cgroup"},
		"a process in the cgroup": {func(wf *w5pppFixture) {
			c := wf.host.lab.cgroups[w5pppAbandon.Launch.RuntimeCgroup]
			c.Procs = 1
			wf.host.lab.cgroups[c.Path] = c
		}, "runtime cgroup is not the empty cgroup"},
		"a child cgroup": {func(wf *w5pppFixture) {
			c := wf.host.lab.cgroups[w5pppAbandon.Launch.RuntimeCgroup]
			c.Children = []string{"x"}
			wf.host.lab.cgroups[c.Path] = c
		}, "runtime cgroup is not the empty cgroup"},
	} {
		t.Run(name, func(t *testing.T) {
			wf := newM5W5pppAbandonFixture(t)
			c.e(wf)
			_, _, err := wf.planM5()
			if err == nil || (c.want != "" && !strings.Contains(err.Error(), c.want)) {
				t.Fatalf("plan: %v, want %q", err, c.want)
			}
			if wf.host.lab.stagedReleases != 0 || len(wf.host.stops) != 0 {
				t.Fatal("a refused plan changed something")
			}
		})
	}
}

// TestM5W5pppAbandonApplyDrift: apply refuses what plan did not bind, before
// the step that would act on it, and resumes once the cause is gone.
func TestM5W5pppAbandonApplyDrift(t *testing.T) {
	t.Run("a clean helper close refuses at 02", func(t *testing.T) {
		wf := newM5W5pppAbandonFixture(t)
		sha := wf.mustPlanAbandon()
		wf.host.lab.helperClose = UnitDetail{Result: "success", ExecMainCode: 1, ExecMainStatus: 0}
		if _, err := wf.apply(sha); err == nil || !strings.Contains(err.Error(), "closed cleanly") {
			t.Fatalf("apply: %v", err)
		}
		if wf.host.lab.stagedReleases != 0 {
			t.Fatal("released after an unaccepted close")
		}
		if ok, _ := exists(wf.env.path(wf.owner)); !ok {
			t.Fatal("moved after an unaccepted close")
		}
	})
	t.Run("the release refuses: nothing moves, a rerun completes", func(t *testing.T) {
		wf := newM5W5pppAbandonFixture(t)
		sha := wf.mustPlanAbandon()
		wf.host.lab.releaseErr = errors.New("recovery required: partial state")
		if _, err := wf.apply(sha); err == nil || !strings.Contains(err.Error(), stepStagedRelease) || !strings.Contains(err.Error(), "partial state") {
			t.Fatalf("apply: %v", err)
		}
		if ok, _ := exists(wf.env.path(wf.owner)); !ok {
			t.Fatal("02q moved the owner before 02n completed")
		}
		wf.host.lab.releaseErr = nil
		if r, err := wf.apply(sha); err != nil || r.M5.HelperClose != helperCloseRecovery {
			t.Fatalf("resume: %v", err)
		}
	})
	t.Run("the runtime cgroup survives the helper stop", func(t *testing.T) {
		wf := newM5W5pppAbandonFixture(t)
		sha := wf.mustPlanAbandon()
		wf.host.lab.onStop = nil
		if _, err := wf.apply(sha); err == nil {
			t.Fatal("apply passed with the runtime cgroup left")
		}
		if ok, _ := exists(wf.env.path(wf.owner)); !ok {
			t.Fatal("moved with the runtime cgroup left")
		}
	})
	t.Run("the staged namespace vanished before 02n", func(t *testing.T) {
		wf := newM5W5pppAbandonFixture(t)
		sha := wf.mustPlanAbandon()
		wf.host.netns = []string{"lab-unrelated"}
		if _, err := wf.apply(sha); err == nil || !strings.Contains(err.Error(), "staged allocation's planned") {
			t.Fatalf("apply: %v", err)
		}
		if len(wf.host.stops) != 0 {
			t.Fatal("a unit was stopped after the staged namespace changed")
		}
	})
	t.Run("the runtime cgroup changed before the helper stop", func(t *testing.T) {
		wf := newM5W5pppAbandonFixture(t)
		sha := wf.mustPlanAbandon()
		c := wf.host.lab.cgroups[wf.a.Launch.RuntimeCgroup]
		c.Procs = 1
		wf.host.lab.cgroups[c.Path] = c
		if _, err := wf.apply(sha); err == nil || !strings.Contains(err.Error(), "runtime cgroup") {
			t.Fatalf("apply: %v", err)
		}
	})
	t.Run("the staged allocation changed since plan (00)", func(t *testing.T) {
		wf := newM5W5pppAbandonFixture(t)
		sha := wf.mustPlanAbandon()
		wf.host.lab.staged.HostIfIndex++
		if _, err := wf.apply(sha); err == nil || !strings.Contains(err.Error(), "changed since plan") {
			t.Fatalf("apply: %v", err)
		}
	})
	t.Run("the release leaves the host end: 02n's unmodified forwarding check refuses", func(t *testing.T) {
		wf := newM5W5pppAbandonFixture(t)
		sha := wf.mustPlanAbandon()
		wf.host.lab.releaseKeepsLink = true
		if _, err := wf.apply(sha); err == nil || !strings.Contains(err.Error(), stepStagedRelease) || !strings.Contains(err.Error(), "unmodified check, no exemption") {
			t.Fatalf("apply: %v", err)
		}
		if ok, _ := exists(wf.env.path(wf.owner)); !ok {
			t.Fatal("moved after a refused 02n")
		}
	})
	t.Run("02n never runs before both stops", func(t *testing.T) {
		wf := newM5W5pppAbandonFixture(t)
		sha, m, err := wf.planM5()
		if err != nil {
			t.Fatal(err)
		}
		cp := m.CPAccount
		wf.env.cp = &cp
		// Even with both units down (stopped outside r4), 02n needs r4's own
		// stop records.
		for _, u := range []string{NodeUnit, HelperUnit} {
			st := wf.host.units[u]
			delete(wf.host.procs, st.MainPID)
			st.ActiveState, st.SubState, st.MainPID = "inactive", "dead", 0
			wf.host.units[u] = st
		}
		delete(wf.host.lab.cgroups, wf.a.Launch.RuntimeCgroup)
		if err := wf.env.stepStagedReleaseRun(context.Background(), m, sha); err == nil || !strings.Contains(err.Error(), stopStepFor(NodeUnit)) {
			t.Fatal("02n ran before the node and helper stops")
		}
		if wf.host.lab.stagedReleases != 0 {
			t.Fatal("released before the stops")
		}
	})
	t.Run("a firewall drift before 02n refuses before any stop", func(t *testing.T) {
		wf := newM5W5pppAbandonFixture(t)
		sha := wf.mustPlanAbandon()
		wf.host.fw.NftablesLines++
		if _, err := wf.apply(sha); err == nil || !strings.Contains(err.Error(), "firewall rules differ from the staged allocation's planned tables") {
			t.Fatalf("apply: %v", err)
		}
		if len(wf.host.stops) != 0 || wf.host.lab.stagedReleases != 0 {
			t.Fatal("a unit was stopped or the allocation released after a firewall drift")
		}
	})
	t.Run("the release reports success but leaves the namespace: 02n refuses", func(t *testing.T) {
		wf := newM5W5pppAbandonFixture(t)
		sha := wf.mustPlanAbandon()
		ns := wf.host.lab.staged.Namespace
		wf.host.lab.onRelease = func() { wf.host.netns = append(wf.host.netns, ns) }
		if _, err := wf.apply(sha); err == nil || !strings.Contains(err.Error(), "after the staged release") {
			t.Fatalf("apply: %v", err)
		}
		if ok, _ := exists(wf.env.path(wf.owner)); !ok {
			t.Fatal("moved after a refused 02n")
		}
	})
	t.Run("a foreign managed namespace while 02n resumes refuses", func(t *testing.T) {
		wf := newM5W5pppAbandonFixture(t)
		sha := wf.mustPlanAbandon()
		wf.host.lab.releaseErr = errors.New("recovery required: partial state")
		if _, err := wf.apply(sha); err == nil {
			t.Fatal("no refusal")
		}
		wf.host.lab.releaseErr = nil
		wf.host.netns = append(wf.host.netns, "ac-persistent-"+strings.Repeat("e", 32))
		before := wf.host.lab.stagedReleases
		if _, err := wf.apply(sha); err == nil || !strings.Contains(err.Error(), "is not the staged allocation's") {
			t.Fatalf("resume: %v", err)
		}
		if wf.host.lab.stagedReleases != before {
			t.Fatal("released beside a foreign namespace")
		}
	})
	t.Run("the helper running again before 02n resumes refuses", func(t *testing.T) {
		wf := newM5W5pppAbandonFixture(t)
		sha := wf.mustPlanAbandon()
		wf.host.lab.releaseErr = errors.New("recovery required: partial state")
		if _, err := wf.apply(sha); err == nil {
			t.Fatal("no refusal")
		}
		wf.host.lab.releaseErr = nil
		st := wf.host.units[HelperUnit]
		st.ActiveState, st.SubState, st.MainPID = "active", "running", 4242
		wf.host.units[HelperUnit] = st
		before := wf.host.lab.stagedReleases
		if _, err := wf.apply(sha); err == nil {
			t.Fatal("02n resumed with the helper running")
		}
		if wf.host.lab.stagedReleases != before {
			t.Fatal("released with the helper running")
		}
	})
	t.Run("interrupted after the release", func(t *testing.T) {
		wf := newM5W5pppAbandonFixture(t)
		sha := wf.mustPlanAbandon()
		wf.env.Fault = func(p string) error {
			if p == "staged-release:after-release" {
				return errors.New("interrupted")
			}
			return nil
		}
		if _, err := wf.apply(sha); err == nil {
			t.Fatal("no interruption")
		}
		wf.env.Fault = nil
		if r, err := wf.apply(sha); err != nil || len(r.M5.Abandon.Moved) != 4 {
			t.Fatalf("resume: %v", err)
		}
		if wf.host.lab.stagedReleases != 2 {
			t.Fatalf("the resumed 02n did not re-run the (idempotent) release: %d", wf.host.lab.stagedReleases)
		}
	})
}

// TestM5W5pppTransitioningConsistent: apply's recheck of the manifest's
// transitioning binding refuses a manifest without it, with it for another
// shape, and every bound field changed.
func TestM5W5pppTransitioningConsistent(t *testing.T) {
	useM5W5pppAbandon(t)
	l := m5Abandon().Launch
	good := func() *M5Manifest {
		st := fixtureStagedNetwork(l.Op)
		return &M5Manifest{Transitioning: &TransitioningManifest{RuntimeCgroup: CgroupState{Path: l.RuntimeCgroup, Exists: true, Inode: l.RuntimeCgroupInode, Children: []string{}},
			Staged: st, Netns: []string{st.Namespace}, Firewall: FirewallState{NftablesLines: 9}}}
	}
	if !transitioningConsistent(good()) {
		t.Fatal("the bound form refused")
	}
	for name, edit := range map[string]func(x *M5Manifest){
		"missing":        func(x *M5Manifest) { x.Transitioning = nil },
		"cgroup inode":   func(x *M5Manifest) { x.Transitioning.RuntimeCgroup.Inode++ },
		"cgroup absent":  func(x *M5Manifest) { x.Transitioning.RuntimeCgroup.Exists = false },
		"cgroup procs":   func(x *M5Manifest) { x.Transitioning.RuntimeCgroup.Procs = 1 },
		"cgroup path":    func(x *M5Manifest) { x.Transitioning.RuntimeCgroup.Path += "x" },
		"staged id":      func(x *M5Manifest) { x.Transitioning.Staged.ID = strings.Repeat("e", 32) },
		"staged table":   func(x *M5Manifest) { x.Transitioning.Staged.HostTable = "acpn_x" },
		"netns":          func(x *M5Manifest) { x.Transitioning.Netns = nil },
		"no nft lines":   func(x *M5Manifest) { x.Transitioning.Firewall.NftablesLines = 0 },
		"iptables rules": func(x *M5Manifest) { x.Transitioning.Firewall.IPv4Rules = 1 },
	} {
		x := good()
		edit(x)
		if transitioningConsistent(x) {
			t.Fatalf("%s: accepted", name)
		}
	}
	useM5W3ppAbandon(t)
	if transitioningConsistent(good()) || !transitioningConsistent(&M5Manifest{}) {
		t.Fatal("another shape must bind no transitioning manifest")
	}
}

// TestM5W5pppAbandonTransitionSettled: the shape admits exactly its one
// incomplete transition attempt, and no other shape admits one.
func TestM5W5pppAbandonTransitionSettled(t *testing.T) {
	useM5W5pppAbandon(t)
	if err := abandonTransitionSettled(w5pppAbandonTransition); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 2} {
		ts := w5pppAbandonTransition
		ts.TransitionAttemptsOpen = n
		if err := abandonTransitionSettled(ts); err == nil {
			t.Fatalf("%d incomplete transition attempts accepted", n)
		}
	}
	if helperCloseAccepted("clean") || !helperCloseAccepted(helperCloseRecovery) {
		t.Fatal("the transitioning shape accepts exactly the status-1 close")
	}
	useM5W3ppAbandon(t)
	if !helperCloseAccepted("clean") {
		t.Fatal("w3pp-e4 still accepts a clean close")
	}
	ts := w3ppAbandonTransition
	ts.TransitionAttemptsOpen = 1
	if err := abandonTransitionSettled(ts); err == nil {
		t.Fatal("the suspending shape admitted an incomplete transition attempt")
	}
}

// TestM5W5pppAbandonDescription: the allowlist line names the bound delivery
// runs and input, the node's command receipt, the staged allocation and the
// close form.
func TestM5W5pppAbandonDescription(t *testing.T) {
	useInstall(t, InstallM5W5pppAbandon)
	text := strings.Join(m5Describe(), "\n")
	for _, want := range []string{"delivery stage exactly runs [retire dispose evidence-r1 accept-r1 launch-r1] and inputs [selectors-r1.json]",
		"the node's receipt of its command (assignment fdb0cbae6ab1f2d6dbc02327f990ef2e, command e776c0d94a797674959c3d9df94d0d4d6e808c9255a32ab5d2959dba2763823a)",
		"staged pool allocation 8f6031a36244d5309715b25455eb6fdf until 02n", "recovery-required-abandon, status 1, only"} {
		if !strings.Contains(text, want) {
			t.Fatalf("description lacks %q:\n%s", want, text)
		}
	}
}
