package m3teardown

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The post-reset form of the W3″ shape (w3pp-e4-cold, runbook "M-C
// post-reset route"): every value is w3pp-e4's but the name, the quarantine
// name, the live VMM (gone) and the cold form, whose values are the
// m5-obs-reboot and M-C r2 evidence lines. The cold form pins no boot: the
// teardown runs on the coordinator-accepted boot (AcceptBoot).

// coldTestBoot and coldTestAcceptance stand for the coordinator's recorded
// acceptance of a post-reset boot; coldOtherBoot is a boot nobody accepted
// (canonical, and not retired: c1613882…, which it was until REV_S5 step 13,
// is retired since its clean shutdown of 1 December).
const (
	coldTestBoot       = "5f0e3c1a-7b2d-4e8f-9a6b-1c2d3e4f5a6b"
	coldTestAcceptance = "4c1d2f9e8b7a6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d"
	coldOtherBoot      = "7c2e5b1d-3a4f-4b6c-8d9e-0f1a2b3c4d5e"
	// coldTestLoss stands for the SHA-256 of the recorded loss decision.
	coldTestLoss = "7e2a9c4b1d0f8e3a6c5b4d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a"
)

// useColdAccepted selects the post-reset shape with coldTestBoot accepted.
func useColdAccepted(t *testing.T) {
	t.Helper()
	useInstall(t, InstallM5W3ppColdAttachAbandon)
	if err := AcceptBoot(coldTestBoot, coldTestAcceptance); err != nil {
		t.Fatal(err)
	}
}

func TestM5W3ppColdAbandonValues(t *testing.T) {
	a, w := w3ppColdAbandon, w3ppAbandon
	if a.Name != "w3pp-e4-cold" || a.Quarantine != "abandoned-w3pp-e4-cold" || a.LiveVMM != nil || a.Cold == nil || a.Kind != AbandonSuspending || a.DeadNode != nil {
		t.Fatalf("name, quarantine, live VMM or cold form: %+v", a)
	}
	// Everything else is w3pp-e4's, value for value.
	b := a
	b.Name, b.Quarantine, b.LiveVMM, b.Cold = w.Name, w.Quarantine, w.LiveVMM, nil
	if !reflect.DeepEqual(b, w) {
		t.Fatalf("the post-reset shape differs from w3pp-e4 beyond its form:\n%+v\n%+v", b, w)
	}
	// Copies, not aliases: the record never changes through the new shape.
	if &a.OwnerRecords[0] == &w.OwnerRecords[0] || reflect.ValueOf(a.Artifacts).Pointer() == reflect.ValueOf(w.Artifacts).Pointer() {
		t.Fatal("the post-reset shape aliases w3pp-e4's slices or maps")
	}
	want := ColdForm{RuntimeUID: 200000, RuntimeGID: 200000, HeldClaim: "833f57058976630f998b5fa73aa01e71",
		SuspendIntentBytes: 2451, SnapshotStateBytes: 14749, AcceptLoss: true}
	if *a.Cold != want {
		t.Fatalf("cold form %+v", *a.Cold)
	}
	// The attach route is the same shape without AcceptLoss: a record (MC-R
	// r2's r4 bc5c119c), never the command's binding.
	r := w3ppColdAttachAbandon
	wantAttach := want
	wantAttach.AcceptLoss = false
	if *r.Cold != wantAttach || r.Cold == a.Cold || InstallM5W3ppColdAttachAbandon.M5.Abandon != &w3ppColdAttachAbandon || CurrentM5Abandon == InstallM5W3ppColdAttachAbandon {
		t.Fatalf("attach record %+v", *r.Cold)
	}
	r.Cold = a.Cold
	if !reflect.DeepEqual(r, a) || &r.OwnerRecords[0] == &a.OwnerRecords[0] {
		t.Fatal("the attach record differs from the shape beyond AcceptLoss, or aliases it")
	}
	// The dead jail ran as the live VMM's ID, and its claim was the owner's.
	if a.Cold.RuntimeUID != w.LiveVMM.UID || a.Cold.RuntimeGID != w.LiveVMM.GID || a.Cold.HeldClaim != w.LiveVMM.HeldClaim || a.Cold.HeldClaim != a.Owner {
		t.Fatal("the cold form's IDs differ from the W3″ VMM's")
	}
	// The intent's size is the bound command's (2451 bytes, A3's Marshal).
	if int64(len(a.SuspendCommand)) != a.Cold.SuspendIntentBytes || a.Cold.SnapshotStateBytes > a.SnapshotStateMaxBytes {
		t.Fatal("intent or state size")
	}
	if !reflect.DeepEqual(expectedAbandonCP(&a), expectedAbandonCP(&w)) || !reflect.DeepEqual(abandonSkip(&a), abandonSkip(&w)) {
		t.Fatal("the post-reset shape binds other open rows or drain exemptions than w3pp-e4")
	}
	in := InstallM5W3ppColdAbandon
	if CurrentM5Abandon != InstallM5W5pppAbandon || in.M5.Abandon != &w3ppColdAbandon || in.BootID != "462f4777-1321-45d4-9d3e-eb7388c580bf" || in.Name != "m5-20261127" ||
		in.Stage != "/opt/agents-cloud-lab/m5-teardown-20261127" || len(in.M5.Pending) != 0 || in.M5.Transition != w3ppAbandonTransition {
		t.Fatalf("post-reset installation %+v", in)
	}
	useInstall(t, in)
	if err := m5Unpinned(); err != nil {
		t.Fatal(err)
	}
	// No boot until the coordinator's acceptance is given.
	if runBootID() != "" || coldBootAccepted() == nil {
		t.Fatalf("run boot %q before the acceptance", runBootID())
	}
	if err := AcceptBoot(coldTestBoot, coldTestAcceptance); err != nil {
		t.Fatal(err)
	}
	// The accept-loss route also needs the decision digest.
	if err := coldBootAccepted(); err == nil || !strings.Contains(err.Error(), "--loss-decision-sha256") {
		t.Fatalf("the accept-loss route ran without its decision digest: %v", err)
	}
	if err := AcceptLoss(coldTestLoss); err != nil {
		t.Fatal(err)
	}
	if runBootID() != coldTestBoot || coldBootAccepted() != nil || BootID != in.BootID || drainClaim() != want.HeldClaim || heldClaim() != "" || liveVMMForm() != nil || coldForm() == nil {
		t.Fatalf("run boot %s, installation boot %s, drain claim %s", runBootID(), BootID, drainClaim())
	}
	if labLoopDevice() != m5().LoopDevice {
		t.Fatal("before the attach the loop device is the receipt's")
	}
	coldLoop = "/dev/loop5"
	if labLoopDevice() != "/dev/loop5" {
		t.Fatal("the bound read-only loop device")
	}
	useInstall(t, InstallM5W3ppAbandon)
	if coldLoop != "" || acceptedBoot != "" || acceptedBootSHA256 != "" || lossDecisionSHA256 != "" || runBootID() != BootID || drainClaim() != w.Owner || coldForm() != nil || labLoopDevice() != m5().LoopDevice {
		t.Fatal("w3pp-e4 keeps the installation boot, the live claim and the receipt's loop")
	}
}

// TestM5W3ppColdRunbookRows: the runbook's post-reset section states the
// bound values.
func TestM5W3ppColdRunbookRows(t *testing.T) {
	b, err := os.ReadFile("../../docs/runbooks/m5-lab02-installed-transition.md")
	if err != nil {
		t.Fatal(err)
	}
	rb := string(b)
	start := strings.Index(rb, "#### M-C post-reset route")
	end := strings.Index(rb, "### r4 and the lab filesystem")
	if start < 0 || end < start {
		t.Fatal("runbook has no M-C post-reset route before \"r4 and the lab filesystem\"")
	}
	sec := rb[start:end]
	c := w3ppColdAbandon.Cold
	for _, want := range []string{"`w3pp-e4-cold`", "ACCEPTED_BOOT", "ACCEPTANCE_SHA", "--accepted-boot-id", "--boot-acceptance-sha256", "boot_acceptance_sha256",
		"d7a1d856", "a185ab02", "c1613882", "17:28:26Z", "`853f12d1", "462f4777", "`" + coldMountOptions + "`", "losetup --find --show --read-only", "2451", "14,749", "536,870,912",
		"`" + c.HeldClaim + "`", "`" + RevokedExitCold + "`", "`" + helperCloseCold + "`", "MC-R.1", "MC-R.7", "M5-H5", "M5-H6(h)", "M5-H7", "M5-H8", "M5-H9",
		"`3b1c5a40", "<pinned at merge>", "VerifyIPv4ForwardingNotPreparedAfterReboot", "reboot_nonregular.go"} {
		if !strings.Contains(sec, want) {
			t.Fatalf("the post-reset route does not state %q", want)
		}
	}
}

func TestNeverStarted(t *testing.T) {
	if !neverStarted(UnitDetail{Result: "success"}) {
		t.Fatal("the never-started form refused")
	}
	for name, d := range map[string]UnitDetail{
		"exit-77":   {Result: "success", ExecMainCode: 1, ExecMainStatus: 77},
		"a restart": {Result: "success", NRestarts: 1},
		"a pid":     {Result: "success", ExecMainPID: 5},
		"a start":   {Result: "success", ExecMainStartMonotonic: 1},
		"failed":    {Result: "exit-code"},
		"status":    {Result: "success", ExecMainStatus: 1},
		"no result": {},
	} {
		if neverStarted(d) {
			t.Fatalf("%s passed as never started", name)
		}
	}
}

func coldTestMount() LabMount {
	return LabMount{MountID: "31", Device: "7:5", Source: "/dev/loop5", FSType: "xfs", Options: []string{"ro", "nosuid", "nodev", "noexec", "relatime"},
		SuperOptions: []string{"ro", "attr2", "inode64", "logbufs=8", "logbsize=32k", "norecovery"}}
}

func TestColdMountOK(t *testing.T) {
	if !coldMountOK(coldTestMount(), "/dev/loop5") {
		t.Fatal("the read-only mount refused")
	}
	for name, edit := range map[string]func(m *LabMount){
		"rw":                func(m *LabMount) { m.Options = []string{"rw", "nosuid", "nodev", "noexec"} },
		"rw and ro":         func(m *LabMount) { m.Options = append(m.Options, "rw") },
		"dev":               func(m *LabMount) { m.Options = []string{"ro", "nosuid", "noexec"} },
		"suid":              func(m *LabMount) { m.Options = []string{"ro", "nodev", "noexec"} },
		"exec":              func(m *LabMount) { m.Options = []string{"ro", "nodev", "nosuid"} },
		"neither ro nor rw": func(m *LabMount) { m.Options = []string{"nodev", "nosuid", "noexec"} },
		"recovery":          func(m *LabMount) { m.SuperOptions = []string{"ro", "prjquota"} },
		"super rw":          func(m *LabMount) { m.SuperOptions = []string{"rw", "norecovery"} },
		"super rw and ro":   func(m *LabMount) { m.SuperOptions = append(m.SuperOptions, "rw") },
		"ext4":              func(m *LabMount) { m.FSType = "ext4" },
		"another device":    func(m *LabMount) { m.Source = "/dev/loop6" },
		"no mount ID":       func(m *LabMount) { m.MountID = "" },
	} {
		m := coldTestMount()
		edit(&m)
		if coldMountOK(m, "/dev/loop5") {
			t.Fatalf("%s passed", name)
		}
	}
}

// TestM5CheckColdStack: the guard's rule for the planned read-only attach.
func TestM5CheckColdStack(t *testing.T) {
	useInstall(t, InstallM5W3ppColdAttachAbandon)
	data := LabMount{MountID: "88", Device: "252:16", Source: m5().SharedSource, FSType: "xfs", Options: []string{"rw", "relatime"}, SuperOptions: []string{"rw", "prjquota"}}
	c := &ColdManifest{LoopDevice: "/dev/loop5", Mount: coldTestMount(), DataMount: data}
	good := func() LabFSState {
		return LabFSState{Mounts: []LabMount{coldTestMount()}, LoopBacking: m5().Image, LoopReadOnly: "1", LoopsForImage: []string{"/dev/loop5"}, DataMount: data, DataMounts: 1}
	}
	if err := m5CheckColdStack(good(), c); err != nil {
		t.Fatal(err)
	}
	if err := m5CheckColdStack(good(), nil); err == nil {
		t.Fatal("an unbound attach passed")
	}
	for name, edit := range map[string]func(s *LabFSState){
		"unmounted":        func(s *LabFSState) { s.Mounts = nil },
		"remounted":        func(s *LabFSState) { s.Mounts[0].MountID = "32" },
		"remounted rw":     func(s *LabFSState) { s.Mounts[0].Options = []string{"rw"} },
		"two mounts":       func(s *LabFSState) { s.Mounts = append(s.Mounts, coldTestMount()) },
		"nested":           func(s *LabFSState) { s.Nested = []string{labMount() + "/x"} },
		"loop rw":          func(s *LabFSState) { s.LoopReadOnly = "0" },
		"loop detached":    func(s *LabFSState) { s.LoopBacking = "" },
		"another backing":  func(s *LabFSState) { s.LoopBacking = "/tmp/x" },
		"a second loop":    func(s *LabFSState) { s.LoopsForImage = []string{"/dev/loop5", "/dev/loop6"} },
		"data remounted":   func(s *LabFSState) { s.DataMount.MountID = "89" },
		"data elsewhere":   func(s *LabFSState) { s.DataMount.Source = "/dev/vdc" },
		"data twice":       func(s *LabFSState) { s.DataMounts = 2 },
		"data read-only":   func(s *LabFSState) { s.DataMount.Options = []string{"ro"} },
		"a fstab line":     func(s *LabFSState) { s.Persistent = []string{"/etc/fstab: x"} },
		"another data dev": func(s *LabFSState) { s.DataMount.Device = "253:16" },
	} {
		s := good()
		edit(&s)
		if err := m5CheckColdStack(s, c); err == nil {
			t.Fatalf("%s passed", name)
		}
	}
}

func TestColdSpecials(t *testing.T) {
	useInstall(t, InstallM5W3ppColdAbandon)
	a := m5Abandon()
	j := abandonJail(workspaceRel+"/fleet", a)
	sp := []SpecialFile{{Path: j + "/dev/userfaultfd", Kind: kindCharDevice, Major: 10, Minor: 257}, {Path: j + "/dev/kvm", Kind: kindCharDevice, Major: 10, Minor: 232}, {Path: j + "/api.socket", Kind: kindSocket}}
	if err := coldSpecials(sp, a); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []SpecialFile{{Path: j + "/dev/userfaultfd", Kind: kindCharDevice, Major: 1, Minor: 257}, {Path: j + "/dev/userfaultfd", Kind: kindCharDevice, Major: 10, Minor: 1 << 20}} {
		if err := coldSpecials([]SpecialFile{bad}, a); err == nil {
			t.Fatalf("%+v passed", bad)
		}
	}
}

func TestHelperCloseAcceptedCold(t *testing.T) {
	useInstall(t, InstallM5W3ppColdAbandon)
	if !helperCloseAccepted(helperCloseCold) || helperCloseAccepted("clean") || helperCloseAccepted(helperCloseRecovery) {
		t.Fatal("the post-reset form accepts only the never-started close")
	}
	useInstall(t, InstallM5W3ppAbandon)
	if helperCloseAccepted(helperCloseCold) || !helperCloseAccepted(helperCloseRecovery) {
		t.Fatal("w3pp-e4 accepts its own closes only")
	}
}

// coldTestManifest is an M5 manifest whose cold binding coldConsistent
// accepts.
func coldTestManifest() *M5Manifest {
	data := LabMount{MountID: "88", Device: "252:16", Source: m5().SharedSource, FSType: "xfs", Options: []string{"rw"}}
	units := map[string]UnitDetail{}
	for _, u := range coldUnits {
		units[u] = UnitDetail{Result: "success"}
	}
	c := &ColdManifest{BootID: coldTestBoot, BootAcceptanceSHA256: coldTestAcceptance, InstallBootID: BootID, LoopDevice: "/dev/loop5", MountOptions: coldMountOptions, Mount: coldTestMount(), DataMount: data,
		MountPoint: Record{Kind: "dir", Mode: 0o700, Device: 64768}, Forwarding: json.RawMessage(`{"boot_id":"` + coldTestBoot + `","values":{"ip_forward":0}}`),
		Units: units, HeldClaim: w3ppColdAbandon.Cold.HeldClaim, Log: LabLog{Tail: "1516", Head: "1520", State: "DIRTY", Transactions: 2, SuperblockItems: 2}, RunSSHD: runSSHDRecreated}
	return &M5Manifest{Cold: c, LabMount: coldTestMount(), DataMount: data, ImageDir: Record{Kind: "dir", Device: 64768}}
}

// TestColdConsistent: apply re-checks every bound field of the attach.
func TestColdConsistent(t *testing.T) {
	useColdAccepted(t)
	if !coldConsistent(coldTestManifest()) {
		t.Fatal("the planned cold binding refused")
	}
	for name, edit := range map[string]func(x *M5Manifest){
		"no cold binding":  func(x *M5Manifest) { x.Cold = nil },
		"another boot":     func(x *M5Manifest) { x.Cold.BootID = BootID },
		"no run_sshd":      func(x *M5Manifest) { x.Cold.RunSSHD = "" },
		"another run_sshd": func(x *M5Manifest) { x.Cold.RunSSHD = "created" },
		"a boot not accepted": func(x *M5Manifest) {
			x.Cold.BootID, x.Cold.Forwarding = coldOtherBoot, json.RawMessage(`{"boot_id":"`+coldOtherBoot+`"}`)
		},
		"another acceptance":    func(x *M5Manifest) { x.Cold.BootAcceptanceSHA256 = strings.Repeat("e", 64) },
		"no acceptance":         func(x *M5Manifest) { x.Cold.BootAcceptanceSHA256 = "" },
		"forwarding other boot": func(x *M5Manifest) { x.Cold.Forwarding = json.RawMessage(`{"boot_id":"` + coldOtherBoot + `"}`) },
		"installation boot":     func(x *M5Manifest) { x.Cold.InstallBootID = x.Cold.BootID },
		"not a loop": func(x *M5Manifest) {
			x.Cold.LoopDevice, x.Cold.Mount.Source = "/dev/vdb", "/dev/vdb"
			x.LabMount = x.Cold.Mount
		},
		"options":             func(x *M5Manifest) { x.Cold.MountOptions = "ro" },
		"a rw mount":          func(x *M5Manifest) { x.Cold.Mount.Options = []string{"rw"}; x.LabMount = x.Cold.Mount },
		"lab mount differs":   func(x *M5Manifest) { x.LabMount.MountID = "40" },
		"data mount differs":  func(x *M5Manifest) { x.DataMount.MountID = "40" },
		"data source":         func(x *M5Manifest) { x.Cold.DataMount.Source = "/dev/vdc"; x.DataMount = x.Cold.DataMount },
		"another claim":       func(x *M5Manifest) { x.Cold.HeldClaim = strings.Repeat("1", 32) },
		"mount point mode":    func(x *M5Manifest) { x.Cold.MountPoint.Mode = 0o755 },
		"mount point device":  func(x *M5Manifest) { x.Cold.MountPoint.Device = 1 },
		"a live VMM":          func(x *M5Manifest) { x.LiveVMM = &LiveVMMManifest{} },
		"a unit missing":      func(x *M5Manifest) { delete(x.Cold.Units, NetworkUnit) },
		"a unit started":      func(x *M5Manifest) { x.Cold.Units[HelperUnit] = UnitDetail{Result: "success", ExecMainPID: 9} },
		"forwarding old boot": func(x *M5Manifest) { x.Cold.Forwarding = json.RawMessage(`{"boot_id":"` + BootID + `"}`) },
		"no forwarding":       func(x *M5Manifest) { x.Cold.Forwarding = nil },
		"an inode in the log": func(x *M5Manifest) { x.Cold.Log.OtherItems, x.Cold.Log.FirstOther = 1, "INO:" },
		"a log state":         func(x *M5Manifest) { x.Cold.Log.State = "UNKNOWN" },
		"no log summary":      func(x *M5Manifest) { x.Cold.Log = LabLog{} },
	} {
		x := coldTestManifest()
		edit(x)
		if coldConsistent(x) {
			t.Fatalf("%s passed", name)
		}
	}
	// Apply without the acceptance (or with another one) refuses the plan's.
	acceptedBoot, acceptedBootSHA256 = "", ""
	if coldConsistent(coldTestManifest()) {
		t.Fatal("the cold binding passed with no accepted boot")
	}
	if err := AcceptBoot(coldTestBoot, strings.Repeat("e", 64)); err != nil || coldConsistent(coldTestManifest()) {
		t.Fatalf("the cold binding passed under another acceptance digest (%v)", err)
	}
	// A recorded acceptance that AcceptBoot could not have made (no boot,
	// or a digest that is not one) never matches a manifest that repeats it.
	x := coldTestManifest()
	x.Cold.BootID, x.Cold.Forwarding = "", json.RawMessage(`{"boot_id":""}`)
	acceptedBoot, acceptedBootSHA256 = "", coldTestAcceptance
	if coldConsistent(x) {
		t.Fatal("a cold binding of no boot passed")
	}
	x = coldTestManifest()
	x.Cold.BootAcceptanceSHA256 = "not-a-digest"
	acceptedBoot, acceptedBootSHA256 = coldTestBoot, "not-a-digest"
	if coldConsistent(x) {
		t.Fatal("a cold binding with a malformed acceptance digest passed")
	}
	useInstall(t, InstallM5W3ppAbandon)
	if coldConsistent(coldTestManifest()) || !coldConsistent(&M5Manifest{}) {
		t.Fatal("w3pp-e4 binds no cold form")
	}
}

// TestLabLogCovered: only superblock items between tail and head.
func TestLabLogCovered(t *testing.T) {
	ok := LabLog{Tail: "16", Head: "20", State: "DIRTY", Transactions: 2, SuperblockItems: 2}
	if !labLogCovered(ok) || !labLogCovered(LabLog{Tail: "35", Head: "35", State: "CLEAN"}) {
		t.Fatal("a covered log refused")
	}
	for name, edit := range map[string]func(l *LabLog){
		"an other item":           func(l *LabLog) { l.OtherItems = 1 },
		"an other item, unnamed":  func(l *LabLog) { l.OtherItems, l.FirstOther = 1, "" },
		"a named other item":      func(l *LabLog) { l.FirstOther = "INO:" },
		"a transaction, no items": func(l *LabLog) { l.SuperblockItems = 0 },
		"items, no transaction":   func(l *LabLog) { l.Transactions = 0 },
		"a state":                 func(l *LabLog) { l.State = "UNKNOWN" },
		"a tail":                  func(l *LabLog) { l.Tail = "x" },
		"a head":                  func(l *LabLog) { l.Head = "" },
	} {
		l := ok
		edit(&l)
		if labLogCovered(l) {
			t.Fatalf("%s passed", name)
		}
	}
}

// TestAcceptBoot: the post-reset shape's boot is the coordinator's recorded
// acceptance; every other shape refuses an input boot and keeps its pin.
func TestAcceptBoot(t *testing.T) {
	useInstall(t, InstallM5W3ppColdAbandon)
	if err := AcceptBoot(coldTestBoot, coldTestAcceptance); err != nil {
		t.Fatal(err)
	}
	if runBootID() != coldTestBoot || acceptedBootSHA256 != coldTestAcceptance || BootID != "462f4777-1321-45d4-9d3e-eb7388c580bf" {
		t.Fatalf("run boot %s acceptance %s installation boot %s", runBootID(), acceptedBootSHA256, BootID)
	}
	// The same acceptance again is a no-op; another one refuses.
	if err := AcceptBoot(coldTestBoot, coldTestAcceptance); err != nil {
		t.Fatal(err)
	}
	for _, other := range [][2]string{{coldOtherBoot, coldTestAcceptance}, {coldTestBoot, strings.Repeat("e", 64)}} {
		if err := AcceptBoot(other[0], other[1]); err == nil || !strings.Contains(err.Error(), "another boot acceptance") {
			t.Fatalf("%v: %v", other, err)
		}
	}
	if runBootID() != coldTestBoot || acceptedBootSHA256 != coldTestAcceptance {
		t.Fatal("a refused acceptance changed the recorded one")
	}
	// The current lab02 boot of 29 November is acceptable as any other.
	useInstall(t, InstallM5W3ppColdAbandon)
	if err := AcceptBoot(coldOtherBoot, coldTestAcceptance); err != nil || runBootID() != coldOtherBoot {
		t.Fatalf("%v (run boot %s)", err, runBootID())
	}
	for name, c := range map[string]struct{ boot, sha, want string }{
		"uppercase":            {strings.ToUpper(coldTestBoot), coldTestAcceptance, "not a canonical boot UUID"},
		"no dashes":            {strings.ReplaceAll(coldTestBoot, "-", ""), coldTestAcceptance, "not a canonical boot UUID"},
		"braces":               {"{" + coldTestBoot + "}", coldTestAcceptance, "not a canonical boot UUID"},
		"a prefix":             {"x" + coldTestBoot, coldTestAcceptance, "not a canonical boot UUID"},
		"a trailing newline":   {coldTestBoot + "\n", coldTestAcceptance, "not a canonical boot UUID"},
		"short":                {coldTestBoot[:35], coldTestAcceptance, "not a canonical boot UUID"},
		"version 1":            {"5f0e3c1a-7b2d-1e8f-9a6b-1c2d3e4f5a6b", coldTestAcceptance, "not a canonical boot UUID"},
		"another variant":      {"5f0e3c1a-7b2d-4e8f-ca6b-1c2d3e4f5a6b", coldTestAcceptance, "not a canonical boot UUID"},
		"nil UUID":             {"00000000-0000-0000-0000-000000000000", coldTestAcceptance, "not a canonical boot UUID"},
		"empty":                {"", coldTestAcceptance, "not a canonical boot UUID"},
		"M-A and M-B's boot":   {retiredBoots[0], coldTestAcceptance, "retired lab02 boot"},
		"the install boot":     {retiredBoots[1], coldTestAcceptance, "retired lab02 boot"},
		"the first post-reset": {retiredBoots[2], coldTestAcceptance, "retired lab02 boot"},
		"M-D's boot":           {retiredBoots[3], coldTestAcceptance, "retired lab02 boot"},
		"the 3 December boot":  {retiredBoots[4], coldTestAcceptance, "retired lab02 boot"},
		"no digest":            {coldTestBoot, "", "SHA-256 (64 lowercase hex digits)"},
		"a short digest":       {coldTestBoot, coldTestAcceptance[:63], "SHA-256 (64 lowercase hex digits)"},
		"an uppercase digest":  {coldTestBoot, strings.ToUpper(coldTestAcceptance), "SHA-256 (64 lowercase hex digits)"},
		"a non-hex digest":     {coldTestBoot, strings.Repeat("g", 64), "SHA-256 (64 lowercase hex digits)"},
	} {
		useInstall(t, InstallM5W3ppColdAbandon)
		if err := AcceptBoot(c.boot, c.sha); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: got %v, want %q", name, err, c.want)
		}
		if acceptedBoot != "" || acceptedBootSHA256 != "" || runBootID() != "" || coldBootAccepted() == nil {
			t.Fatalf("%s: a refused acceptance was recorded", name)
		}
	}
	// The retired list is exactly the runbook's ended lab02 boots, and the
	// installation boot is one of them.
	if !reflect.DeepEqual(retiredBoots, []string{"d7a1d856-0f6c-4926-9782-064907e41b68", "462f4777-1321-45d4-9d3e-eb7388c580bf", "a185ab02-cb3d-4dd0-a176-66f6d902332f",
		"c1613882-bc6d-4db9-8b52-352ee9565fe3", "dd46e37c-42bb-46a5-be6a-3131fac96448"}) {
		t.Fatalf("retired boots %v", retiredBoots)
	}
	// The installation boot refuses even if it were not listed.
	saved := retiredBoots
	retiredBoots = nil
	useInstall(t, InstallM5W3ppColdAbandon)
	err := AcceptBoot(BootID, coldTestAcceptance)
	retiredBoots = saved
	if err == nil || !strings.Contains(err.Error(), "is the installation boot") {
		t.Fatalf("installation boot: %v", err)
	}
	// A recorded boot without its digest is not an acceptance.
	useInstall(t, InstallM5W3ppColdAbandon)
	acceptedBoot = coldTestBoot
	if coldBootAccepted() == nil {
		t.Fatal("a boot without an acceptance digest passed")
	}
	// Every other shape runs on its pinned boot and refuses an input boot.
	for name, in := range map[string]*Installation{
		"the success path": CurrentM5, "w3pp-e4": InstallM5W3ppAbandon, "w5-i2": InstallM5W5Abandon, "w3c-f4": InstallM5W3cAbandon,
	} {
		useInstall(t, in)
		pinned := runBootID()
		if err := AcceptBoot(coldTestBoot, coldTestAcceptance); err == nil || !strings.Contains(err.Error(), "post-reset shape only") || !strings.Contains(err.Error(), "pinned boot "+in.BootID) {
			t.Fatalf("%s: got %v", name, err)
		}
		if runBootID() != pinned || pinned != in.BootID || acceptedBoot != "" || coldBootAccepted() != nil {
			t.Fatalf("%s: run boot %s, pinned %s", name, runBootID(), in.BootID)
		}
	}
	// Use clears an acceptance.
	useColdAccepted(t)
	Use(InstallM5W3ppColdAbandon)
	if acceptedBoot != "" || acceptedBootSHA256 != "" || runBootID() != "" {
		t.Fatal("Use kept the previous acceptance")
	}
	selected = nil
	if err := AcceptBoot(coldTestBoot, coldTestAcceptance); err == nil {
		t.Fatal("accepted with no installation selected")
	}
}

// TestColdDescriptionNamesTheAcceptance: the allowlist states the accepted
// boot and its digest (a placeholder before them) and the retired boots.
func TestColdDescriptionNamesTheAcceptance(t *testing.T) {
	useInstall(t, InstallM5W3ppColdAttachAbandon)
	before := coldDescription()
	if !strings.Contains(before, "none given yet") || strings.Contains(before, coldTestBoot) {
		t.Fatalf("before the acceptance: %s", before)
	}
	var b strings.Builder
	PrintAllowlist(&b)
	if !strings.Contains(b.String(), "boot <the coordinator-accepted boot> (installed on boot 462f4777") {
		t.Fatalf("allowlist scope before the acceptance:\n%s", b.String())
	}
	useColdAccepted(t)
	after := coldDescription()
	for _, want := range append([]string{"the coordinator-accepted boot " + coldTestBoot + " (written acceptance sha256 " + coldTestAcceptance + ")", "no service-network/" + coldTestBoot}, retiredBoots...) {
		if !strings.Contains(after, want) {
			t.Fatalf("description lacks %q: %s", want, after)
		}
	}
	b.Reset()
	PrintAllowlist(&b)
	if !strings.Contains(b.String(), "boot "+coldTestBoot+" (installed on boot 462f4777-1321-45d4-9d3e-eb7388c580bf; post-reset form)") {
		t.Fatalf("allowlist scope:\n%s", b.String())
	}
}

// TestRetiredBootsEqualThePayload: while the bound abandon shape is the
// post-reset form, teardown-run.sh refuses the same retired boots as
// AcceptBoot and binds no post-reset boot of its own. Since M-D the bound
// shape runs on its pinned boot: the payload takes no accepted boot at all,
// names no retired boot, and refuses M-C's inputs. Since the W6 r4 pin PR
// (REV_S5 step 13) the payload binds the success path's boot (CurrentM5 has
// nothing pending; TestM5PayloadsNameTheStageOnlyOncePinned), and M-D's boot
// c1613882… is retired.
func TestRetiredBootsEqualThePayload(t *testing.T) {
	b, err := os.ReadFile("../../scripts/lab/m5_lab02/teardown-run.sh")
	if err != nil {
		t.Fatal(err)
	}
	run := string(b)
	pinned := CurrentM5
	if len(CurrentM5.M5.Pending) != 0 {
		pinned = CurrentM5Abandon
	}
	for _, boot := range retiredBoots {
		if boot == pinned.BootID {
			t.Fatalf("the payloads' boot %s is retired", boot)
		}
	}
	if CurrentM5Abandon.M5.Abandon.Cold == nil {
		for _, boot := range retiredBoots {
			if strings.Contains(run, boot) {
				t.Fatalf("teardown-run.sh names the retired boot %s", boot)
			}
		}
		if strings.Contains(run, "RETIRED_BOOTS=") || strings.Contains(run, "BOOT=$ACCEPTED_BOOT") || strings.Count(run, "\nBOOT="+pinned.BootID+"\n") != 1 ||
			!strings.Contains(run, "${ACCEPTED_BOOT+set}${ACCEPTANCE_SHA+set}${LOSS_DECISION_SHA+set}") {
			t.Fatal("teardown-run.sh must pin the bound shape's boot and refuse every accepted-boot input")
		}
		return
	}
	want := "RETIRED_BOOTS='" + strings.Join(retiredBoots, " ") + "'\n"
	if strings.Count(run, "RETIRED_BOOTS=") != 1 || !strings.Contains(run, want) {
		t.Fatalf("teardown-run.sh does not carry %q", want)
	}
	if strings.Count(run, "\nBOOT=") != 1 || !strings.Contains(run, "BOOT=$ACCEPTED_BOOT") {
		t.Fatal("teardown-run.sh must pin only the installation boot and take the post-reset boot from ACCEPTED_BOOT")
	}
}
