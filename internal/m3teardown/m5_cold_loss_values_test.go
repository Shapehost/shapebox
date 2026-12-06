package m3teardown

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// useLossAccepted selects the accept-loss route with the boot and the loss
// decision recorded.
func useLossAccepted(t *testing.T) {
	t.Helper()
	useInstall(t, InstallM5W3ppColdAbandon)
	if err := AcceptBoot(coldTestBoot, coldTestAcceptance); err != nil {
		t.Fatal(err)
	}
	if err := AcceptLoss(coldTestLoss); err != nil {
		t.Fatal(err)
	}
}

// TestAcceptLoss: the loss decision digest is an input of the accept-loss
// route only, 64 lowercase hex, one per run, cleared by Use.
func TestAcceptLoss(t *testing.T) {
	useInstall(t, InstallM5W3ppColdAbandon)
	if !coldLoss() {
		t.Fatal("the bound post-reset shape is not the accept-loss route")
	}
	if err := AcceptLoss(coldTestLoss); err != nil || lossDecisionSHA256 != coldTestLoss {
		t.Fatal(err)
	}
	if err := AcceptLoss(coldTestLoss); err != nil {
		t.Fatal("the same decision again", err)
	}
	if err := AcceptLoss(strings.Repeat("e", 64)); err == nil || !strings.Contains(err.Error(), "another loss decision") || lossDecisionSHA256 != coldTestLoss {
		t.Fatalf("a second decision: %v", err)
	}
	for name, sha := range map[string]string{"empty": "", "short": coldTestLoss[:63], "long": coldTestLoss + "0", "uppercase": strings.ToUpper(coldTestLoss), "non-hex": strings.Repeat("g", 64), "a newline": coldTestLoss + "\n"} {
		useInstall(t, InstallM5W3ppColdAbandon)
		if err := AcceptLoss(sha); err == nil || !strings.Contains(err.Error(), "64 lowercase hex digits") || lossDecisionSHA256 != "" {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// Every other shape, the attach route included, refuses the input.
	for name, in := range map[string]*Installation{
		"the success path": CurrentM5, "w3pp-e4": InstallM5W3ppAbandon, "w5-i2": InstallM5W5Abandon, "w3c-f4": InstallM5W3cAbandon, "the attach route": InstallM5W3ppColdAttachAbandon,
	} {
		useInstall(t, in)
		if err := AcceptLoss(coldTestLoss); err == nil || !strings.Contains(err.Error(), "accept-loss route of the post-reset shape only") || lossDecisionSHA256 != "" || coldLoss() {
			t.Fatalf("%s: %v", name, err)
		}
		if err := coldBootAccepted(); name != "the attach route" && err != nil {
			t.Fatalf("%s needs no loss decision: %v", name, err)
		}
	}
	useLossAccepted(t)
	Use(InstallM5W3ppColdAbandon)
	if lossDecisionSHA256 != "" {
		t.Fatal("Use kept the loss decision")
	}
	selected = nil
	if err := AcceptLoss(coldTestLoss); err == nil {
		t.Fatal("accepted with no installation selected")
	}
}

// TestLossStatementQuotesTheRunbook: the manifest's statement carries the
// runbook clause verbatim, and the runbook still has it.
func TestLossStatementQuotesTheRunbook(t *testing.T) {
	useInstall(t, InstallM5W3ppColdAbandon)
	const clause = "or a separate reviewed\n  decision accepts losing it"
	b, err := os.ReadFile("../../docs/runbooks/m5-lab02-installed-transition.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), clause) {
		t.Fatal("the runbook's \"After a reboot\" clause changed")
	}
	s := lossStatement()
	for _, want := range []string{m5().Image, "deliberately not archived", "or a separate reviewed decision accepts losing it", "After a reboot (escalation only)", "30 November"} {
		if !strings.Contains(s, want) {
			t.Fatalf("statement lacks %q: %s", want, s)
		}
	}
}

func lossTestManifest() *M5Manifest {
	data := LabMount{MountID: "88", Device: "252:16", Source: m5().SharedSource, FSType: "xfs", Options: []string{"rw"}}
	units := map[string]UnitDetail{}
	for _, u := range coldUnits {
		units[u] = UnitDetail{Result: "success"}
	}
	img := Record{Kind: "file", Device: 64768, Inode: 131, Mode: 0o600, Size: m5().ImageBytes}
	mp := Record{Kind: "dir", Mode: 0o700, Device: 64768, Inode: 132}
	c := &ColdManifest{BootID: coldTestBoot, BootAcceptanceSHA256: coldTestAcceptance, InstallBootID: BootID, DataMount: data, MountPoint: mp,
		Forwarding: json.RawMessage(`{"boot_id":"` + coldTestBoot + `"}`), Units: units, HeldClaim: w3ppColdAbandon.Cold.HeldClaim, RunSSHD: runSSHDPresent,
		Loss: &LossManifest{Image: m5().Image, Stat: img, CtimeNs: 1764400000000000000, MtimeNs: 1764300000000000000, NotArchived: lossStatement(), DecisionSHA256: coldTestLoss}}
	return &M5Manifest{Cold: c, DataMount: data, Image: img, ImageDir: Record{Kind: "dir", Device: 64768}, LabFS: Inventory{".": mp}}
}

// TestLossConsistent: apply re-checks every field of the accept-loss
// binding.
func TestLossConsistent(t *testing.T) {
	useLossAccepted(t)
	if !coldConsistent(lossTestManifest()) {
		t.Fatal("the planned accept-loss binding refused")
	}
	for name, edit := range map[string]func(x *M5Manifest){
		"no loss binding":       func(x *M5Manifest) { x.Cold.Loss = nil },
		"no run_sshd":           func(x *M5Manifest) { x.Cold.RunSSHD = "" },
		"another run_sshd":      func(x *M5Manifest) { x.Cold.RunSSHD = "made" },
		"another decision":      func(x *M5Manifest) { x.Cold.Loss.DecisionSHA256 = strings.Repeat("e", 64) },
		"no decision":           func(x *M5Manifest) { x.Cold.Loss.DecisionSHA256 = "" },
		"another statement":     func(x *M5Manifest) { x.Cold.Loss.NotArchived = "archived" },
		"another image":         func(x *M5Manifest) { x.Cold.Loss.Image = m5().ImageDir + "/other.xfs" },
		"another inode":         func(x *M5Manifest) { x.Cold.Loss.Stat.Inode++ },
		"no inode":              func(x *M5Manifest) { x.Cold.Loss.Stat.Inode, x.Image.Inode = 0, 0 },
		"no ctime":              func(x *M5Manifest) { x.Cold.Loss.CtimeNs = 0 },
		"no mtime":              func(x *M5Manifest) { x.Cold.Loss.MtimeNs = 0 },
		"another size":          func(x *M5Manifest) { x.Cold.Loss.Stat.Size--; x.Image.Size-- },
		"not a file":            func(x *M5Manifest) { x.Cold.Loss.Stat.Kind, x.Image.Kind = "dir", "dir" },
		"image off the data":    func(x *M5Manifest) { x.Cold.Loss.Stat.Device, x.Image.Device = 1, 1 },
		"a loop device":         func(x *M5Manifest) { x.Cold.LoopDevice = "/dev/loop5" },
		"mount options":         func(x *M5Manifest) { x.Cold.MountOptions = coldMountOptions },
		"a lab mount":           func(x *M5Manifest) { x.LabMount = coldTestMount() },
		"a cold mount":          func(x *M5Manifest) { x.Cold.Mount = coldTestMount() },
		"a log":                 func(x *M5Manifest) { x.Cold.Log = LabLog{Tail: "1", Head: "1", State: "CLEAN"} },
		"a lab inventory":       func(x *M5Manifest) { x.LabFS["x"] = Record{Kind: "file"} },
		"another mount point":   func(x *M5Manifest) { x.LabFS["."] = Record{Kind: "dir", Mode: 0o700, Device: 64768, Inode: 9} },
		"another boot":          func(x *M5Manifest) { x.Cold.BootID = coldOtherBoot },
		"another acceptance":    func(x *M5Manifest) { x.Cold.BootAcceptanceSHA256 = strings.Repeat("e", 64) },
		"installation boot":     func(x *M5Manifest) { x.Cold.InstallBootID = coldTestBoot },
		"data mount differs":    func(x *M5Manifest) { x.DataMount.MountID = "40" },
		"data source":           func(x *M5Manifest) { x.Cold.DataMount.Source = "/dev/vdc"; x.DataMount = x.Cold.DataMount },
		"another claim":         func(x *M5Manifest) { x.Cold.HeldClaim = strings.Repeat("1", 32) },
		"mount point mode":      func(x *M5Manifest) { x.Cold.MountPoint.Mode = 0o755 },
		"mount point kind":      func(x *M5Manifest) { x.Cold.MountPoint.Kind = "file" },
		"mount point device":    func(x *M5Manifest) { x.Cold.MountPoint.Device = 1 },
		"a live VMM":            func(x *M5Manifest) { x.LiveVMM = &LiveVMMManifest{} },
		"a unit missing":        func(x *M5Manifest) { delete(x.Cold.Units, NetworkUnit) },
		"a unit started":        func(x *M5Manifest) { x.Cold.Units[HelperUnit] = UnitDetail{Result: "success", ExecMainPID: 9} },
		"forwarding other boot": func(x *M5Manifest) { x.Cold.Forwarding = json.RawMessage(`{"boot_id":"` + BootID + `"}`) },
		"no forwarding":         func(x *M5Manifest) { x.Cold.Forwarding = nil },
	} {
		x := lossTestManifest()
		edit(x)
		if coldConsistent(x) {
			t.Fatalf("%s passed", name)
		}
	}
	// Apply without the decision, or with another, refuses the plan's.
	lossDecisionSHA256 = ""
	if coldConsistent(lossTestManifest()) {
		t.Fatal("the binding passed with no loss decision")
	}
	if err := AcceptLoss(strings.Repeat("e", 64)); err != nil || coldConsistent(lossTestManifest()) {
		t.Fatal("the binding passed under another loss decision", err)
	}
	acceptedBoot = ""
	if coldConsistent(lossTestManifest()) {
		t.Fatal("the binding passed with no accepted boot")
	}
	// The attach route refuses a loss binding, and the loss route an attach.
	useColdAccepted(t)
	if coldConsistent(lossTestManifest()) {
		t.Fatal("the attach route accepted an accept-loss binding")
	}
	useLossAccepted(t)
	if coldConsistent(coldTestManifest()) {
		t.Fatal("the accept-loss route accepted an attach binding")
	}
}

// TestM5CheckLossStack: nothing attached or mounted, the data XFS as
// planned.
func TestM5CheckLossStack(t *testing.T) {
	useLossAccepted(t)
	x := lossTestManifest()
	good := func() LabFSState { return LabFSState{DataMount: x.Cold.DataMount, DataMounts: 1} }
	if err := m5CheckColdStack(good(), x.Cold); err != nil {
		t.Fatal(err)
	}
	// The data-fs receipt's device backing another file is not the image.
	s := good()
	s.LoopBacking = "/srv/unrelated.img"
	if err := m5CheckColdStack(s, x.Cold); err != nil {
		t.Fatal("an unrelated loop device refused:", err)
	}
	for name, edit := range map[string]func(s *LabFSState){
		"mounted":          func(s *LabFSState) { s.Mounts = []LabMount{coldTestMount()} },
		"nested":           func(s *LabFSState) { s.Nested = []string{labMount() + "/x"} },
		"a loop":           func(s *LabFSState) { s.LoopsForImage = []string{"/dev/loop5"} },
		"the receipt loop": func(s *LabFSState) { s.LoopBacking = m5().Image },
		"data remounted":   func(s *LabFSState) { s.DataMount.MountID = "89" },
		"data twice":       func(s *LabFSState) { s.DataMounts = 2 },
		"data read-only":   func(s *LabFSState) { s.DataMount.Options = []string{"ro"} },
		"a fstab line":     func(s *LabFSState) { s.Persistent = []string{"/etc/fstab: x"} },
	} {
		s := good()
		edit(&s)
		if err := m5CheckColdStack(s, x.Cold); err == nil {
			t.Fatalf("%s passed", name)
		}
	}
}

// TestLossDescription: the allowlist names the route, the decision digest
// (a placeholder before it) and that nothing is attached.
func TestLossDescription(t *testing.T) {
	useInstall(t, InstallM5W3ppColdAbandon)
	before := coldDescription()
	if !strings.Contains(before, "ACCEPT-LOSS route") || !strings.Contains(before, "--loss-decision-sha256; none given yet") || !strings.Contains(before, "NO losetup, mount or log check") {
		t.Fatalf("before the decision: %s", before)
	}
	useLossAccepted(t)
	after := coldDescription()
	for _, want := range []string{"the recorded loss decision sha256 " + coldTestLoss, "the coordinator-accepted boot " + coldTestBoot, m5().Image + " is never attached, mounted, read or archived"} {
		if !strings.Contains(after, want) {
			t.Fatalf("description lacks %q: %s", want, after)
		}
	}
	if !reflect.DeepEqual(lossDerivedSources(), map[string]string{ConfigRoot + "/node.json": InputEtc + "/node.json", ConfigRoot + "/preflight.json": InputEtc + "/preflight.json"}) {
		t.Fatal("derived sources")
	}
}
