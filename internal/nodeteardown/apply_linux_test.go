//go:build linux

package nodeteardown

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

// T3 apply/verify tests. They run as root in a disposable container on a
// synthetic failed install below a root prefix; systemd is the fake seam
// (Environment.Units/Systemctl), never real systemd.

type applyFixture struct {
	*fixture
	decision    Decision
	decisionSHA string
	planBytes   []byte
	planSHA     string
	plan        Plan
	locks       int
	calls       []string
	rollbacks   int
	// bystanders are paths outside the plan that must never change.
	bystanders []string
	extraSkip  []string
}

type applyOptions struct {
	intentOnly bool
	forwarding bool
	workspace  bool
}

func newApplyFixture(t *testing.T, o applyOptions) *applyFixture {
	t.Helper()
	f := &applyFixture{fixture: newFixture(t, fixtureOptions{enable: !o.intentOnly, forwarding: o.forwarding, workspace: o.workspace})}
	if o.intentOnly {
		f.intent()
	} else {
		f.complete()
		f.enroll(fxNodeID)
		f.mkdir(fxData+"/service-agent/inbox", 0700, int(serviceinstall.UID), int(serviceinstall.GID))
		os.Symlink("/etc/shadow", f.host(fxData+"/service-agent/inbox/planted-link"))
		os.Lchown(f.host(fxData+"/service-agent/inbox/planted-link"), int(serviceinstall.UID), int(serviceinstall.GID))
		f.mkdir(serviceinstall.TeardownRuntimeDir, 0750, 0, int(serviceinstall.GID))
		f.units[serviceinstall.NodeUnitName] = withActive(f.units[serviceinstall.NodeUnitName], "activating", 4242)
		if o.forwarding {
			f.mkdir(fxData+"/service-network", 0700, 0, 0)
			f.mkdir(fxData+"/service-network/"+fxBoot, 0700, 0, 0)
			for _, r := range []string{"intent.json", "complete.json"} {
				f.write(fxData+"/service-network/"+fxBoot+"/"+r, []byte("{}"), 0600, 0, 0)
			}
		}
	}
	// Bystanders on every archive root, including names that look like ours.
	for _, d := range []string{"/etc/other", "/opt/other", "/var/lib/other", fxData + "/runtime-other"} {
		f.mkdir(d, 0755, 0, 0)
		f.write(d+"/keep", []byte("bystander\n"), 0644, 0, 0)
		f.bystanders = append(f.bystanders, d)
	}
	f.write(serviceinstall.TeardownUnitDir+"/unrelated.service", []byte("[Unit]\n"), 0644, 0, 0)
	f.write(serviceinstall.TeardownWantsDir+"/agents-cloud-other.service", []byte("x"), 0644, 0, 0)
	f.env.Lock = func(string) (io.Closer, error) { f.locks++; return io.NopCloser(nil), nil }
	f.env.Systemctl = f.systemctl
	f.env.RecoverForwarding = f.recoverForwarding
	f.decision = Decision{Version: DecisionVersion, Kind: DecisionKind, Use: UseLabDrill, Hostname: "td-host", MachineIDHash: fxMachine, InstallPlanDigest: f.ip.Digest,
		Reason: "lab drill of a deliberately failed install", DecidedBy: "operator-a", Reference: "CKP-02 T3 drill"}
	if o.intentOnly {
		f.decision.Enrollment, f.decision.TicketID, f.decision.ReservedNodeID, f.decision.TicketCancellation = EnrollmentNeverEnrolled, "ticket-1", "node-reserved-1", TicketCancelledWithdrawn
	} else {
		f.decision.Enrollment, f.decision.NodeID, f.decision.WorkloadTeardown = EnrollmentEnrolled, fxNodeID, WorkloadTeardownCompleted
	}
	f.replan()
	f.locks = 0
	return f
}

func withActive(s serviceinstall.ServiceState, active string, pid int) serviceinstall.ServiceState {
	s.ActiveState, s.MainPID = active, pid
	return s
}

func (f *applyFixture) replan() {
	f.t.Helper()
	b, _ := json.Marshal(f.decision)
	f.decisionSHA = FileSHA256(b)
	d, err := DecodeDecision(b)
	if err != nil {
		f.t.Fatal(err)
	}
	p, err := Build(context.Background(), f.env, f.input(&d))
	if err != nil {
		f.t.Fatal(err)
	}
	if !p.Applicable {
		f.t.Fatalf("fixture plan not applicable: %+v", p.Unattributed)
	}
	f.plan = p
	if f.planBytes, err = Encode(p); err != nil {
		f.t.Fatal(err)
	}
	f.planSHA = FileSHA256(f.planBytes)
}

func (f *applyFixture) input(d *Decision) Input {
	return Input{InstallPlan: f.ip, InstallPlanFileSHA256: strings.Repeat("a", 64), Decision: d, DecisionSHA256: f.decisionSHA}
}

func (f *applyFixture) applyInput() ApplyInput {
	d := f.decision
	return ApplyInput{Input: f.input(&d), PlanBytes: f.planBytes, PlanSHA256: f.planSHA, Confirm: "td-host"}
}

func (f *applyFixture) apply() (ApplyResult, error) {
	return Apply(context.Background(), f.env, f.applyInput())
}

// systemctl is the fake systemd: stop ends the main process (and, for the
// helper, removes its RuntimeDirectory); reset-failed clears failed;
// daemon-reload drops units whose file is gone.
func (f *applyFixture) systemctl(_ context.Context, action string, units ...string) error {
	f.calls = append(f.calls, action+" "+strings.Join(units, " "))
	switch action {
	case "stop":
		s := f.units[units[0]]
		if s.ActiveState != "failed" {
			s.ActiveState = "inactive"
		}
		s.MainPID = 0
		f.units[units[0]] = s
		if units[0] == serviceinstall.HelperUnitName {
			os.RemoveAll(f.host(serviceinstall.TeardownRuntimeDir))
		}
	case "reset-failed":
		s := f.units[units[0]]
		if s.ActiveState == "failed" {
			s.ActiveState = "inactive"
		}
		f.units[units[0]] = s
	case "daemon-reload":
		for name, s := range f.units {
			if _, err := os.Lstat(f.host(serviceinstall.TeardownUnitDir + "/" + name)); errors.Is(err, os.ErrNotExist) {
				f.units[name] = serviceinstall.ServiceState{LoadState: "not-found", ActiveState: "inactive"}
			} else if s.LoadState == "not-found" {
				f.t.Fatal("fixture: unit file appeared")
			}
		}
	default:
		f.t.Fatal("unexpected systemctl", action)
	}
	return nil
}

// recoverForwarding mirrors RecoverIPv4Forwarding's preconditions: both
// managed units inactive (a failed unit blocks it), same-boot complete
// transaction; it then writes the rollback records.
func (f *applyFixture) recoverForwarding(ctx context.Context, config *os.File) error {
	f.t.Helper()
	if err := ctx.Err(); err != nil {
		return err
	}
	// The rollback borrows the writer's locked directory. Taking a second
	// lock on an independent open would conflict with the teardown itself.
	probe, err := os.Open(f.host(serviceinstall.TeardownConfigRoot))
	if err != nil {
		return err
	}
	defer probe.Close()
	want, err := probe.Stat()
	if err != nil {
		return err
	}
	got, err := config.Stat()
	if err != nil || !got.IsDir() || !os.SameFile(want, got) {
		f.t.Fatal("wrong configuration descriptor for forwarding recovery", err)
	}
	if err := unix.Flock(int(probe.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != unix.EWOULDBLOCK {
		f.t.Fatal("forwarding recovery lacks exclusive configuration lock", err)
	}
	for _, u := range []string{serviceinstall.NodeUnitName, serviceinstall.HelperUnitName} {
		if s := f.units[u]; s.ActiveState != "inactive" && s.LoadState != "not-found" {
			return errors.New("stop managed services before forwarding recovery")
		}
	}
	dir := fxData + "/service-network/" + fxBoot
	if _, err := os.Lstat(f.host(dir + "/complete.json")); err != nil {
		return err
	}
	f.rollbacks++
	f.write(dir+"/rollback.json", []byte("{}"), 0600, 0, 0)
	f.write(dir+"/rolled-back.json", []byte("{}"), 0600, 0, 0)
	return nil
}

// outsideSnapshot hashes the fake root without the given subtrees.
func outsideSnapshot(t *testing.T, root string, skip []string) string {
	t.Helper()
	var b strings.Builder
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := "/" + strings.TrimPrefix(strings.TrimPrefix(p, root), "/")
		for _, s := range skip {
			if rel == s || strings.HasPrefix(rel, s+"/") {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		info, _ := d.Info()
		st := info.Sys().(*syscall.Stat_t)
		b.WriteString(rel + " " + info.Mode().String())
		if info.Mode().IsRegular() {
			c, _ := os.ReadFile(p)
			b.WriteString(" " + sha(c))
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			l, _ := os.Readlink(p)
			b.WriteString(" -> " + l)
		}
		b.WriteString(" " + strconv.Itoa(int(st.Uid)) + ":" + strconv.Itoa(int(st.Gid)) + " " + strconv.FormatUint(st.Ino, 10))
		b.WriteString("\n")
		return nil
	})
	return b.String()
}

// planned lists the archived top-level objects and the helper runtime dir
// (removed by the helper stop), the only things apply may change.
func (f *applyFixture) planned() []string {
	out := []string{serviceinstall.TeardownRuntimeDir}
	for _, a := range f.plan.Actions {
		if a.Kind == ActionArchive {
			out = append(out, a.Object)
		}
	}
	return out
}

func (f *applyFixture) afterSkips() []string {
	out := []string{fxData + "/" + JournalDirName}
	for _, root := range []string{"/etc", "/opt", "/var/lib", fxData} {
		out = append(out, root+"/"+AnchorPrefix+f.planSHA)
	}
	return out
}

func (f *applyFixture) assertApplied(r ApplyResult, before string) {
	f.t.Helper()
	if r.Receipt == nil {
		f.t.Fatal("no receipt")
	}
	if got := outsideSnapshot(f.t, f.root, append(append(f.afterSkips(), f.planned()...), f.extraSkip...)); got != before {
		f.t.Fatalf("apply changed objects outside the plan:\n%s\nwant:\n%s", got, before)
	}
	for _, p := range f.planned() {
		if _, err := os.Lstat(f.host(p)); !errors.Is(err, os.ErrNotExist) {
			f.t.Fatal("planned object still present", p)
		}
	}
	byFrom := map[string]Archived{}
	for _, x := range r.Receipt.Archived {
		byFrom[x.From] = x
		st := f.stat(x.To)
		if uint64(st.Ino) != x.Identity.Inode || uint64(st.Dev) != x.Identity.Device {
			f.t.Fatal("archived object lost its inode", x)
		}
		if root, ok := (&applier{layout: serviceinstall.TeardownLayoutOf(f.ip)}).archiveRoot(x.From); !ok || !strings.HasPrefix(x.To, root+"/"+AnchorPrefix+f.planSHA+"/") {
			f.t.Fatal("archived outside its root's anchor", x)
		}
	}
	for _, a := range f.plan.Actions {
		if a.Kind == ActionArchive {
			if _, ok := byFrom[a.Object]; !ok {
				f.t.Fatal("receipt misses", a.Object)
			}
		}
	}
	for _, anc := range r.Receipt.Anchors {
		st := f.stat(anc.Path)
		if st.Mode&07777 != 0700 || st.Uid != 0 {
			f.t.Fatal("anchor not root-only", anc)
		}
	}
	for name, s := range f.units {
		if s.LoadState != "not-found" || s.ActiveState != "inactive" || s.MainPID != 0 {
			f.t.Fatal("unit left", name, s)
		}
	}
	if r.Receipt.CP.Verification != VerificationCPUnverified || r.Receipt.CP.Use != UseLabDrill {
		f.t.Fatal("receipt does not report cp_unverified lab use", r.Receipt.CP)
	}
	b, err := os.ReadFile(f.host(r.ReceiptPath))
	if err != nil {
		f.t.Fatal(err)
	}
	if rep, err := Verify(context.Background(), f.env, b); err != nil || rep.Status != StatusVerified {
		f.t.Fatal("verify", rep, err)
	}
}

// Full apply on a completed-but-failed, enrolled install with forwarding
// and enablement links: units stopped in order, reset-failed, forwarding
// rolled back, every object archived, receipt verified.
func TestApplyFullFailedInstall(t *testing.T) {
	f := newApplyFixture(t, applyOptions{forwarding: true})
	before := outsideSnapshot(t, f.root, f.planned())
	r, err := f.apply()
	if err != nil || r.Status != StatusApplied {
		t.Fatal(r.Status, err)
	}
	f.assertApplied(r, before)
	if f.locks != 1 {
		t.Fatal("installer lock not taken exactly once", f.locks)
	}
	want := []string{"stop " + serviceinstall.NodeUnitName, "stop " + serviceinstall.HelperUnitName,
		"reset-failed " + serviceinstall.NodeUnitName, "reset-failed " + serviceinstall.HelperUnitName,
		"stop " + serviceinstall.NetworkUnitName, "reset-failed " + serviceinstall.NetworkUnitName, "daemon-reload "}
	if strings.Join(f.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("systemctl calls %q", f.calls)
	}
	if f.rollbacks != 1 || r.Receipt.Forwarding != ForwardingRolledBack {
		t.Fatal("forwarding not rolled back once", f.rollbacks, r.Receipt.Forwarding)
	}
	if len(r.Receipt.Anchors) != 4 {
		t.Fatalf("want one anchor per root (/etc, /opt, /var/lib, DATA): %+v", r.Receipt.Anchors)
	}
	last := r.Receipt.Archived[len(r.Receipt.Archived)-1]
	if last.From != fxData+"/service-install" {
		t.Fatal("install journal not archived last", last)
	}
	// D content moved with its directory; the planted link inside was not
	// followed (its target text is unchanged and /etc/shadow untouched).
	agent := ""
	for _, x := range r.Receipt.Archived {
		if x.From == fxData+"/service-agent" {
			agent = x.To
		}
	}
	if l, err := os.Readlink(f.host(agent + "/inbox/planted-link")); err != nil || l != "/etc/shadow" {
		t.Fatal("D content not moved intact", l, err)
	}
	// A fresh install is not blocked: no service-install path remains.
	if _, err := os.Lstat(f.host(fxData + "/service-install")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("install journal left")
	}
}

// An install that failed right after its intent, never enrolled: the CP
// step is the ticket-cancellation record; only the journal is archived.
func TestApplyIntentOnlyNeverEnrolled(t *testing.T) {
	f := newApplyFixture(t, applyOptions{intentOnly: true})
	if f.plan.CP.Binding != BindingTicketCancellation || f.plan.CP.TicketID != "ticket-1" || f.plan.CP.ReservedNodeID != "node-reserved-1" {
		t.Fatal(f.plan.CP)
	}
	before := outsideSnapshot(t, f.root, f.planned())
	r, err := f.apply()
	if err != nil {
		t.Fatal(err)
	}
	f.assertApplied(r, before)
	if len(f.calls) != 0 || len(r.Receipt.Archived) != 1 || len(r.Receipt.Anchors) != 1 {
		t.Fatal(f.calls, r.Receipt.Archived)
	}
}

// A partially created intent-only install: half the files written.
func TestApplyPartialInstall(t *testing.T) {
	f := newApplyFixture(t, applyOptions{intentOnly: true})
	l := serviceinstall.TeardownLayoutOf(f.ip)
	f.directories(len(l.Directories))
	f.files(len(l.Files) / 2)
	f.replan()
	before := outsideSnapshot(t, f.root, f.planned())
	r, err := f.apply()
	if err != nil {
		t.Fatal(err)
	}
	f.assertApplied(r, before)
}

func refusal(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

// Every refusal before the journal leaves the whole tree unchanged.
func TestApplyRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(*applyFixture, *ApplyInput)
		reason string
	}{
		"sha mismatch":  {func(f *applyFixture, in *ApplyInput) { in.PlanSHA256 = strings.Repeat("0", 64) }, RefusalPlanSHA256Mismatch},
		"sha uppercase": {func(f *applyFixture, in *ApplyInput) { in.PlanSHA256 = strings.ToUpper(in.PlanSHA256) }, RefusalPlanSHA256Mismatch},
		"edited plan": {func(f *applyFixture, in *ApplyInput) {
			in.PlanBytes = append([]byte(" "), in.PlanBytes...)
			in.PlanSHA256 = FileSHA256(in.PlanBytes)
		}, RefusalInvalidPlan},
		"wrong confirm":   {func(f *applyFixture, in *ApplyInput) { in.Confirm = "other-host" }, RefusalConfirmMismatch},
		"empty confirm":   {func(f *applyFixture, in *ApplyInput) { in.Confirm = "" }, RefusalConfirmMismatch},
		"other decision":  {func(f *applyFixture, in *ApplyInput) { in.DecisionSHA256 = strings.Repeat("b", 64) }, RefusalInputMismatch},
		"other plan file": {func(f *applyFixture, in *ApplyInput) { in.InstallPlanFileSHA256 = strings.Repeat("c", 64) }, RefusalInputMismatch},
		"no lock seam":    {func(f *applyFixture, in *ApplyInput) { f.env.Lock = nil }, RefusalApplySeamMissing},
		"lock busy": {func(f *applyFixture, in *ApplyInput) {
			f.env.Lock = func(string) (io.Closer, error) { return nil, errors.New("busy") }
		}, RefusalInstallerLockBusy},
		"changed machine": {func(f *applyFixture, in *ApplyInput) {
			f.facts(func(h *liveHost) { h.MachineIDHash = strings.Repeat("e", 64) })
		}, RefusalHostChanged},
		"changed host":  {func(f *applyFixture, in *ApplyInput) { f.facts(func(h *liveHost) { h.Hostname = "td-other" }) }, RefusalHostChanged},
		"changed mount": {func(f *applyFixture, in *ApplyInput) { f.facts(func(h *liveHost) { h.MountID = "43" }) }, RefusalHostChanged},
		"rebooted": {func(f *applyFixture, in *ApplyInput) {
			f.facts(func(h *liveHost) { h.BootID = "11111111-89ab-cdef-0123-456789abcdef" })
		}, RefusalHostChanged},
		"file added after plan": {func(f *applyFixture, in *ApplyInput) {
			f.write(serviceinstall.TeardownConfigRoot+"/planted", []byte("x"), 0600, 0, 0)
		}, RefusalPlanChanged},
		"inode swapped after plan": {func(f *applyFixture, in *ApplyInput) {
			p := serviceinstall.TeardownConfigRoot + "/server-ca.pem"
			b, _ := os.ReadFile(f.host(p))
			os.Rename(f.host(p), f.host("/etc/other/moved"))
			f.write(p, b, 0600, 0, 0)
		}, RefusalPlanChanged},
		"foreign journal": {func(f *applyFixture, in *ApplyInput) {
			f.mkdir(fxData+"/"+JournalDirName, 0700, 0, 0)
			f.mkdir(fxData+"/"+JournalDirName+"/"+strings.Repeat("d", 64), 0700, 0, 0)
		}, RefusalForeignJournal},
		"planted anchor": {func(f *applyFixture, in *ApplyInput) {
			f.mkdir("/opt/"+AnchorPrefix+f.planSHA, 0700, 0, 0)
		}, RefusalPlanChanged},
		"journal root symlink": {func(f *applyFixture, in *ApplyInput) {
			os.Symlink("/etc/other", f.host(fxData+"/"+JournalDirName))
		}, RefusalForeignJournal},
	} {
		t.Run(name, func(t *testing.T) {
			f := newApplyFixture(t, applyOptions{forwarding: true})
			in := f.applyInput()
			c.mutate(f, &in)
			before := treeSnapshot(t, f.root)
			_, err := Apply(context.Background(), f.env, in)
			if refusal(err) != c.reason {
				t.Fatalf("got %v, want %s", err, c.reason)
			}
			if after := treeSnapshot(t, f.root); after != before || len(f.calls) != 0 {
				t.Fatal("a refused apply changed something", f.calls)
			}
		})
	}
}

func (f *applyFixture) facts(edit func(*liveHost)) { f.live(edit) }

// The CP interlock: no decision → cp_unbound; any use but the lab drill is
// refused when the record is decoded (Q4); a record for another host, plan
// or enrollment shape refuses the plan.
func TestApplyDecisionInterlock(t *testing.T) {
	f := newApplyFixture(t, applyOptions{})
	p, err := Build(context.Background(), f.env, Input{InstallPlan: f.ip, InstallPlanFileSHA256: strings.Repeat("a", 64)})
	if err != nil || p.CP.Binding != BindingUnbound {
		t.Fatal(p.CP, err)
	}
	b, _ := Encode(p)
	in := ApplyInput{Input: Input{InstallPlan: f.ip, InstallPlanFileSHA256: strings.Repeat("a", 64)}, PlanBytes: b, PlanSHA256: FileSHA256(b), Confirm: "td-host"}
	if _, err := Apply(context.Background(), f.env, in); refusal(err) != RefusalCPUnbound {
		t.Fatal(err)
	}
	t.Run("invalid_direct_decision", func(t *testing.T) {
		d := f.decision
		d.WorkloadTeardown = ""
		input := f.input(&d)
		input.DecisionSHA256 = FileSHA256(mustJSON(d))
		if _, err := Build(context.Background(), f.env, input); refusal(err) != RefusalInvalidDecision {
			t.Fatal("bound a decision without a workload attestation", err)
		}
	})
	for _, use := range []string{"production", "", "LAB_DRILL"} {
		d := f.decision
		d.Use = use
		raw, _ := json.Marshal(d)
		if _, err := DecodeDecision(raw); refusal(err) != RefusalDecisionProductionUse {
			t.Fatal(use, err)
		}
	}
	for name, edit := range map[string]func(*Decision){
		"host":    func(d *Decision) { d.Hostname = "td-other" },
		"machine": func(d *Decision) { d.MachineIDHash = strings.Repeat("e", 64) },
		"plan":    func(d *Decision) { d.InstallPlanDigest = strings.Repeat("e", 64) },
		"node":    func(d *Decision) { d.NodeID = "node-other" },
		"enrollment": func(d *Decision) {
			*d = Decision{Version: 1, Kind: DecisionKind, Use: UseLabDrill, Hostname: "td-host", MachineIDHash: fxMachine, InstallPlanDigest: f.ip.Digest, Enrollment: EnrollmentNeverEnrolled, TicketID: "t", ReservedNodeID: "n", TicketCancellation: TicketCancelledWithdrawn, Reason: "r", DecidedBy: "o", Reference: "x"}
		},
	} {
		d := f.decision
		edit(&d)
		if _, err := Build(context.Background(), f.env, Input{InstallPlan: f.ip, Decision: &d, DecisionSHA256: strings.Repeat("f", 64)}); refusal(err) != RefusalDecisionMismatch {
			t.Fatal(name, err)
		}
	}
	for name, raw := range map[string]string{
		"unknown field": `{"version":1,"kind":"shapebox-node-teardown-decision","use":"lab_drill","extra":1}`,
		"trailing":      string(mustJSON(f.decision)) + "{}",
		"no reason":     strings.Replace(string(mustJSON(f.decision)), `"reason":"lab drill of a deliberately failed install"`, `"reason":""`, 1),
		"bad workload":  strings.Replace(string(mustJSON(f.decision)), WorkloadTeardownCompleted, "skipped", 1),
		"mixed shapes":  strings.Replace(string(mustJSON(f.decision)), `"workload_teardown"`, `"ticket_id":"t","workload_teardown"`, 1),
	} {
		if _, err := DecodeDecision([]byte(raw)); refusal(err) != RefusalInvalidDecision {
			t.Fatal(name, err)
		}
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

// --check runs every check under the lock and writes nothing.
func TestApplyCheckWritesNothing(t *testing.T) {
	f := newApplyFixture(t, applyOptions{forwarding: true})
	in := f.applyInput()
	in.Check = true
	before := treeSnapshot(t, f.root)
	r, err := Apply(context.Background(), f.env, in)
	if err != nil || r.Status != StatusChecked || f.locks != 1 {
		t.Fatal(r, err, f.locks)
	}
	if treeSnapshot(t, f.root) != before || len(f.calls) != 0 || f.rollbacks != 0 {
		t.Fatal("--check changed something")
	}
}

// faultPoints runs one clean apply and lists every crash point it passes.
func faultPoints(t *testing.T, o applyOptions) []string {
	f := newApplyFixture(t, o)
	var points []string
	f.env.Fault = func(p string) error { points = append(points, p); return nil }
	if _, err := f.apply(); err != nil {
		t.Fatal(err)
	}
	return points
}

var errCrash = errors.New("simulated crash")

// A crash at every point (before and after each journal record, each act,
// each anchor commit and the receipt), then a re-run, reaches the receipt
// with the same result as an uninterrupted apply.
func TestApplyCrashAtEveryStepResumes(t *testing.T) {
	for _, o := range []applyOptions{{forwarding: true}, {intentOnly: true}} {
		points := faultPoints(t, o)
		if len(points) < 10 && !o.intentOnly {
			t.Fatal("too few crash points", points)
		}
		for _, point := range points {
			t.Run(point, func(t *testing.T) {
				f := newApplyFixture(t, o)
				before := outsideSnapshot(t, f.root, f.planned())
				f.env.Fault = func(p string) error {
					if p == point {
						return errCrash
					}
					return nil
				}
				if _, err := f.apply(); !errors.Is(err, errCrash) {
					t.Fatal("crash not reached", err)
				}
				f.env.Fault = nil
				r, err := f.apply()
				if err != nil || r.Status != StatusApplied {
					t.Fatal("resume", r.Status, err)
				}
				f.assertApplied(r, before)
				if o.forwarding && f.rollbacks != 1 {
					t.Fatal("forwarding rolled back", f.rollbacks, "times")
				}
			})
		}
	}
}

// A second crash during the resume also resumes.
func TestApplyDoubleCrashResumes(t *testing.T) {
	points := faultPoints(t, applyOptions{forwarding: true})
	f := newApplyFixture(t, applyOptions{forwarding: true})
	before := outsideSnapshot(t, f.root, f.planned())
	for _, point := range []string{points[len(points)/3], points[2*len(points)/3]} {
		f.env.Fault = func(p string) error {
			if p == point {
				return errCrash
			}
			return nil
		}
		if _, err := f.apply(); !errors.Is(err, errCrash) {
			t.Fatal(point, err)
		}
	}
	f.env.Fault = nil
	r, err := f.apply()
	if err != nil {
		t.Fatal(err)
	}
	f.assertApplied(r, before)
}

func TestApplyUnitDirectoryLock(t *testing.T) {
	f := newApplyFixture(t, applyOptions{})
	probe, err := os.Open(f.host(serviceinstall.TeardownUnitDir))
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	flock := func(mode int) {
		t.Helper()
		if err := unix.Flock(int(probe.Fd()), mode|unix.LOCK_NB); err != nil {
			t.Fatal(err)
		}
	}
	busy := func() {
		t.Helper()
		before, calls := treeSnapshot(t, f.root), len(f.calls)
		_, err := f.apply()
		var r *Refusal
		if !errors.As(err, &r) || r.Reason != RefusalInstallerLockBusy || r.Path != serviceinstall.TeardownUnitDir {
			t.Fatalf("expected unit lock refusal, got %v", err)
		}
		if treeSnapshot(t, f.root) != before || len(f.calls) != calls {
			t.Fatal("busy apply changed the installation")
		}
	}
	flock(unix.LOCK_EX)
	busy()
	in := f.applyInput()
	in.Check = true
	if r, err := Apply(context.Background(), f.env, in); err != nil || r.Status != StatusChecked {
		t.Fatal(r.Status, err)
	}
	flock(unix.LOCK_UN)
	// Interrupt after journal commit and verify the writer still owns
	// the directory even at the last fault point before the receipt.
	f.env.Fault = func(point string) error {
		if point == "receipt:before" {
			if err := unix.Flock(int(probe.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != unix.EWOULDBLOCK {
				t.Fatalf("expected exclusive unit lock, got %v", err)
			}
			return errCrash
		}
		return nil
	}
	if _, err := f.apply(); !errors.Is(err, errCrash) {
		t.Fatal(err)
	}
	f.env.Fault = nil
	flock(unix.LOCK_EX)
	busy()
	flock(unix.LOCK_UN)
	if r, err := f.apply(); err != nil || r.Status != StatusApplied {
		t.Fatal(r.Status, err)
	}
	flock(unix.LOCK_EX)
	if r, err := f.apply(); err != nil || r.Status != StatusAlreadyApplied {
		t.Fatal(r.Status, err)
	}
}

func TestApplyConfigurationDirectoryLock(t *testing.T) {
	f := newApplyFixture(t, applyOptions{forwarding: true})
	open := func(path string) *os.File {
		t.Helper()
		probe, err := os.Open(f.host(path))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { probe.Close() })
		return probe
	}
	config := open(serviceinstall.TeardownConfigRoot)
	units := open(serviceinstall.TeardownUnitDir)
	lock := func(probe *os.File, mode int) {
		t.Helper()
		if err := unix.Flock(int(probe.Fd()), mode|unix.LOCK_NB); err != nil {
			t.Fatal(probe.Name(), err)
		}
	}
	held := func() {
		t.Helper()
		for _, probe := range []*os.File{units, config} {
			if err := unix.Flock(int(probe.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != unix.EWOULDBLOCK {
				t.Fatal("expected exclusive lock", probe.Name(), err)
			}
		}
	}
	busy := func(path string) {
		t.Helper()
		before, calls, locks := treeSnapshot(t, f.root), len(f.calls), f.locks
		_, err := f.apply()
		var r *Refusal
		if !errors.As(err, &r) || r.Reason != RefusalInstallerLockBusy || r.Path != path || f.locks != locks+1 {
			t.Fatal("expected lock refusal after DATA", path, err)
		}
		if treeSnapshot(t, f.root) != before || len(f.calls) != calls || f.rollbacks != 0 {
			t.Fatal("busy apply changed the installation")
		}
	}
	check := func() {
		t.Helper()
		before, calls := treeSnapshot(t, f.root), len(f.calls)
		in := f.applyInput()
		in.Check = true
		if r, err := Apply(context.Background(), f.env, in); err != nil || r.Status != StatusChecked {
			t.Fatal("read-only check", r.Status, err)
		}
		if treeSnapshot(t, f.root) != before || len(f.calls) != calls {
			t.Fatal("check changed the installation")
		}
	}

	// Competing writers must encounter DATA, units, then configuration.
	lock(config, unix.LOCK_EX)
	lock(units, unix.LOCK_EX)
	busy(serviceinstall.TeardownUnitDir)
	lock(units, unix.LOCK_UN)
	busy(serviceinstall.TeardownConfigRoot)
	check()
	lock(config, unix.LOCK_UN)
	// Interrupt after committing the journal while configuration is live.
	f.env.Fault = func(point string) error {
		if strings.HasSuffix(point, ":after-intent") {
			held()
			return errCrash
		}
		return nil
	}
	if _, err := f.apply(); !errors.Is(err, errCrash) {
		t.Fatal("expected interrupted teardown", err)
	}
	f.env.Fault = nil
	lock(config, unix.LOCK_SH)
	busy(serviceinstall.TeardownConfigRoot)
	check()
	lock(config, unix.LOCK_UN)

	// The original directory moves into the archive. Keep probing that
	// same inode through the receipt's durability barrier on resume.
	var receiptDir string
	synced := false
	previous := fsync
	defer func() { fsync = previous }()
	fsync = func(fd int) error {
		path, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
		if err != nil {
			return err
		}
		if filepath.Base(path) == "receipt.json" {
			held()
			receiptDir = filepath.Dir(path)
		} else if path == receiptDir {
			held()
			synced = true
		}
		return previous(fd)
	}
	r, err := f.apply()
	if err != nil || r.Status != StatusApplied || !synced || f.rollbacks != 1 {
		t.Fatal("resume", r.Status, synced, f.rollbacks, err)
	}
	lock(config, unix.LOCK_EX)
	before, calls := treeSnapshot(t, f.root), len(f.calls)
	if again, err := f.apply(); err != nil || again.Status != StatusAlreadyApplied || again.Receipt.Digest != r.Receipt.Digest {
		t.Fatal("completed replay", again.Status, err)
	}
	if treeSnapshot(t, f.root) != before || len(f.calls) != calls {
		t.Fatal("completed replay changed the installation")
	}
}

// A re-run after the receipt changes nothing and reports already_applied.
func TestApplyIdempotentRerun(t *testing.T) {
	f := newApplyFixture(t, applyOptions{forwarding: true})
	r, err := f.apply()
	if err != nil {
		t.Fatal(err)
	}
	before, calls := treeSnapshot(t, f.root), len(f.calls)
	again, err := f.apply()
	if err != nil || again.Status != StatusAlreadyApplied || again.Receipt.Digest != r.Receipt.Digest {
		t.Fatal(again.Status, err)
	}
	if treeSnapshot(t, f.root) != before || len(f.calls) != calls {
		t.Fatal("rerun changed something")
	}
}

// A populated helper cgroup stops the apply after the unit stops, before any
// rollback or archive; once it drains the re-run completes.
func TestApplyHelperCgroupPopulated(t *testing.T) {
	f := newApplyFixture(t, applyOptions{forwarding: true})
	f.mkdir("/sys/cgroup/helper", 0755, 0, 0)
	f.write("/sys/cgroup/helper/cgroup.events", []byte("populated 1\nfrozen 0\n"), 0644, 0, 0)
	f.replan()
	f.extraSkip = []string{"/sys/cgroup/helper"}
	before := outsideSnapshot(t, f.root, append(f.planned(), f.extraSkip...))
	_, err := f.apply()
	if refusal(err) != RefusalHelperNotStopped || f.rollbacks != 0 {
		t.Fatal(err, f.rollbacks)
	}
	if _, err := os.Lstat(f.host(serviceinstall.TeardownConfigRoot)); err != nil {
		t.Fatal("archived before the helper drained")
	}
	if _, err := f.apply(); refusal(err) != RefusalHelperNotStopped {
		t.Fatal("rerun with a populated cgroup", err)
	}
	f.write("/sys/cgroup/helper/cgroup.events.new", []byte("populated 0\nfrozen 0\n"), 0644, 0, 0)
	os.Rename(f.host("/sys/cgroup/helper/cgroup.events.new"), f.host("/sys/cgroup/helper/cgroup.events"))
	r, err := f.apply()
	if err != nil {
		t.Fatal(err)
	}
	f.assertApplied(r, before)
}

// A unit that does not stop (systemd keeps a main PID) stops the apply.
func TestApplyUnitDoesNotStop(t *testing.T) {
	f := newApplyFixture(t, applyOptions{})
	f.env.Systemctl = func(_ context.Context, action string, units ...string) error {
		f.calls = append(f.calls, action)
		return nil
	}
	if _, err := f.apply(); refusal(err) != RefusalUnitNotStopped {
		t.Fatal(err)
	}
	if _, err := os.Lstat(f.host(serviceinstall.TeardownConfigRoot)); err != nil {
		t.Fatal("archived with a running unit")
	}
}

// Hostile changes after the journal is committed: each is refused with
// teardown_recovery_required (or a typed reason) and nothing more moves.
func TestApplyHostileResume(t *testing.T) {
	for name, c := range map[string]struct {
		plant  func(*applyFixture)
		reason string
	}{
		"swapped inode": {func(f *applyFixture) {
			p := serviceinstall.TeardownConfigRoot + "/server-ca.pem"
			b, _ := os.ReadFile(f.host(p))
			os.Rename(f.host(p), f.host("/etc/other/moved"))
			f.write(p, b, 0600, 0, 0)
		}, RefusalRecoveryRequired},
		"changed bytes": {func(f *applyFixture) {
			os.WriteFile(f.host(serviceinstall.TeardownConfigRoot+"/server-ca.pem"), []byte("evil\n"), 0600)
		}, RefusalRecoveryRequired},
		"planted child": {func(f *applyFixture) {
			f.write(serviceinstall.TeardownConfigRoot+"/planted", []byte("x"), 0600, 0, 0)
		}, RefusalRecoveryRequired},
		"secret swapped for symlink": {func(f *applyFixture) {
			p := f.host(serviceinstall.TeardownConfigRoot + "/ticket")
			os.Rename(p, f.host("/etc/other/ticket"))
			os.Symlink("/etc/other/keep", p)
		}, RefusalRecoveryRequired},
		"planted creating anchor": {func(f *applyFixture) {
			f.mkdir("/etc/"+AnchorPrefix+f.planSHA+".creating", 0700, 0, 0)
			f.write("/etc/"+AnchorPrefix+f.planSHA+".creating/evil", []byte("x"), 0600, 0, 0)
		}, RefusalForeignJournal},
		"anchor symlink": {func(f *applyFixture) {
			os.Symlink("/etc/other", f.host("/etc/"+AnchorPrefix+f.planSHA))
		}, RefusalForeignJournal},
		"anchor foreign owner record": {func(f *applyFixture) {
			f.mkdir("/etc/"+AnchorPrefix+f.planSHA, 0700, 0, 0)
			f.write("/etc/"+AnchorPrefix+f.planSHA+"/"+AnchorOwnerName, []byte(`{"version":1}`+"\n"), 0600, 0, 0)
		}, RefusalForeignJournal},
		"anchor world-readable": {func(f *applyFixture) {
			f.mkdir("/etc/"+AnchorPrefix+f.planSHA, 0755, 0, 0)
		}, RefusalForeignJournal},
		"symlinked ancestor": {func(f *applyFixture) {
			os.Rename(f.host("/opt"), f.host("/opt-real"))
			os.Symlink("/opt-real", f.host("/opt"))
		}, RefusalRecoveryRequired},
		"mount inside": {func(f *applyFixture) {
			f.mounts = []string{fxData + "/service-agent/inbox"}
		}, RefusalMountInside},
		"planted step record": {func(f *applyFixture) {
			f.write(fxData+"/"+JournalDirName+"/"+f.planSHA+"/steps/999-archive.result.json", []byte("{}"), 0600, 0, 0)
		}, RefusalRecoveryRequired},
		"unit restarted": {func(f *applyFixture) {
			f.units[serviceinstall.NodeUnitName] = withActive(f.units[serviceinstall.NodeUnitName], "active", 77)
		}, RefusalRecoveryRequired},
	} {
		t.Run(name, func(t *testing.T) {
			f := newApplyFixture(t, applyOptions{})
			// Crash right after the first step's result, then plant.
			first := "step:001:after-result"
			f.env.Fault = func(p string) error {
				if p == first {
					return errCrash
				}
				return nil
			}
			if _, err := f.apply(); !errors.Is(err, errCrash) {
				t.Fatal(err)
			}
			f.env.Fault = nil
			c.plant(f)
			before := treeSnapshot(t, f.root)
			if _, err := f.apply(); refusal(err) != c.reason {
				t.Fatalf("got %v, want %s", err, c.reason)
			}
			if treeSnapshot(t, f.root) != before {
				t.Fatal("a refused resume archived something")
			}
		})
	}
}

// Verify is read-only and catches an archive that was undone or changed.
func TestVerifyDetectsTampering(t *testing.T) {
	for name, tamper := range map[string]func(*applyFixture, Receipt){
		"moved back": func(f *applyFixture, r Receipt) {
			x := r.Archived[0]
			os.Rename(f.host(x.To), f.host(x.From))
		},
		"replaced": func(f *applyFixture, r Receipt) {
			x := r.Archived[len(r.Archived)-1]
			os.Rename(f.host(x.To), f.host("/etc/other/gone"))
			os.Mkdir(f.host(x.To), 0700)
		},
		"recreated": func(f *applyFixture, r Receipt) {
			f.mkdir(serviceinstall.TeardownConfigRoot, 0700, 0, 0)
		},
		"unit back": func(f *applyFixture, r Receipt) {
			f.units[serviceinstall.HelperUnitName] = serviceinstall.ServiceState{LoadState: "loaded", ActiveState: "active", MainPID: 9}
		},
		"anchor owner": func(f *applyFixture, r Receipt) {
			os.WriteFile(f.host(r.Anchors[0].Path+"/"+AnchorOwnerName), []byte("{}\n"), 0600)
		},
		"runtime dir": func(f *applyFixture, r Receipt) { f.mkdir(serviceinstall.TeardownRuntimeDir, 0750, 0, 0) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newApplyFixture(t, applyOptions{})
			res, err := f.apply()
			if err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(f.host(res.ReceiptPath))
			tamper(f, *res.Receipt)
			before := treeSnapshot(t, f.root)
			rep, err := Verify(context.Background(), f.env, b)
			if err == nil || rep.Status != "failed" || len(rep.Problems) == 0 {
				t.Fatal(rep, err)
			}
			if treeSnapshot(t, f.root) != before {
				t.Fatal("verify wrote")
			}
		})
	}
	f := newApplyFixture(t, applyOptions{})
	res, _ := f.apply()
	b, _ := os.ReadFile(f.host(res.ReceiptPath))
	b[len(b)-3] ^= 1
	if _, err := Verify(context.Background(), f.env, b); refusal(err) != RefusalInvalidReceipt {
		t.Fatal(err)
	}
}

// The receipt lists steps in plan order with one outcome each.
func TestReceiptSteps(t *testing.T) {
	f := newApplyFixture(t, applyOptions{forwarding: true})
	r, err := f.apply()
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Receipt.Steps) != len(f.plan.Actions) {
		t.Fatal("steps", len(r.Receipt.Steps), len(f.plan.Actions))
	}
	steps := make([]int, 0, len(r.Receipt.Steps))
	for _, s := range r.Receipt.Steps {
		if s.Outcome == "" {
			t.Fatal("step without outcome", s)
		}
		steps = append(steps, s.Step)
	}
	if !sort.IntsAreSorted(steps) {
		t.Fatal("steps out of order")
	}
	names, _ := os.ReadDir(f.host(fxData + "/" + JournalDirName + "/" + f.planSHA + "/steps"))
	if len(names) != 2*len(f.plan.Actions) {
		t.Fatal("step records", len(names))
	}
}

// Every journal record, anchor owner record and the receipt is fsynced, and
// so is every directory that gained or lost an entry (journal, steps, each
// anchor and each archived object's old parent).
func TestApplyFsyncs(t *testing.T) {
	f := newApplyFixture(t, applyOptions{forwarding: true})
	synced := map[string]bool{}
	fsync = func(fd int) error {
		if p, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd)); err == nil {
			// Records written inside a .creating directory count for the
			// committed name.
			synced[strings.ReplaceAll("/"+strings.TrimPrefix(strings.TrimPrefix(p, f.root), "/"), ".creating", "")] = true
		}
		return syscall.Fsync(fd)
	}
	defer func() { fsync = syscall.Fsync }()
	r, err := f.apply()
	if err != nil {
		t.Fatal(err)
	}
	journal := fxData + "/" + JournalDirName + "/" + f.planSHA
	want := []string{fxData, fxData + "/" + JournalDirName, journal, journal + "/plan.json", journal + "/steps", journal + "/receipt.json"}
	for _, a := range f.plan.Actions {
		want = append(want, journal+"/steps/"+stepName(a, "intent"), journal+"/steps/"+stepName(a, "result"))
	}
	for _, anc := range r.Receipt.Anchors {
		want = append(want, anc.Path, anc.Path+"/"+AnchorOwnerName, anc.Root)
	}
	for _, x := range r.Receipt.Archived {
		want = append(want, filepath.Dir(x.From))
	}
	for _, w := range want {
		if !synced[w] {
			t.Error("not fsynced:", w)
		}
	}
}

// The archive rename never replaces: a name planted in the anchor between
// the checks and the rename makes the step fail, and the planted object
// survives.
func TestApplyRenameNoReplace(t *testing.T) {
	f := newApplyFixture(t, applyOptions{})
	var step Action
	for _, a := range f.plan.Actions {
		if a.Kind == ActionArchive && a.Object == serviceinstall.TeardownUnitDir+"/"+serviceinstall.NodeUnitName {
			step = a
		}
	}
	planted := ""
	f.env.Fault = func(p string) error {
		if p == "archive:"+stepName(step, "intent")[:3]+":before-rename" {
			a := &applier{sha: f.planSHA, layout: serviceinstall.TeardownLayoutOf(f.ip)}
			planted = a.target(step)
			// A plain file: rename(2) without RENAME_NOREPLACE would
			// silently replace it.
			f.write(planted, []byte("keep"), 0600, 0, 0)
		}
		return nil
	}
	if _, err := f.apply(); err == nil {
		t.Fatal("rename replaced a planted target")
	}
	if planted == "" {
		t.Fatal("fault point not reached")
	}
	if b, err := os.ReadFile(f.host(planted)); err != nil || string(b) != "keep" {
		t.Fatal("planted target replaced", err)
	}
	if _, err := os.Lstat(f.host(step.Object)); err != nil {
		t.Fatal("object moved despite the refusal")
	}
}
