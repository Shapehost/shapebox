//go:build linux

package nodeteardown

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

// Review tests for #760 (CKP-02 T3).

// withMountSeam makes every object named base report another mount ID than
// its archive root, as a bind or tmpfs mount at that path would.
func withMountSeam(t *testing.T, base string) {
	t.Helper()
	real := mountIDAt
	mountIDAt = func(fd int, name string) (uint64, error) {
		id, err := real(fd, name)
		if name == base {
			id += 1 << 40
		}
		return id, err
	}
	t.Cleanup(func() { mountIDAt = real })
}

// An archived object on another mount than its archive root is refused
// before anything changes: on a fresh run (and --check) before the journal,
// on a resume before any further step acts.
func TestApplyCrossFilesystemRefusedBeforeChange(t *testing.T) {
	base := filepath.Base(serviceinstall.TeardownReleaseRoot)
	t.Run("fresh", func(t *testing.T) {
		for _, check := range []bool{true, false} {
			f := newApplyFixture(t, applyOptions{forwarding: true})
			withMountSeam(t, base)
			in := f.applyInput()
			in.Check = check
			before := treeSnapshot(t, f.root)
			if _, err := Apply(context.Background(), f.env, in); refusal(err) != RefusalCrossFilesystem {
				t.Fatalf("check=%v: got %v, want %s", check, err, RefusalCrossFilesystem)
			}
			if treeSnapshot(t, f.root) != before || len(f.calls) != 0 || f.rollbacks != 0 {
				t.Fatal("a cross-filesystem refusal changed something", f.calls)
			}
		}
	})
	t.Run("resume", func(t *testing.T) {
		f := newApplyFixture(t, applyOptions{})
		f.env.Fault = func(p string) error {
			if p == "step:001:after-result" {
				return errCrash
			}
			return nil
		}
		if _, err := f.apply(); !errors.Is(err, errCrash) {
			t.Fatal(err)
		}
		f.env.Fault = nil
		withMountSeam(t, base)
		before, calls := treeSnapshot(t, f.root), len(f.calls)
		if _, err := f.apply(); refusal(err) != RefusalCrossFilesystem {
			t.Fatalf("got %v, want %s", err, RefusalCrossFilesystem)
		}
		if treeSnapshot(t, f.root) != before || len(f.calls) != calls {
			t.Fatal("a refused resume acted")
		}
	})
}

// The mechanism on real filesystems: statx reports a mount ID, it differs
// between two filesystems of the test container, and renameat2 with
// RENAME_NOREPLACE across them fails with EXDEV and leaves the source.
func TestMountIDAcrossRealFilesystems(t *testing.T) {
	dir := t.TempDir()
	a, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(a)
	idA, err := statxMountID(a, "")
	if err != nil {
		t.Fatal("statx mount id:", err)
	}
	var other string
	for _, c := range []string{"/dev/shm", "/proc", "/sys"} {
		fd, err := unix.Open(c, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		id, err := statxMountID(fd, "")
		unix.Close(fd)
		if err == nil && id != idA {
			other = c
			break
		}
	}
	if other == "" {
		t.Skip("no second filesystem visible")
	}
	t.Logf("mount IDs differ: %s and %s", dir, other)
	if other != "/dev/shm" {
		return // read-only pseudo filesystem: mount IDs differ; no rename attempted
	}
	shm, err := os.MkdirTemp("/dev/shm", "rv760-")
	if err != nil {
		t.Skip("/dev/shm not writable")
	}
	defer os.RemoveAll(shm)
	if err := os.WriteFile(filepath.Join(dir, "obj"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	b, err := unix.Open(shm, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(b)
	if err := unix.Renameat2(a, "obj", b, "obj", unix.RENAME_NOREPLACE); !errors.Is(err, unix.EXDEV) {
		t.Fatal("cross-filesystem renameat2:", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "obj")); err != nil {
		t.Fatal("source lost", err)
	}
	t.Log("renameat2 RENAME_NOREPLACE across filesystems: EXDEV, source kept")
}

// The ticket and the publication credentials are never opened, by the
// planner or by apply: with a write lease held on each, any open(2) with
// O_NONBLOCK fails with EWOULDBLOCK (and would start a lease break), so a
// full apply succeeds only if both are only fstatat'd.
func TestApplySecretsNeverOpened(t *testing.T) {
	f := newApplyFixture(t, applyOptions{forwarding: true})
	var held []int
	defer func() {
		for _, fd := range held {
			unix.FcntlInt(uintptr(fd), unix.F_SETLEASE, unix.F_UNLCK)
			unix.Close(fd)
		}
	}()
	for _, file := range serviceinstall.TeardownLayoutOf(f.ip).Files {
		if !file.Secret {
			continue
		}
		fd, err := unix.Open(f.host(file.Path), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
			unix.Close(fd)
			t.Skip("file leases unavailable:", err)
		}
		held = append(held, fd)
	}
	if len(held) == 0 {
		t.Fatal("fixture has no secret file")
	}
	r, err := f.apply()
	if err != nil || r.Status != StatusApplied {
		t.Fatal("apply with leased secrets:", r.Status, err)
	}
	for _, fd := range held {
		if l, err := unix.FcntlInt(uintptr(fd), unix.F_GETLEASE, 0); err != nil || l != unix.F_WRLCK {
			t.Fatal("a secret was opened (lease broken):", l, err)
		}
	}
	b, err := os.ReadFile(f.host(r.ReceiptPath))
	if err != nil {
		t.Fatal(err)
	}
	if rep, err := Verify(context.Background(), f.env, b); err != nil || rep.Status != StatusVerified {
		t.Fatal("verify", rep, err)
	}
	for _, fd := range held {
		if l, _ := unix.FcntlInt(uintptr(fd), unix.F_GETLEASE, 0); l != unix.F_WRLCK {
			t.Fatal("verify opened a secret")
		}
	}
}

// Q4 at the binding: a Decision that did not come through DecodeDecision
// is still refused unless it is for the lab drill.
func TestBindDecisionRefusesNonLabUse(t *testing.T) {
	f := newApplyFixture(t, applyOptions{})
	for _, use := range []string{"production", "", "LAB_DRILL", "lab_drill "} {
		d := f.decision
		d.Use = use
		_, err := Build(context.Background(), f.env, Input{InstallPlan: f.ip, InstallPlanFileSHA256: strings.Repeat("a", 64), Decision: &d, DecisionSHA256: strings.Repeat("f", 64)})
		if refusal(err) != RefusalDecisionProductionUse {
			t.Fatal(strconv.Quote(use), err)
		}
	}
}

// A plan of the T1/T2 read-only scope (or any other scope string) is not a
// T3 plan: Decode refuses it, and Apply refuses it as invalid before any
// change, even with a correct digest and SHA-256.
func TestApplyRefusesOtherScopePlan(t *testing.T) {
	f := newApplyFixture(t, applyOptions{})
	for _, scope := range []string{"read_only_plan_t1_t2", "drained_archive_t3", ""} {
		p := f.plan
		p.Scope = scope
		p.Digest = p.digest()
		b, err := Encode(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(b); err == nil {
			t.Fatal("decoded scope", scope)
		}
		in := f.applyInput()
		in.PlanBytes, in.PlanSHA256 = b, FileSHA256(b)
		before := treeSnapshot(t, f.root)
		if _, err := Apply(context.Background(), f.env, in); refusal(err) != RefusalInvalidPlan {
			t.Fatal(scope, err)
		}
		if treeSnapshot(t, f.root) != before || len(f.calls) != 0 {
			t.Fatal("changed")
		}
	}
}

// A plan edited to claim lab use or cp_unverified without a lab decision
// record cannot be applied: the digest covers the CP block, and a re-digested
// plan differs from the one re-derived from the inputs.
func TestApplyRefusesForgedLabBinding(t *testing.T) {
	f := newApplyFixture(t, applyOptions{})
	p, err := Build(context.Background(), f.env, Input{InstallPlan: f.ip, InstallPlanFileSHA256: strings.Repeat("a", 64)})
	if err != nil {
		t.Fatal(err)
	}
	p.CP.Binding, p.CP.DecisionSHA256, p.CP.Verification, p.CP.Use = BindingDecisionRecord, strings.Repeat("9", 64), VerificationCPUnverified, UseLabDrill
	p.Digest = p.digest()
	b, err := Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	in := ApplyInput{Input: Input{InstallPlan: f.ip, InstallPlanFileSHA256: strings.Repeat("a", 64), DecisionSHA256: strings.Repeat("9", 64)}, PlanBytes: b, PlanSHA256: FileSHA256(b), Confirm: "td-host"}
	before := treeSnapshot(t, f.root)
	if _, err := Apply(context.Background(), f.env, in); refusal(err) != RefusalPlanChanged {
		t.Fatal(err)
	}
	if treeSnapshot(t, f.root) != before || len(f.calls) != 0 {
		t.Fatal("changed")
	}
	// A re-digested plan that names another use or verification is refused
	// as production use before the lock is taken.
	for _, edit := range []func(*CP){
		func(cp *CP) { cp.Use = "production" },
		func(cp *CP) { cp.Verification = "cp_verified" },
	} {
		q := f.plan
		edit(&q.CP)
		q.Digest = q.digest()
		b, err := Encode(q)
		if err != nil {
			t.Fatal(err)
		}
		in := f.applyInput()
		in.PlanBytes, in.PlanSHA256 = b, FileSHA256(b)
		f.locks = 0
		if _, err := Apply(context.Background(), f.env, in); refusal(err) != RefusalDecisionProductionUse || f.locks != 0 {
			t.Fatal(q.CP, err, f.locks)
		}
	}
}

// Anchor paths planted before the first archive: a regular file, a FIFO or
// a symlink at the anchor or its .creating name, and a directory owned by
// another user, are refused, and the planted object survives untouched.
// For an empty .creating, "readable" and "other gid" are refused only by
// the anchor's own mode and group check (no ancestor rule applies).
func TestApplyPlantedAnchorKinds(t *testing.T) {
	for name, plant := range map[string]func(f *applyFixture, path string){
		"file":       func(f *applyFixture, p string) { f.write(p, []byte("x"), 0600, 0, 0) },
		"fifo":       func(f *applyFixture, p string) { unix.Mkfifo(f.host(p), 0600) },
		"symlink":    func(f *applyFixture, p string) { os.Symlink("/etc/other", f.host(p)) },
		"other uid":  func(f *applyFixture, p string) { f.mkdir(p, 0700, int(serviceinstall.UID), 0) },
		"group dir":  func(f *applyFixture, p string) { f.mkdir(p, 0770, 0, 0) },
		"readable":   func(f *applyFixture, p string) { f.mkdir(p, 0755, 0, 0) },
		"other gid":  func(f *applyFixture, p string) { f.mkdir(p, 0700, 0, int(serviceinstall.GID)) },
		"nonempty c": func(f *applyFixture, p string) { f.mkdir(p, 0700, 0, 0); f.mkdir(p+"/x", 0700, 0, 0) },
	} {
		for _, suffix := range []string{"", ".creating"} {
			t.Run(name+suffix, func(t *testing.T) {
				f := newApplyFixture(t, applyOptions{})
				f.env.Fault = func(p string) error {
					if p == "step:001:after-result" {
						return errCrash
					}
					return nil
				}
				if _, err := f.apply(); !errors.Is(err, errCrash) {
					t.Fatal(err)
				}
				f.env.Fault = nil
				path := "/var/lib/" + AnchorPrefix + f.planSHA + suffix
				plant(f, path)
				before := treeSnapshot(t, f.root)
				if _, err := f.apply(); refusal(err) != RefusalForeignJournal {
					t.Fatalf("got %v, want %s", err, RefusalForeignJournal)
				}
				if treeSnapshot(t, f.root) != before {
					t.Fatal("a refused resume changed something")
				}
			})
		}
	}
}

// A forwarding rollback found done on a resume without this run's intent
// was done by someone else: it is refused (forwarding_outside_teardown),
// never re-run, and nothing is archived.
func TestApplyForwardingRolledBackOutside(t *testing.T) {
	f := newApplyFixture(t, applyOptions{forwarding: true})
	var verify Action
	for _, a := range f.plan.Actions {
		if a.Kind == ActionVerifyStopped {
			verify = a
		}
	}
	point := "step:" + stepName(verify, "result")[:3] + ":after-result"
	f.env.Fault = func(p string) error {
		if p == point {
			return errCrash
		}
		return nil
	}
	if _, err := f.apply(); !errors.Is(err, errCrash) {
		t.Fatal(point, err)
	}
	f.env.Fault = nil
	dir := fxData + "/service-network/" + fxBoot
	f.write(dir+"/rollback.json", []byte("{}"), 0600, 0, 0)
	f.write(dir+"/rolled-back.json", []byte("{}"), 0600, 0, 0)
	before := treeSnapshot(t, f.root)
	if _, err := f.apply(); refusal(err) != RefusalForwardingOutside || f.rollbacks != 0 {
		t.Fatal(err, f.rollbacks)
	}
	if treeSnapshot(t, f.root) != before {
		t.Fatal("a refused resume changed something")
	}
}
