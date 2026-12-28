package hostruntime

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

// This test moves its own PID and enables controllers below the helper unit.
// Run only as the MainPID of a new transient unit in an empty, offline test VM.
// Never prepare a delegation on a host with an installed helper.
func TestSEC82RunWithPolicyDelegatedJournal(t *testing.T) {
	mode := os.Getenv("SHAPEBOX_TEST_POLICY_DELEGATED")
	if mode == "" {
		t.Skip("requires a disposable systemd VM dedicated to SEC-82")
	}
	inputs := os.Getenv("SHAPEBOX_TEST_POLICY_ARTIFACTS")
	if mode != "disposable-systemd" || inputs == "" || os.Geteuid() != 0 {
		t.Fatal("expected explicit disposable root fixture and protected release inputs")
	}
	product, err := os.ReadFile("/sys/class/dmi/id/product_name")
	if err != nil || strings.TrimSpace(string(product)) != "shapebox-sec82-disposable" {
		t.Fatal("not the disposable SEC-82 guest")
	}
	interfaces, err := os.ReadDir("/sys/class/net")
	if err != nil || len(interfaces) != 1 || interfaces[0].Name() != "lo" {
		t.Fatal("expected a guest without network devices")
	}
	for _, path := range []string{
		"/etc/shapebox-services", "/opt/shapebox-services", "/var/lib/shapebox-node", "/etc/shapebox-input",
		"/etc/systemd/system/shapebox-node.service", "/etc/systemd/system/shapebox-helper.service",
		"/usr/lib/systemd/system/shapebox-helper.service",
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("refusing an existing or unreadable installation path", path)
		}
	}
	ctx := t.Context()
	show := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "shapebox-helper.service", "--property=Transient", "--value")
	show.Env = []string{"LANG=C", "SYSTEMD_PAGER=cat"}
	if transient, err := show.Output(); err != nil || strings.TrimSpace(string(transient)) != "yes" {
		t.Fatal("requires a transient helper unit")
	}
	if err := noChildGroups(DelegatedCgroupRoot); err != nil {
		t.Fatal("requires a fresh delegation", err)
	}

	p := sec82PolicyProfile(t, inputs)
	layout := hostpathtest.NewLayout(t)
	defer layout.Close()
	p.Workspace = layout.Root
	p.CgroupRoot = DelegatedCgroupRoot
	if err := PrepareDelegatedCgroups(ctx, p); err != nil {
		t.Fatal("prepare test delegation", err)
	}
	// Keep the operation durably fenced throughout. Even a missed link
	// refusal must never turn this test into a workload launch.
	fence, err := Fence(ctx, p, testID)
	if err != nil || !fence.Valid() {
		t.Fatal("fence fixture operation", err)
	}
	calls := 0
	observe := func(_ context.Context, helper string) (string, error) {
		calls++
		if !digestPattern.MatchString(helper) {
			t.Fatal("policy observer received an invalid helper digest")
		}
		return sec16Hash, nil
	}
	observation, err := ObserveGenerationWithPolicy(ctx, p, observe)
	g := observation.Generation
	if err != nil || calls != 1 || !g.ValidQualificationGeneration() || g.CgroupDevice == 0 || g.CgroupInode == 0 || g.PreflightPolicySHA256 != sec16Hash {
		t.Fatalf("delegated generation: observations=%d err=%v", calls, err)
	}
	check := func(want error) {
		t.Helper()
		calls = 0
		layout.Arm(t)
		got, err := RunWithPolicy(ctx, p, testID, observe)
		layout.Check(t, "delegated operations journal")
		if calls != 1 || !errors.Is(err, want) || !reflect.DeepEqual(got, Receipt{}) {
			t.Fatalf("observations=%d err=%v want %v and no receipt", calls, err, want)
		}
	}
	check(ErrFenced)
	link := filepath.Join(p.Workspace, operationsJournalName, strings.Repeat("a", 32)+".intent.json")
	if err := os.Symlink(filepath.Join(layout.Outside, "secret"), link); err != nil {
		t.Fatal(err)
	}
	check(ErrRecoveryRequired)
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	check(ErrFenced)
}
