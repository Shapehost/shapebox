//go:build linux

package hostruntime

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDelegationRequiresExactSystemdOwnerAndControllers(t *testing.T) {
	good := "MainPID=123\nDelegate=yes\nDelegateControllers=cpu memory pids\nControlGroup=" + delegatedCgroupRelative + "\n"
	if !delegatedProperties(good, 123) {
		t.Fatal("valid delegation rejected")
	}
	for _, raw := range []string{strings.ReplaceAll(good, "Delegate=yes", "Delegate=no"), strings.ReplaceAll(good, "cpu memory pids", "memory pids"), strings.ReplaceAll(good, "MainPID=123", "MainPID=124"), strings.ReplaceAll(good, delegatedCgroupRelative, "/system.slice/foreign.service"), good + "Delegate=yes\n"} {
		if delegatedProperties(raw, 123) {
			t.Fatal("unowned delegation accepted")
		}
	}
	for _, raw := range []string{"0::/", "0::/system.slice/foreign.service", "0::" + delegatedCgroupRelative + "/smoke", "0::" + delegatedCgroupRelative + "/../other", "1:cpu:/foreign\n0::" + delegatedCgroupRelative} {
		if delegatedMembership(raw) {
			t.Fatal("foreign membership accepted")
		}
	}
	if !delegatedMembership("0::"+delegatedCgroupRelative) || !delegatedMembership("0::"+delegatedCgroupRelative+"/supervisor\n") {
		t.Fatal("owned membership rejected")
	}
	if !onlyOwnPID("123\n", 123) || !onlyOwnPID("", 123) || onlyOwnPID("123\n124\n", 123) {
		t.Fatal("foreign PID migration not fenced")
	}
}
func TestLegacyProfileCanBeInspectedButNotExecuted(t *testing.T) {
	p, _ := fixture(t)
	if !validCgroupProfile(p) {
		t.Fatal("legacy metadata rejected")
	}
	if _, _, e := verifyDelegatedCgroups(context.Background(), p); e == nil {
		t.Fatal("legacy profile bypassed explicit delegation")
	}
	old := profileHash(p)
	p.CgroupRoot = DelegatedCgroupRoot
	if !validCgroupProfile(p) || profileHash(p) == old {
		t.Fatal("delegation not bound by profile hash")
	}
	p.CgroupRoot = "/sys/fs/cgroup/foreign"
	if validCgroupProfile(p) {
		t.Fatal("arbitrary parent accepted")
	}
}
func TestDelegatedCgroupIncarnationChangesGeneration(t *testing.T) {
	p, _ := fixture(t)
	one, e := observeHostGenerationWithCgroups(context.Background(), p, func(context.Context, Profile) (uint64, uint64, error) { return 10, 20, nil })
	if e != nil {
		t.Fatal(e)
	}
	two, e := observeHostGenerationWithCgroups(context.Background(), p, func(context.Context, Profile) (uint64, uint64, error) { return 10, 21, nil })
	if e != nil || one.hash() == two.hash() {
		t.Fatal("delegated recreation not bound", e)
	}
	if _, e = observeHostGenerationWithCgroups(context.Background(), p, func(context.Context, Profile) (uint64, uint64, error) { return 0, 0, ErrRecoveryRequired }); e == nil {
		t.Fatal("delegation error ignored")
	}
}

func TestDelegationMigrationPreservesHistoricalReceipt(t *testing.T) {
	p, runner := fixture(t)
	want, e := run(context.Background(), p, testID, runner, fixedGeneration)
	if e != nil {
		t.Fatal(e)
	}
	p.CgroupRoot = DelegatedCgroupRoot
	got, e := lookup(context.Background(), p, testID)
	if e != nil || !reflect.DeepEqual(got, want) || runner.calls != 1 {
		t.Fatal("historical receipt changed or executed", e)
	}
}

func TestRuntimeLimitWritesStayInsideOwnedLeafAndRejectSymlinks(t *testing.T) {
	for _, unsafe := range []bool{false, true} {
		t.Run(fmt.Sprint(unsafe), func(t *testing.T) {
			parent := t.TempDir()
			leaf := filepath.Join(parent, "leaf")
			if e := os.Mkdir(leaf, 0700); e != nil {
				t.Fatal(e)
			}
			sentinel := filepath.Join(parent, "cgroup.subtree_control")
			os.WriteFile(sentinel, []byte("unchanged"), 0600)
			for _, name := range []string{"cpu.max", "memory.max", "pids.max"} {
				if e := os.WriteFile(filepath.Join(leaf, name), nil, 0600); e != nil {
					t.Fatal(e)
				}
			}
			if unsafe {
				os.Remove(filepath.Join(leaf, "memory.max"))
				if e := os.Symlink(sentinel, filepath.Join(leaf, "memory.max")); e != nil {
					t.Fatal(e)
				}
			}
			fd, e := os.Open(leaf)
			if e != nil {
				t.Fatal(e)
			}
			defer fd.Close()
			e = writeRuntimeCgroupLimits(int(fd.Fd()))
			if (e != nil) != unsafe {
				t.Fatal("unexpected limit write result", e)
			}
			data, e := os.ReadFile(sentinel)
			if e != nil || string(data) != "unchanged" {
				t.Fatal("ancestor modified", e)
			}
		})
	}
}
func TestRuntimeLaunchRequiresAtomicPlacementWithoutJailerCgroupWrites(t *testing.T) {
	file, e := os.Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer file.Close()
	command := exec.Command("/owned/jailer", "--id", testID, "--", "--api-sock", "/api.socket")
	if e = bindRuntimeCgroup(command, file); e != nil || !command.SysProcAttr.UseCgroupFD || command.SysProcAttr.CgroupFD != int(file.Fd()) {
		t.Fatal("atomic placement missing", e)
	}
	for _, arg := range []string{"--cgroup", "--cgroup-version", "--parent-cgroup", "--cgroup=cpu.max=1"} {
		command = exec.Command("/owned/jailer", arg)
		if bindRuntimeCgroup(command, file) == nil {
			t.Fatal("jailer ancestor writes allowed", arg)
		}
	}
}
