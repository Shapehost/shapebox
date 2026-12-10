//go:build linux

package hostruntime

import (
	"context"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestContainedStartupRetainsOnlyAuthenticatedLiveLeaf(t *testing.T) {
	parent := os.Getenv("SHAPEBOX_CONTAINED_TEST_CGROUP_PARENT")
	if parent == "" {
		t.Skip("explicit isolated cgroup parent required")
	}
	if os.Geteuid() != 0 || !filepath.IsAbs(parent) || filepath.Clean(parent) != parent {
		t.Fatal("root and absolute parent required")
	}
	f, c, p, prepared, att := coldContainedFixture(t, true)
	entries, err := f.entries()
	if err != nil {
		t.Fatal("fixture routes", err)
	}
	sourceProfile := f.publicationAbortProfile(entries[c.Cold.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID])
	if profileHash(sourceProfile) != c.Cold.Abort.Command.Resume.Manifest.Source.ProfileSHA256 {
		t.Fatal("fixture source profile does not match reconstructed fleet owner")
	}
	for _, m := range f.managers {
		m.releaseLock()
	}
	parentFD, e := openOwnershipPath(parent, unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		t.Fatal(e)
	}
	_, st, e := ownershipObjectFD(parentFD)
	var fs unix.Statfs_t
	if e != nil || st.Uid != 0 || st.Mode&0022 != 0 || unix.Fstatfs(parentFD, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		unix.Close(parentFD)
		t.Fatal("unsafe parent")
	}
	unix.Close(parentFD)
	path, e := os.MkdirTemp(parent, "contained-startup-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.Remove(path)
	leaf, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer leaf.Close()
	prepared.Cgroup, _, e = ownershipObjectFD(int(leaf.Fd()))
	if e != nil {
		t.Fatal(e)
	}
	hash, e := prepared.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	att.PreparedSHA256 = hash
	att.Cgroup = prepared.Cgroup
	dir := filepath.Join(p.Workspace, "persistent-ownership")
	for name, v := range map[string]any{prepared.OperationID + ".prepared.json": prepared, prepared.OperationID + ".containment.json": att} {
		if e = os.Remove(filepath.Join(dir, name)); e != nil {
			t.Fatal(e)
		}
		if e = writeExclusive(dir, name, v); e != nil {
			t.Fatal(e)
		}
	}
	child := exec.Command("/bin/sleep", "60")
	if e = bindRuntimeCgroup(child, leaf); e != nil {
		t.Fatal(e)
	}
	if e = child.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { child.Process.Kill(); child.Wait() }()
	check := func() error {
		return retainedContainedStartupFleet(context.Background(), f, c.Cold.Identity.OperationID, int(leaf.Fd()))
	}
	if e = emptyCgroup(path); e == nil {
		t.Fatal("fixture not live")
	}
	if e = check(); e != nil {
		t.Fatal("authenticated startup", e)
	}
	if e = unix.Kill(child.Process.Pid, 0); e != nil {
		t.Fatal("startup touched child", e)
	}
	if e = os.Mkdir(filepath.Join(path, "foreign-child"), 0700); e != nil {
		t.Fatal(e)
	}
	if e = check(); e == nil {
		t.Fatal("nested child accepted")
	}
	if e = os.Remove(filepath.Join(path, "foreign-child")); e != nil {
		t.Fatal(e)
	}
	if e = retainedContainedStartupFleet(context.Background(), f, "ffffffffffffffffffffffffffffffff", int(leaf.Fd())); e == nil {
		t.Fatal("unknown owner accepted")
	}
	originalAtt := att
	attPath := filepath.Join(dir, prepared.OperationID+".containment.json")
	if e = os.Remove(attPath); e != nil {
		t.Fatal(e)
	}
	if e = check(); e == nil {
		t.Fatal("legacy prepared without attestation accepted")
	}
	if e = writeExclusive(dir, filepath.Base(attPath), originalAtt); e != nil {
		t.Fatal(e)
	}
	att.Cgroup.Inode++
	name := filepath.Join(dir, prepared.OperationID+".containment.json")
	if e = os.Remove(name); e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(dir, filepath.Base(name), att); e != nil {
		t.Fatal(e)
	}
	if e = check(); e == nil {
		t.Fatal("changed containment accepted")
	}
	if e = unix.Kill(child.Process.Pid, 0); e != nil {
		t.Fatal("refusal touched child", e)
	}
}
