package hostruntime

import (
	"encoding/json"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ownershipFixture(t *testing.T) (string, PersistentOwnership) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned journal fixture requires root")
	}
	work := t.TempDir()
	if e := os.Chmod(work, 0700); e != nil {
		t.Fatal(e)
	}
	r := PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: strings.Repeat("a", 32), CommandSHA256: strings.Repeat("b", 64), ProfileSHA256: strings.Repeat("c", 64), RuntimeProfileSHA256: strings.Repeat("d", 64), NetworkMode: "isolated_no_nic", RuntimeUID: 61001, RuntimeGID: 61001, BootID: "01234567-89ab-cdef-0123-456789abcdef", Helper: ProcessIdentity{PID: 2000000123, StartTicks: 42}, Work: ObjectIdentity{1, 1}, Jail: ObjectIdentity{1, 2}, RootDisk: ObjectIdentity{1, 3}, DataDisk: ObjectIdentity{1, 4}, Cgroup: ObjectIdentity{2, 5}, Namespace: ObjectIdentity{3, 6}, RootSize: 1024, DataSize: 1024, PreparedAtUTC: time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)}
	return work, r
}
func TestPersistentOwnershipImmutableBindingAndCallerLock(t *testing.T) {
	work, r := ownershipFixture(t)
	f, e := os.Open(work)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		t.Fatal(e)
	}
	if e = writePersistentPrepared(work, r); e != nil {
		t.Fatal(e)
	}
	if e = writePersistentPrepared(work, r); e != nil {
		t.Fatal("replay", e)
	}
	read, e := readPersistentPrepared(work, r.OperationID)
	if e != nil || read != r {
		t.Fatal("roundtrip", e)
	}
	hash, _ := r.SHA256()
	launch := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", PreparedSHA256: hash, OperationID: r.OperationID, Process: ProcessIdentity{2000000125, 44}, Executable: ObjectIdentity{1, 9}, LaunchedAt: r.PreparedAtUTC.Add(time.Second)}
	if e = writePersistentLaunched(work, r, launch); e != nil {
		t.Fatal(e)
	}
	if e = writePersistentLaunched(work, r, launch); e != nil {
		t.Fatal(e)
	}
	got, e := readPersistentLaunched(work, r.OperationID)
	if e != nil || got != launch {
		t.Fatal(e)
	}
	changed := r
	changed.RootDisk.Inode++
	if e = writePersistentPrepared(work, changed); e == nil {
		t.Fatal("prepared overwrite accepted")
	}
	changedHash, _ := changed.SHA256()
	bad := launch
	bad.PreparedSHA256 = changedHash
	if e = writePersistentLaunched(work, changed, bad); e == nil {
		t.Fatal("disk identity mismatch accepted")
	}
	launch.Process.StartTicks++
	if e = writePersistentLaunched(work, r, launch); e == nil {
		t.Fatal("launch overwrite accepted")
	}
}
func TestPersistentOwnershipValidation(t *testing.T) {
	_, r := ownershipFixture(t)
	for _, mutate := range []func(*PersistentOwnership){func(r *PersistentOwnership) { r.RuntimeUID = 0 }, func(r *PersistentOwnership) { r.Namespace.Inode = 0 }, func(r *PersistentOwnership) { r.Helper.StartTicks = 0 }, func(r *PersistentOwnership) { r.RootSize = 0 }, func(r *PersistentOwnership) { r.RuntimeProfileSHA256 = "" }, func(r *PersistentOwnership) { r.BootID = "bad" }, func(r *PersistentOwnership) { r.RootDisk = r.DataDisk }, func(r *PersistentOwnership) { r.PreparedAtUTC = r.PreparedAtUTC.In(time.FixedZone("offset", 3600)) }} {
		bad := r
		mutate(&bad)
		if bad.Validate() == nil {
			t.Fatal("invalid ownership accepted")
		}
	}
	h, _ := r.SHA256()
	l := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", OperationID: r.OperationID, PreparedSHA256: h, Process: ProcessIdentity{2000000002, 3}, Executable: ObjectIdentity{1, 4}, LaunchedAt: r.PreparedAtUTC.Add(-time.Second)}
	if l.Validate(r) == nil {
		t.Fatal("launch predates preparation")
	}
}
func TestPersistentOwnershipUnsafeAndCorruptRecordsFailClosed(t *testing.T) {
	for _, kind := range []string{"unknownfield", "partial", "mode", "symlink", "hardlink", "owner"} {
		t.Run(kind, func(t *testing.T) {
			work, r := ownershipFixture(t)
			ownershipMust(t, writePersistentPrepared(work, r))
			path := filepath.Join(work, "persistent-ownership", r.OperationID+".prepared.json")
			switch kind {
			case "unknownfield":
				b, err := json.Marshal(r)
				ownershipMust(t, err)
				b = append(b[:len(b)-1], []byte(`,"unknown":true}`)...)
				ownershipMust(t, os.WriteFile(path, b, 0600))
			case "partial":
				ownershipMust(t, os.WriteFile(path, []byte(`{"version":`), 0600))
			case "mode":
				ownershipMust(t, os.Chmod(path, 0644))
			case "owner":
				ownershipMust(t, os.Chown(path, 61002, 61002))
			case "symlink":
				outside := filepath.Join(work, "outside")
				ownershipMust(t, os.Rename(path, outside))
				ownershipMust(t, os.Symlink(outside, path))
			case "hardlink":
				ownershipMust(t, os.Link(path, filepath.Join(work, "alias")))
			}
			if _, err := readPersistentPrepared(work, r.OperationID); err == nil {
				t.Fatal("unsafe record read", kind)
			}
			if err := writePersistentPrepared(work, r); err == nil {
				t.Fatal("unsafe replay", kind)
			}
		})
	}
}

func TestPersistentOwnershipRejectsDirectorySymlinkAndUnknownNames(t *testing.T) {
	for _, kind := range []string{"symlink", "mode", "unknown"} {
		t.Run(kind, func(t *testing.T) {
			work, r := ownershipFixture(t)
			dir := filepath.Join(work, "persistent-ownership")
			switch kind {
			case "symlink":
				ownershipMust(t, os.Symlink(t.TempDir(), dir))
			case "mode":
				ownershipMust(t, os.Mkdir(dir, 0700))
				ownershipMust(t, os.Chmod(dir, 0755))
			case "unknown":
				ownershipMust(t, os.Mkdir(dir, 0700))
				ownershipMust(t, os.WriteFile(filepath.Join(dir, "foreign"), []byte("x"), 0600))
			}
			if err := writePersistentPrepared(work, r); err == nil {
				t.Fatal("unsafe directory accepted")
			}
		})
	}
}

func ownershipMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal("fixture setup failed", err)
	}
}

func TestPersistentOwnershipNetworkClaimBinding(t *testing.T) {
	_, r := ownershipFixture(t)
	r.NetworkClaimSHA256 = strings.Repeat("e", 64)
	if r.Validate() == nil {
		t.Fatal("isolated network claim accepted")
	}
	r.NetworkMode = "restricted_ipv4_egress"
	if r.Validate() != nil {
		t.Fatal("restricted claim rejected")
	}
	first, _ := r.SHA256()
	r.NetworkClaimSHA256 = strings.Repeat("f", 64)
	second, _ := r.SHA256()
	if first == second {
		t.Fatal("network claim not hashbound")
	}
	r.NetworkClaimSHA256 = ""
	if r.Validate() == nil {
		t.Fatal("restricted network missing claim")
	}
}
