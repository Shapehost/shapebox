//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fileCookie makes a regular file stand in for a namespace whose cookie is
// the file's first eight bytes. Rewriting the file in place keeps its inode:
// a namespace created later with a reused inode number.
func fileCookie(t *testing.T) {
	t.Helper()
	old := netnsCookieFD
	netnsCookieFD = func(fd int) (uint64, error) {
		var b [8]byte
		if n, e := unix.Pread(fd, b[:], 0); e != nil || n != 8 {
			return 0, errors.New("fake cookie read")
		}
		return binary.LittleEndian.Uint64(b[:]), nil
	}
	t.Cleanup(func() { netnsCookieFD = old })
}

func writeCookieInPlace(t *testing.T, path string, cookie uint64) {
	t.Helper()
	f, e := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], cookie)
	if _, e = f.WriteAt(b[:], 0); e != nil {
		t.Fatal(e)
	}
}

// LNX-22: a namespace that reuses the pinned (dev, inode) passes the old
// check; the cookie refuses it. A record without a cookie (an older helper)
// keeps the old check and never reads one.
func TestRecoveryNamespaceCookieRefusesReusedInode(t *testing.T) {
	fileCookie(t)
	path := filepath.Join(t.TempDir(), "ac-persistent-"+strings.Repeat("a", 32))
	writeCookieInPlace(t, path, 41)
	f, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	identity, _, e := ownershipObjectFD(int(f.Fd()))
	f.Close()
	if e != nil {
		t.Fatal(e)
	}
	open := func() *os.File {
		t.Helper()
		g, _, e := recoveryOpen(path, identity, false, false)
		if e != nil {
			t.Fatal("pinned (dev, inode) refused", e)
		}
		return g
	}
	g := open()
	if e = recoveryNamespaceCookie(g, 41); e != nil {
		t.Fatal("own namespace refused", e)
	}
	g.Close()
	// The same name now holds another namespace with the freed number.
	writeCookieInPlace(t, path, 42)
	g = open()
	defer g.Close()
	if e = recoveryNamespaceCookie(g, 41); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("namespace with a reused inode accepted", e)
	}
	if e = recoveryNamespaceCookie(g, 42); e != nil {
		t.Fatal(e)
	}
	// An older record has no cookie: the (dev, inode) check alone, as before.
	netnsCookieFD = func(int) (uint64, error) { t.Fatal("cookie read for a record without one"); return 0, nil }
	if e = recoveryNamespaceCookie(g, 0); e != nil {
		t.Fatal("record without a cookie refused", e)
	}
	// A failed read is reported as itself, never as a match.
	failure := errors.New("cookie unavailable")
	netnsCookieFD = func(int) (uint64, error) { return 0, failure }
	if e = recoveryNamespaceCookie(g, 41); !errors.Is(e, failure) {
		t.Fatal("cookie read failure not reported", e)
	}
}

// The production reader enters the namespace the descriptor names; a
// descriptor that is not a network namespace fails instead of reporting the
// caller's own namespace.
func TestNetnsCookieReaderNeedsANamespaceDescriptor(t *testing.T) {
	f, e := os.Open(filepath.Join(t.TempDir()))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if cookie, e := namespaceCookie(f); e == nil || cookie != 0 {
		t.Fatal("cookie read from a directory descriptor", cookie, e)
	}
}

// revS5Prepared is a prepared record written by the REV_S5-era helper
// (docs/reports/evidence/m5-warm-file-cleanup, accepted runtime): it has no
// namespace cookie.
const revS5Prepared = `{"version":1,"scope":"persistent_linux_ownership","operation_id":"cb955c655ef7dbc4e4aead2e982ddb18","command_sha256":"d91859552f60d0ca08c051464255769ab7648b655330ae988cb5a1f61c078558","profile_sha256":"bdc501f9897b6eb0624a6c3ec2297669467b9b25f7eec6c44547ee09dfae2947","runtime_profile_sha256":"32f4e2429983f3a00d21dba07c33d8ae6e023249b939a2ff0f3539d6075cd554","network_mode":"isolated_no_nic","runtime_uid":200001,"runtime_gid":200001,"boot_id":"ff6f16db-9c08-4d09-91c8-1eb9109166c0","helper":{"pid":33197,"start_ticks":1389504},"work":{"device":64784,"inode":134326220},"jail":{"device":64784,"inode":13839086},"root_disk":{"device":64784,"inode":13839088},"data_disk":{"device":64784,"inode":13839089},"cgroup":{"device":28,"inode":12590},"namespace":{"device":4,"inode":4026532595},"root_size":2147483648,"data_size":1073741824,"prepared_at_utc":"2026-11-15T01:41:32.532413407Z"}`

// Records written before LNX-22 decode as cookie-less, re-encode to the same
// bytes (ownershipRead requires that) and keep their SHA-256, which launched
// records, receipts and control-plane commands bind.
func TestPreparedRecordWithoutNamespaceCookieStaysCompatible(t *testing.T) {
	var old PersistentOwnership
	d := json.NewDecoder(strings.NewReader(revS5Prepared))
	d.DisallowUnknownFields()
	if e := d.Decode(&old); e != nil || old.Validate() != nil || old.NamespaceCookie != 0 {
		t.Fatal("older record", e, old.Validate())
	}
	again, e := json.Marshal(old)
	if e != nil || !bytes.Equal(again, []byte(revS5Prepared)) {
		t.Fatal("older record does not re-encode to its bytes", string(again))
	}
	hash, e := old.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	pinned := old
	pinned.NamespaceCookie = 7
	raw, e := json.Marshal(pinned)
	if e != nil || !bytes.Contains(raw, []byte(`"namespace":{"device":4,"inode":4026532595},"namespace_cookie":7,"root_size"`)) {
		t.Fatal("cookie not recorded beside the namespace", string(raw))
	}
	if h, e := pinned.SHA256(); e != nil || h == hash || pinned.Validate() != nil {
		t.Fatal("cookie not bound into the record hash", e)
	}
	// The cookie is part of the durable record.
	workspace := t.TempDir()
	if e = os.Chmod(workspace, 0700); e != nil {
		t.Fatal(e)
	}
	if os.Geteuid() != 0 {
		return
	}
	pinned.OperationID = strings.Repeat("c", 32)
	if e = writePersistentPrepared(workspace, pinned); e != nil {
		t.Fatal(e)
	}
	read, e := readPersistentPrepared(workspace, pinned.OperationID)
	if e != nil || read != pinned {
		t.Fatal("cookie lost through the prepared record", e, read.NamespaceCookie)
	}
}

// Every production prepared record that pins a namespace also pins its
// cookie.
func TestPreparedRecordConstructorsPinNamespaceCookie(t *testing.T) {
	files, e := filepath.Glob("*.go")
	if e != nil {
		t.Fatal(e)
	}
	fset := token.NewFileSet()
	found := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, e := parser.ParseFile(fset, name, nil, 0)
		if e != nil {
			t.Fatal(e)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if id, ok := lit.Type.(*ast.Ident); !ok || id.Name != "PersistentOwnership" {
				return true
			}
			keys := map[string]bool{}
			for _, elt := range lit.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					if k, ok := kv.Key.(*ast.Ident); ok {
						keys[k.Name] = true
					}
				}
			}
			if keys["Namespace"] {
				found++
				if !keys["NamespaceCookie"] {
					t.Errorf("%s: prepared record pins a namespace without its cookie", fset.Position(lit.Pos()))
				}
			}
			return true
		})
	}
	if found == 0 {
		t.Fatal("no prepared record constructor found")
	}
}

// ---- real kernel (opt-in: AGENTS_CLOUD_NETNS_KERNEL_TEST=1, root with
// CAP_SYS_ADMIN and mount allowed, e.g. a container with --cap-add SYS_ADMIN
// --security-opt apparmor=unconfined; never --privileged) ----

type kernelNetns struct {
	fd     int
	inode  uint64
	cookie uint64
}

// newKernelNetns creates a network namespace on a locked thread and returns
// a descriptor that holds it, its nsfs inode and its cookie read from a
// socket made inside it (not through netnsCookieFD). The thread then returns
// to its original namespace (or stays locked and is retired).
func newKernelNetns() (kernelNetns, error) {
	done := make(chan struct {
		n kernelNetns
		e error
	}, 1)
	go func() {
		runtime.LockOSThread()
		n := kernelNetns{fd: -1}
		own, e := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if e == nil {
			defer unix.Close(own)
			e = unix.Unshare(unix.CLONE_NEWNET)
			if e == nil {
				n.fd, e = unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
			}
			if e == nil {
				var st unix.Stat_t
				if e = unix.Fstat(n.fd, &st); e == nil {
					n.inode = st.Ino
					var s int
					if s, e = unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0); e == nil {
						n.cookie, e = unix.GetsockoptUint64(s, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
						unix.Close(s)
					}
				}
			}
			if unix.Setns(own, unix.CLONE_NEWNET) == nil {
				runtime.UnlockOSThread()
			}
		}
		done <- struct {
			n kernelNetns
			e error
		}{n, e}
	}()
	r := <-done
	return r.n, r.e
}

func bindKernelNetns(n kernelNetns, path string) error {
	if e := os.WriteFile(path, nil, 0600); e != nil {
		return e
	}
	return unix.Mount("/proc/self/fd/"+strconv.Itoa(n.fd), path, "", unix.MS_BIND, "")
}

// threadsLeft waits until no thread of this process is still in the
// namespace with the given inode: a creating thread exits with its
// goroutine, but its task can stay listed for a moment.
func threadsLeft(t *testing.T, inode uint64) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		tasks, e := os.ReadDir("/proc/self/task")
		if e != nil {
			t.Fatal(e)
		}
		in := false
		for _, task := range tasks {
			var st unix.Stat_t
			if unix.Stat("/proc/self/task/"+task.Name()+"/ns/net", &st) == nil && st.Ino == inode {
				in = true
			}
		}
		if !in {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("a creating thread stays in namespace", inode)
		}
	}
}

// reuseKernelNetns creates and binds a namespace at path, pins it as
// prepareOwnership does, then deletes it and creates namespaces until one
// gets the freed inode number, which it binds at the same path. Freeing is
// asynchronous and other tenants of the host allocate from the same pool, so
// misses are held (filling lower holes) up to a bound. Without a reuse it
// binds a fresh namespace at the path and returns false: the caller then
// stands in for the reuse by pinning that namespace's (dev, inode) with the
// deleted namespace's cookie, which is the state recovery sees after one.
func reuseKernelNetns(t *testing.T, path string) (ObjectIdentity, uint64, kernelNetns, bool) {
	t.Helper()
	first, e := newKernelNetns()
	if e != nil {
		t.Fatal("create namespace", e)
	}
	e = bindKernelNetns(first, path)
	unix.Close(first.fd)
	if e != nil {
		t.Fatal("bind namespace", e)
	}
	threadsLeft(t, first.inode)
	// The create's pin (prepareOwnership).
	identity, cookie, e := ownershipNamespace(path)
	if e != nil || identity.Inode != first.inode || cookie != first.cookie || cookie == 0 {
		t.Fatal("prepared pin", identity, cookie, first, e)
	}
	r := &recoveryResources{nsPath: path}
	if e = r.pinNamespace(context.Background(), PersistentOwnership{Namespace: identity, NamespaceCookie: cookie}, false); e != nil || r.namespace == nil {
		t.Fatal("own namespace refused", e)
	}
	r.close()
	// Reading the cookie left no thread of this process in the namespace.
	threadsLeft(t, first.inode)
	// The drain deletes it; its inode number returns to the pool.
	if e = unix.Unmount(path, unix.MNT_DETACH); e != nil {
		t.Fatal(e)
	}
	var held []int
	defer func() {
		for _, fd := range held {
			unix.Close(fd)
		}
	}()
	for {
		n, e := newKernelNetns()
		if e != nil {
			t.Fatal("create namespace", e)
		}
		reused := n.inode == first.inode
		if reused || len(held) >= 4000 {
			e = bindKernelNetns(n, path) // root binds it at the create's name
			unix.Close(n.fd)
			if e != nil {
				t.Fatal("bind namespace", e)
			}
			threadsLeft(t, n.inode)
			if reused {
				t.Logf("kernel reused inode %d after %d namespaces; cookie %d then %d", first.inode, len(held), first.cookie, n.cookie)
			} else {
				t.Logf("inode %d not reused within %d namespaces (shared pool); standing in with inode %d", first.inode, len(held), n.inode)
			}
			return identity, cookie, n, reused
		}
		held = append(held, n.fd)
		if len(held)%16 == 0 {
			time.Sleep(2 * time.Millisecond)
		}
	}
}

func TestRecoveryNamespaceRefusesReusedInodeOnKernel(t *testing.T) {
	if os.Getenv("AGENTS_CLOUD_NETNS_KERNEL_TEST") != "1" {
		t.Skip("explicit network namespace kernel test opt-in required")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root required")
	}
	path := filepath.Join(t.TempDir(), "ac-persistent-"+strings.Repeat("b", 32))
	t.Cleanup(func() { unix.Unmount(path, unix.MNT_DETACH) })
	identity, cookie, substitute, reused := reuseKernelNetns(t, path)
	if !reused {
		// The record pins the number the substitute carries, as after a reuse.
		identity.Inode = substitute.inode
	}
	if substitute.cookie == cookie {
		t.Fatal("kernel reused the namespace cookie")
	}
	ctx := context.Background()
	// Both recovery modes: a contained helper that is still live
	// (containedLive) skips the unused scan but not the cookie.
	for _, containedLive := range []bool{false, true} {
		// The (dev, inode) pin alone takes the substitute for the create's
		// own (the LNX-22 finding; still the rule for records without a
		// cookie)...
		old := &recoveryResources{nsPath: path}
		if e := old.pinNamespace(ctx, PersistentOwnership{Namespace: identity}, containedLive); e != nil || old.namespace == nil {
			t.Fatal("expected the cookie-less record to accept the reused number", containedLive, e)
		}
		old.close()
		// ...the cookie refuses it.
		r := &recoveryResources{nsPath: path}
		e := r.pinNamespace(ctx, PersistentOwnership{Namespace: identity, NamespaceCookie: cookie}, containedLive)
		r.close()
		if !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("namespace with a reused inode accepted as the create's own", containedLive, e)
		}
		// The substitute's own cookie names it.
		r = &recoveryResources{nsPath: path}
		e = r.pinNamespace(ctx, PersistentOwnership{Namespace: identity, NamespaceCookie: substitute.cookie}, containedLive)
		r.close()
		if e != nil {
			t.Fatal("the substitute's own cookie refused", containedLive, e)
		}
	}
}

// The create itself records the cookie: prepareOwnership, run as on a real
// create against a namespace bound at the create's name, writes the cookie
// the kernel reports for that namespace (never zero) beside its (dev, inode).
// Recovery accepts a zero cookie for older records, so only this test sees a
// create that forgets it.
func TestPrepareOwnershipRecordsNamespaceCookieOnKernel(t *testing.T) {
	if os.Getenv("AGENTS_CLOUD_NETNS_KERNEL_TEST") != "1" {
		t.Skip("explicit network namespace kernel test opt-in required")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root required")
	}
	const uid, gid = 200001, 200001
	workspace := t.TempDir()
	work := filepath.Join(workspace, "work")
	jail := filepath.Join(work, "jail")
	cgroup := filepath.Join(workspace, "cgroup")
	for _, dir := range []struct {
		path string
		mode os.FileMode
	}{{workspace, 0700}, {work, 0700}, {jail, 0700}, {cgroup, 0755}} {
		if e := os.Mkdir(dir.path, dir.mode); e != nil && !os.IsExist(e) {
			t.Fatal(e)
		}
		if e := os.Chmod(dir.path, dir.mode); e != nil {
			t.Fatal(e)
		}
	}
	p := Profile{UID: uid, GID: gid, Workspace: workspace}
	for _, disk := range []struct {
		name string
		a    *Artifact
	}{{"root.ext4", &p.RootFS}, {"data.ext4", &p.DataDisk}} {
		path := filepath.Join(jail, disk.name)
		if e := os.WriteFile(path, bytes.Repeat([]byte{1}, 4096), 0600); e != nil {
			t.Fatal(e)
		}
		if e := os.Chown(path, uid, gid); e != nil {
			t.Fatal(e)
		}
		disk.a.Path = path
	}
	ns := filepath.Join(workspace, "ac-persistent-"+strings.Repeat("d", 32))
	t.Cleanup(func() { unix.Unmount(ns, unix.MNT_DETACH) })
	n, e := newKernelNetns()
	if e != nil {
		t.Fatal("create namespace", e)
	}
	e = bindKernelNetns(n, ns)
	unix.Close(n.fd)
	if e != nil {
		t.Fatal("bind namespace", e)
	}
	threadsLeft(t, n.inode)
	jailfd, e := unix.Open(jail, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(jailfd)
	cgFile, e := os.Open(cgroup)
	if e != nil {
		t.Fatal(e)
	}
	defer cgFile.Close()
	s := &persistentSession{p: p, id: strings.Repeat("d", 32), work: work, jail: jail, jailfd: jailfd, cg: cgroup, ns: ns, pidfd: -1}
	if e = s.prepareOwnership(context.Background(), strings.Repeat("e", 64), cgFile); e != nil {
		t.Fatal("prepareOwnership", e)
	}
	read, e := readPersistentPrepared(workspace, s.id)
	if e != nil {
		t.Fatal(e)
	}
	if n.cookie == 0 || read.NamespaceCookie != n.cookie || read.Namespace.Inode != n.inode || s.ownership.NamespaceCookie != n.cookie {
		t.Fatal("prepared record does not pin the namespace cookie", read.Namespace, read.NamespaceCookie, n.inode, n.cookie)
	}
	threadsLeft(t, n.inode)
}
