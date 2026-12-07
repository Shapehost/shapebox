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

// newKernelNetns creates a network namespace on a throwaway thread and returns
// a descriptor that holds it, its nsfs inode and its cookie read from a
// socket made inside it (not through netnsCookieFD).
func newKernelNetns() (kernelNetns, error) {
	done := make(chan struct {
		n kernelNetns
		e error
	}, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread exits with the goroutine
		var n kernelNetns
		e := unix.Unshare(unix.CLONE_NEWNET)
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

func TestRecoveryNamespaceRefusesReusedInodeOnKernel(t *testing.T) {
	if os.Getenv("AGENTS_CLOUD_NETNS_KERNEL_TEST") != "1" {
		t.Skip("explicit network namespace kernel test opt-in required")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root required")
	}
	path := filepath.Join(t.TempDir(), "ac-persistent-"+strings.Repeat("b", 32))
	t.Cleanup(func() { unix.Unmount(path, unix.MNT_DETACH) })
	first, e := newKernelNetns()
	if e != nil {
		t.Fatal("create namespace", e)
	}
	if e = bindKernelNetns(first, path); e != nil {
		t.Fatal("bind namespace", e)
	}
	unix.Close(first.fd)
	// The create's pin (prepareOwnership).
	identity, cookie, e := ownershipNamespace(path)
	if e != nil || identity.Inode != first.inode || cookie != first.cookie || cookie == 0 {
		t.Fatal("prepared pin", identity, cookie, first, e)
	}
	prepared := PersistentOwnership{Namespace: identity, NamespaceCookie: cookie}
	ctx := context.Background()
	r := &recoveryResources{nsPath: path}
	if e = r.pinNamespace(ctx, prepared, false); e != nil || r.namespace == nil {
		t.Fatal("own namespace refused", e)
	}
	r.close()
	// The drain deletes it; its inode number returns to the pool.
	if e = unix.Unmount(path, unix.MNT_DETACH); e != nil {
		t.Fatal(e)
	}
	// Another namespace gets the freed number. Inode numbers come from the
	// lowest free ID, and freeing is asynchronous, so hold every namespace
	// that misses until one reuses it.
	var held []int
	defer func() {
		for _, fd := range held {
			unix.Close(fd)
		}
	}()
	deadline := time.Now().Add(60 * time.Second)
	var reused kernelNetns
	for {
		n, e := newKernelNetns()
		if e != nil {
			t.Fatal("create namespace", e)
		}
		if n.inode == first.inode {
			reused = n
			break
		}
		held = append(held, n.fd)
		if time.Now().After(deadline) || len(held) >= 4000 {
			t.Fatalf("inode %d not reused after %d namespaces", first.inode, len(held))
		}
		if len(held)%64 == 0 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	e = bindKernelNetns(reused, path) // root binds it at the create's name
	unix.Close(reused.fd)
	if e != nil {
		t.Fatal("bind namespace", e)
	}
	if reused.cookie == first.cookie {
		t.Fatal("kernel reused the namespace cookie")
	}
	t.Logf("inode %d reused after %d namespaces; cookie %d then %d", first.inode, len(held), first.cookie, reused.cookie)
	// The (dev, inode) pin alone takes it for the create's own (the LNX-22
	// finding; still the rule for records without a cookie)...
	old := &recoveryResources{nsPath: path}
	if e = old.pinNamespace(ctx, PersistentOwnership{Namespace: identity}, false); e != nil || old.namespace == nil {
		t.Fatal("expected the cookie-less record to accept the reused number", e)
	}
	old.close()
	// ...the cookie refuses it.
	r = &recoveryResources{nsPath: path}
	e = r.pinNamespace(ctx, prepared, false)
	r.close()
	if !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("namespace with a reused inode accepted as the create's own", e)
	}
}
