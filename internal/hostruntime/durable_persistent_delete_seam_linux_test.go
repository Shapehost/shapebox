//go:build linux

package hostruntime

// #453/#498 follow-up: removePersistentOwned/deleteWalk (the runtime tree
// below persistent-disks) and captureDirectory(create) (qualification
// provenance) mutate the filesystem only through the durableHook seam, in the
// original order. With no hook installed every wrapper is the original
// system call (TestHostruntimeDurableSeamDefaultPathIsPassThrough); the guard
// below keeps raw mutations out of these functions, and the order tests pin
// the exact sequence the seam reports.

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// unix calls that mutate a namespace or make it durable.
var seamRawMutations = map[string]bool{"Unlinkat": true, "Unlink": true, "Rmdir": true, "Mkdirat": true, "Mkdir": true, "Renameat": true, "Renameat2": true, "Rename": true, "Linkat": true, "Link": true, "Fsync": true, "Fdatasync": true, "Ftruncate": true, "Truncate": true, "Mknodat": true, "Symlinkat": true}

func TestPersistentDeleteAndCaptureDirectoryMutateOnlyThroughTheSeam(t *testing.T) {
	guarded := map[string][]string{
		"persistent_delete_linux.go":        {"persistentDeletedAbsent", "deleteWalk", "removePersistentOwned"},
		"qualification_provenance_files.go": {"captureDirectory"},
		// Capture retention (removals and their directory barrier).
		"qualification_provenance_retention.go": {"pruneQualificationProvenance"},
		// Journal and pool history retention (removals and their barriers).
		"qualification_history_retention_linux.go": {"pruneQualificationHistory"},
		// Tenant network pool retention (tombstones, removals and barriers).
		"tenant_network_retention_linux.go": {"pruneTenantNetworkHistoryLocked", "writeTenantNetworkTombstone", "ensureTombstoneDirectory"},
		// Fleet route retirement steps (fleet-route-retention.md §3.1).
		"fleet_route_retire_linux.go": {"retireFleetRoutes", "retireFleetRouteCopies", "linkRetiredRouteCopy"},
	}
	fset := token.NewFileSet()
	for file, names := range guarded {
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		found := map[string]bool{}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			want := false
			for _, n := range names {
				want = want || fn.Name.Name == n
			}
			if !want {
				continue
			}
			found[fn.Name.Name] = true
			routed := 0
			// stack of enclosing nodes, to find the call a FuncLit is passed to.
			var stack []ast.Node
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if n == nil {
					stack = stack[:len(stack)-1]
					return false
				}
				stack = append(stack, n)
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if id, ok := call.Fun.(*ast.Ident); ok && strings.HasPrefix(id.Name, "durable") {
					routed++
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg, ok := sel.X.(*ast.Ident)
				if !ok || pkg.Name != "unix" || !seamRawMutations[sel.Sel.Name] {
					return true
				}
				pos := fset.Position(call.Pos())
				if sel.Sel.Name == "Fsync" || sel.Sel.Name == "Fdatasync" {
					t.Errorf("%s: %s calls unix.%s directly; use durableSyncDir/durableSyncFD", pos, fn.Name.Name, sel.Sel.Name)
					return true
				}
				// The mutation must be the body of a FuncLit passed directly
				// to durableNamespace.
				ok = false
				for i := len(stack) - 2; i >= 1; i-- {
					lit, isLit := stack[i].(*ast.FuncLit)
					if !isLit {
						continue
					}
					outer, isCall := stack[i-1].(*ast.CallExpr)
					if isCall {
						if id, isIdent := outer.Fun.(*ast.Ident); isIdent && id.Name == "durableNamespace" {
							for _, arg := range outer.Args {
								ok = ok || arg == lit
							}
						}
					}
					break
				}
				if !ok {
					t.Errorf("%s: %s calls unix.%s outside durableNamespace", pos, fn.Name.Name, sel.Sel.Name)
				}
				return true
			})
			if routed == 0 {
				t.Errorf("%s: %s reports nothing through the seam", file, fn.Name.Name)
			}
		}
		for _, n := range names {
			if !found[n] {
				t.Errorf("%s: function %s not found (guard is stale)", file, n)
			}
		}
	}
}

// seamOp is one completed seam operation, with the inode of its descriptor.
type seamOp struct {
	kind, label string
	ino         uint64
	err         error
}

func recordSeam(t *testing.T, inject func(durableOp) error, run func() error) ([]seamOp, error) {
	t.Helper()
	if durableHook != nil {
		t.Fatal("hook installed")
	}
	var ops []seamOp
	durableHook = func(op durableOp) error {
		if inject != nil {
			if e := inject(op); e != nil {
				return e
			}
		}
		if op.Done {
			var st unix.Stat_t
			var ino uint64
			if op.FD >= 0 && unix.Fstat(op.FD, &st) == nil {
				ino = st.Ino
			}
			ops = append(ops, seamOp{op.Kind, op.Label, ino, op.Err})
		}
		return nil
	}
	defer func() { durableHook = nil }()
	err := run()
	return ops, err
}

// persistentDeleteTree builds workspace/persistent-disks/<id> with the
// inventory deleteAllowed accepts (no device nodes, so it runs unprivileged).
func persistentDeleteTree(t *testing.T, id string) (workspace string, dirs, files []string) {
	t.Helper()
	workspace = t.TempDir()
	if err := os.Chmod(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(workspace, "persistent-disks", id)
	jail := filepath.Join("jails", "firecracker", id, "root")
	dirs = []string{"jails", "jails/firecracker", "jails/firecracker/" + id, jail, jail + "/dev", jail + "/dev/net", jail + "/run"}
	files = []string{"firecracker", "jailer", jail + "/root.ext4", jail + "/data.ext4", jail + "/vmlinux", jail + "/firecracker.pid"}
	for _, d := range append([]string{"../", "."}, dirs...) {
		if err := os.MkdirAll(filepath.Join(root, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(workspace, "persistent-disks"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(root, f), []byte(f), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return workspace, dirs, files
}

func TestPersistentDeleteReportsEveryRemovalThroughTheSeamInOrder(t *testing.T) {
	id := strings.Repeat("7a", 16)
	workspace, dirs, files := persistentDeleteTree(t, id)
	parent := filepath.Join(workspace, "persistent-disks")
	root := filepath.Join(parent, id)
	inodes := map[uint64]string{hjInode(t, parent): "persistent-disks", hjInode(t, root): ""}
	for _, d := range dirs {
		inodes[hjInode(t, filepath.Join(root, d))] = d
	}
	ops, err := recordSeam(t, nil, func() error { return removePersistentOwned(workspace, id) })
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Lstat(root); !os.IsNotExist(err) {
		t.Fatal("tree not removed", err)
	}
	// Every entry is removed exactly once, with the stable label; every
	// directory's listing is fsynced after its last child and before its own
	// rmdir; the last two operations remove the root and fsync its parent.
	at := map[string]int{}
	synced := map[string]int{}
	for i, op := range ops {
		if op.err != nil {
			t.Fatalf("operation %d %s %s failed: %v", i, op.kind, op.label, op.err)
		}
		switch op.kind {
		case "unlink", "rmdir":
			path, ok := strings.CutPrefix(op.label, "persistent-delete:")
			if !ok {
				t.Fatalf("unexpected label %q", op.label)
			}
			if _, dup := at[op.kind+" "+path]; dup {
				t.Fatalf("%s %s reported twice", op.kind, path)
			}
			at[op.kind+" "+path] = i
		case "dirfsync":
			dir, ok := inodes[op.ino]
			if !ok {
				t.Fatalf("directory fsync of an unknown inode %d (%s)", op.ino, op.label)
			}
			if _, dup := synced[dir]; dup {
				t.Fatalf("%q fsynced twice", dir)
			}
			synced[dir] = i
		default:
			t.Fatalf("unexpected operation %s %s", op.kind, op.label)
		}
	}
	if len(at) != len(dirs)+len(files)+1 || len(synced) != len(dirs)+2 || len(ops) != len(at)+len(synced) {
		t.Fatalf("%d removals and %d barriers for %d entries: %v", len(at), len(synced), len(dirs)+len(files)+1, ops)
	}
	parentOf := func(p string) string {
		if d := filepath.Dir(p); d != "." {
			return d
		}
		return ""
	}
	for _, f := range files {
		i, ok := at["unlink "+f]
		if !ok || i > synced[parentOf(f)] {
			t.Fatalf("file %s not unlinked before its directory barrier", f)
		}
	}
	for _, d := range dirs {
		i, ok := at["rmdir "+d]
		if !ok || synced[d] > i || i > synced[parentOf(d)] {
			t.Fatalf("directory %s: barrier %d, rmdir %d, parent barrier %d", d, synced[d], i, synced[parentOf(d)])
		}
	}
	if last := len(ops) - 1; ops[last-1].kind != "rmdir" || ops[last-1].label != "persistent-delete:"+id || synced["persistent-disks"] != last || synced[""] > last-1 {
		t.Fatalf("root removal order: %v", ops[len(ops)-3:])
	}

	// A replay finds the tree gone and only makes the parent durable; so does
	// the absence check every lookup uses.
	for name, run := range map[string]func() error{
		"replay":  func() error { return removePersistentOwned(workspace, id) },
		"absence": func() error { return persistentDeletedAbsent(workspace, id) },
	} {
		ops, err = recordSeam(t, nil, run)
		if err != nil || len(ops) != 1 || ops[0].kind != "dirfsync" || inodes[ops[0].ino] != "persistent-disks" {
			t.Fatalf("%s: %v %v", name, ops, err)
		}
	}
}

// An injected failure at each reported operation stops the removal there and
// is returned unchanged (EIO after an unlink took effect is an ambiguous
// commit; the caller's replay finishes the walk).
func TestPersistentDeleteSurfacesEverySeamFailure(t *testing.T) {
	id := strings.Repeat("7b", 16)
	workspace, _, _ := persistentDeleteTree(t, id)
	ops, err := recordSeam(t, nil, func() error { return removePersistentOwned(workspace, id) })
	if err != nil {
		t.Fatal(err)
	}
	for i := range ops {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d-%s-after=%v", i, ops[i].kind, after), func(t *testing.T) {
				workspace, _, _ := persistentDeleteTree(t, id)
				n := -1
				_, err := recordSeam(t, func(op durableOp) error {
					if !op.Done {
						n++
					}
					if n == i && op.Done == after {
						return unix.EIO
					}
					return nil
				}, func() error { return removePersistentOwned(workspace, id) })
				if !errors.Is(err, unix.EIO) {
					t.Fatalf("injected EIO not returned: %v", err)
				}
				// The replay completes the removal.
				if err = removePersistentOwned(workspace, id); err != nil {
					t.Fatal("replay", err)
				}
				if _, err = os.Lstat(filepath.Join(workspace, "persistent-disks", id)); !os.IsNotExist(err) {
					t.Fatal("replay left the tree", err)
				}
			})
		}
	}
}

func TestQualificationCaptureDirectoryCreateIsRoutedThroughTheSeam(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("qualification workspaces are pinned below the root home directory")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	workspace := func(t *testing.T) *qualificationWorkspacePin {
		dir, err := os.MkdirTemp(home, ".qualification-seam-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		pin, err := pinQualificationWorkspace(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pin.Close)
		return pin
	}
	pin := workspace(t)
	var st unix.Stat_t
	if err = unix.Fstat(pin.fd, &st); err != nil {
		t.Fatal(err)
	}
	for i, wantMkdir := range []error{nil, unix.EEXIST} {
		var fd int
		ops, err := recordSeam(t, nil, func() error {
			var e error
			fd, e = pin.captureDirectory(true)
			return e
		})
		if err != nil {
			t.Fatal(i, err)
		}
		unix.Close(fd)
		if len(ops) != 2 || ops[0].kind != "mkdir" || ops[0].label != "qualification-provenance" || ops[0].err != wantMkdir || ops[1].kind != "dirfsync" || ops[1].label != "qualification-provenance" || ops[1].ino != st.Ino || ops[1].err != nil {
			t.Fatalf("pass %d: %+v", i, ops)
		}
	}
	// Lookups never create.
	ops, err := recordSeam(t, nil, func() error {
		fd, e := pin.captureDirectory(false)
		if e == nil {
			unix.Close(fd)
		}
		return e
	})
	if err != nil || len(ops) != 0 {
		t.Fatal("lookup", ops, err)
	}
	// A failed mkdir or barrier is returned and no descriptor is handed out.
	for _, kind := range []string{"mkdir", "dirfsync"} {
		for _, after := range []bool{false, true} {
			pin := workspace(t)
			_, err := recordSeam(t, func(op durableOp) error {
				if op.Kind == kind && op.Done == after {
					return unix.EIO
				}
				return nil
			}, func() error {
				fd, e := pin.captureDirectory(true)
				if fd != -1 {
					t.Errorf("%s after=%v: descriptor %d returned with %v", kind, after, fd, e)
				}
				return e
			})
			if !errors.Is(err, unix.EIO) {
				t.Fatalf("%s after=%v: %v", kind, after, err)
			}
		}
	}
}
