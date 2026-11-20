//go:build linux

package hostruntime

// #453 follow-up ("D6 (collection): static only"): the version 2 reboot
// collection executor (a cleaned ordinary owner, #437) as an HJ sequence.
// A cleaned owner was never retired, so its collection may create the
// recovery registry entry itself; every fence, intent, quarantine marker and
// receipt it publishes lives in that entry. If a run dies, or its fsync
// fails, right after the mkdir, the replay finds the entry present but its
// name not durable: it must fsync the state directory before any record in
// the entry counts and before the collection quarantines or deletes payload
// on their strength (collectRegisteredRoot, the `registered` barrier).
//
// The modelled tree is the inventory parent: the recovery state directory and
// the registered root (fleet tree and collection quarantine). The selected
// owner's directory and route are payload; the collection intent is the
// deletion intent.

import (
	"encoding/json"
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

func rebootCleanedCollectionV2Fixture(t *testing.T) rebootCollectionFixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned recovery journal requires root")
	}
	f := cleanedWithPeer(t)
	c := rebootCleanedCollectionFixtureFor(t, f.q, f.binding(t), "")
	if c.Execution.Command.Version != 2 {
		t.Fatal("not a version 2 collection")
	}
	if _, err := os.Lstat(rebootCollectionRegistry(c)); !os.IsNotExist(err) {
		t.Fatal("registry entry exists before the cleaned collection", err)
	}
	return c
}

func rebootCollectionRegistry(f rebootCollectionFixture) string {
	root := f.Execution.Command.Registration.Root.Components
	return filepath.Join(f.Policy.StateDirectory, rebootRootKey(root[len(root)-1].Path))
}

// readRebootCollectionReceipt reads the published receipt without running
// the executor (no namespace mutation).
func readRebootCollectionReceipt(f rebootCollectionFixture) (RebootCollectionResult, bool, error) {
	var r RebootCollectionResult
	fd, err := unix.Open(rebootCollectionRegistry(f), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == unix.ENOENT {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	defer unix.Close(fd)
	found, err := readOptionalRebootJournal(fd, f.Execution.Command.OperationID+".collect-result.json", &r)
	if err == nil && found && !r.ValidFor(f.Execution.Command, f.Execution.Graph) {
		err = ErrRecoveryRequired
	}
	return r, found, err
}

func hjRebootCollectionV2(t *testing.T) *hjFixture {
	return hjRebootCollectionFrom(t, rebootCleanedCollectionV2Fixture(t))
}
func hjRebootCollectionFrom(t *testing.T, f rebootCollectionFixture) *hjFixture {
	t.Helper()
	digest := func(r RebootCollectionResult) string { raw, _ := json.Marshal(r); return string(raw) }
	owner := filepath.Join(f.root(), "fleet", collectionOwner)
	route := owner + ".json"
	for _, p := range []string{owner, route} {
		if _, err := os.Lstat(p); err != nil {
			t.Fatal("payload absent at start", p, err)
		}
	}
	return &hjFixture{
		roots:   []string{f.Policy.StateDirectory, f.root()},
		payload: []string{owner, route},
		intents: []string{filepath.Join(rebootCollectionRegistry(f), f.Execution.Command.OperationID+".collect-intent.json")},
		attempt: func(bool) (string, error) {
			r, err := f.run(nil)
			if err == nil && !r.ValidFor(f.Execution.Command, f.Execution.Graph) {
				err = errors.New("invalid collection result")
			}
			return digest(r), err
		},
		lookup: func() (string, bool, error) {
			r, found, err := readRebootCollectionReceipt(f)
			return digest(r), found, err
		},
		refused: hjRefusedRecovery,
	}
}

// The focused row: the first run creates the registry entry and its state
// directory barrier fails (the name may not survive a power cut). The replay
// must make the entry's name durable before it reads or publishes anything
// inside it, and before it quarantines or deletes any payload.
func TestRebootCollectionReplayBarriersARegistryEntryItDidNotCreate(t *testing.T) {
	for _, after := range []bool{false, true} {
		name := "EIO-before"
		if after {
			name = "EIO-after"
		}
		t.Run(name, func(t *testing.T) {
			f := rebootCleanedCollectionV2Fixture(t)
			injected := false
			durableHook = func(op durableOp) error {
				if op.Kind == "dirfsync" && op.Label == "reboot-root" && op.Done == after && !injected {
					injected = true
					return unix.EIO
				}
				return nil
			}
			_, err := f.run(nil)
			durableHook = nil
			if !injected || !errors.Is(err, unix.EIO) {
				t.Fatal("registry barrier failure not reported", injected, err)
			}
			if _, err = os.Lstat(rebootCollectionRegistry(f)); err != nil {
				t.Fatal("registry entry not created", err)
			}
			state := hjInode(t, f.Policy.StateDirectory)
			registry := hjInode(t, rebootCollectionRegistry(f))
			first := -1
			barrier := -1
			log, err := hjLogOps(t, func() error {
				r, err := f.run(nil)
				if err == nil && !r.ValidFor(f.Execution.Command, f.Execution.Graph) {
					err = errors.New("invalid collection result")
				}
				return err
			})
			if err != nil {
				t.Fatal("replay", err)
			}
			for i, op := range log.ops {
				if barrier < 0 && op.Kind == "dirfsync" && log.ino[i] == state {
					barrier = i
				}
				// The first operation inside the entry (a durable read of a
				// record, or a publication) or on the payload.
				inside := strings.HasPrefix(op.Label, "reboot:") || strings.HasPrefix(op.Label, "read:") || strings.HasPrefix(op.Label, "reboot-collection")
				if first < 0 && (inside || log.ino[i] == registry) {
					first = i
				}
			}
			if barrier < 0 || first < 0 || barrier > first {
				t.Fatalf("replay acted inside the registry entry (op %d) before fsyncing the state directory (op %d): %v", first, barrier, log.ops)
			}
		})
	}
}

// Found by the reboot-collection-v2 I/O row: a run whose quarantine rmdir
// took effect but whose root fsync failed (or never ran) left a replay that
// found the quarantine gone and published the receipt with the removal still
// volatile. The replay must fsync the registered root before the receipt.
func TestRebootCollectionReplayBarriersAnAlreadyRemovedQuarantine(t *testing.T) {
	for _, at := range []struct {
		kind, label string
		after       bool
	}{{"rmdir", "reboot-collection:quarantine", true}, {"dirfsync", "reboot-collection:root", false}, {"dirfsync", "reboot-collection:root", true}} {
		t.Run(fmt.Sprintf("%s-after=%v", at.kind, at.after), func(t *testing.T) {
			f := rebootCleanedCollectionV2Fixture(t)
			injected, removed := false, false
			durableHook = func(op durableOp) error {
				if op.Kind == "rmdir" && op.Label == "reboot-collection:quarantine" && op.Done {
					removed = true
				}
				if removed && op.Kind == at.kind && op.Label == at.label && op.Done == at.after && !injected {
					injected = true
					return unix.EIO
				}
				return nil
			}
			_, err := f.run(nil)
			durableHook = nil
			if !injected || !errors.Is(err, unix.EIO) {
				t.Fatal("quarantine removal fault not reported", injected, err)
			}
			root := hjInode(t, f.root())
			log, err := hjLogOps(t, func() error {
				r, err := f.run(nil)
				if err == nil && !r.ValidFor(f.Execution.Command, f.Execution.Graph) {
					err = errors.New("invalid collection result")
				}
				return err
			})
			if err != nil {
				t.Fatal("replay", err)
			}
			barrier, receipt := -1, -1
			for i, op := range log.ops {
				if barrier < 0 && op.Kind == "dirfsync" && log.ino[i] == root {
					barrier = i
				}
				if receipt < 0 && op.Kind == "link" && strings.HasSuffix(op.Label, ".collect-result.json") {
					receipt = i
				}
			}
			if receipt < 0 || barrier < 0 || barrier > receipt {
				t.Fatalf("receipt (op %d) published before the registered root was fsynced (op %d): %v", receipt, barrier, log.ops)
			}
		})
	}
}

// The collection's quarantine, renames and deletions mutate only through the
// durableHook seam (pass-through when unset), so the HJ model sees them.
func TestRebootCollectionMutatesOnlyThroughTheSeam(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "reboot_collection_linux.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	raw := map[string]bool{"Unlinkat": true, "Unlink": true, "Rmdir": true, "Mkdirat": true, "Mkdir": true, "Renameat": true, "Renameat2": true, "Rename": true, "Linkat": true, "Fsync": true, "Fdatasync": true, "Ftruncate": true, "Truncate": true}
	seen := 0
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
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
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || pkg.Name != "unix" || !raw[sel.Sel.Name] {
				return true
			}
			seen++
			pos := fset.Position(call.Pos())
			if sel.Sel.Name == "Fsync" || sel.Sel.Name == "Fdatasync" {
				t.Errorf("%s: %s calls unix.%s directly", pos, fn.Name.Name, sel.Sel.Name)
				return true
			}
			routed := false
			for i := len(stack) - 2; i >= 1; i-- {
				lit, isLit := stack[i].(*ast.FuncLit)
				if !isLit {
					continue
				}
				if outer, isCall := stack[i-1].(*ast.CallExpr); isCall {
					if id, isIdent := outer.Fun.(*ast.Ident); isIdent && id.Name == "durableNamespace" {
						for _, arg := range outer.Args {
							routed = routed || arg == lit
						}
					}
				}
				break
			}
			if !routed {
				t.Errorf("%s: %s calls unix.%s outside durableNamespace", pos, fn.Name.Name, sel.Sel.Name)
			}
			return true
		})
	}
	if seen < 6 {
		t.Fatalf("guard found only %d mutations (stale)", seen)
	}
}
