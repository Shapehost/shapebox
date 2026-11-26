package checkpoint

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"
)

// ckpFunc is one function or method declared in this package's production
// sources, with every package-local name it calls and every external
// primitive (pkg.Name) it references.
type ckpFunc struct {
	recv     string // "Store", "Reader", other type, or "" for a function
	name     string
	calls    map[string]bool // local function names and method names (receiver unknown)
	prims    map[string]bool // "unix.Unlinkat", "os.Remove", "unix.O_CREAT", ...
	lockRefs []string        // positions of .withLocked / .withLockedAfter references
	// pubCreate is the create argument of each ordinaryPublicationFile call.
	pubCreate []string
}

// mutatingPrims are the primitives that change a store directory. A Reader
// method must reach none of them except through the orphan sweep.
var mutatingPrims = []string{
	"unix.Unlinkat", "unix.Renameat", "unix.Renameat2", "unix.Linkat", "unix.Mkdirat", "unix.Symlinkat",
	"unix.Fchmod", "unix.Fchmodat", "unix.Fchown", "unix.Fchownat", "unix.Ftruncate", "unix.Fallocate",
	"unix.Write", "unix.Pwrite", "unix.Pwritev", "unix.O_CREAT", "unix.O_WRONLY", "unix.O_RDWR",
	"os.Remove", "os.RemoveAll", "os.Rename", "os.WriteFile", "os.Mkdir", "os.MkdirAll", "os.Create",
	"os.O_CREATE", "os.O_WRONLY", "os.O_RDWR", "os.Link", "os.Symlink", "os.Chmod", "os.Truncate",
}

func parseCheckpointFuncs(t *testing.T, files map[string][]byte) map[string]*ckpFunc {
	t.Helper()
	out := map[string]*ckpFunc{}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, files[name], 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			f := &ckpFunc{name: fn.Name.Name, calls: map[string]bool{}, prims: map[string]bool{}}
			if fn.Recv != nil && len(fn.Recv.List) == 1 {
				typ := fn.Recv.List[0].Type
				if star, ok := typ.(*ast.StarExpr); ok {
					typ = star.X
				}
				if id, ok := typ.(*ast.Ident); ok {
					f.recv = id.Name
				}
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "ordinaryPublicationFile" && len(x.Args) == 3 {
						arg := string(files[name][fset.Position(x.Args[2].Pos()).Offset:fset.Position(x.Args[2].End()).Offset])
						f.pubCreate = append(f.pubCreate, arg)
					}
				case *ast.Ident:
					// Every local name, called or passed as a value.
					f.calls[x.Name] = true
				case *ast.SelectorExpr:
					if id, ok := x.X.(*ast.Ident); ok && (id.Name == "unix" || id.Name == "os") {
						f.prims[id.Name+"."+x.Sel.Name] = true
						return false
					}
					f.calls[x.Sel.Name] = true
					if x.Sel.Name == "withLocked" || x.Sel.Name == "withLockedAfter" {
						f.lockRefs = append(f.lockRefs, fset.Position(x.Pos()).String())
					}
				}
				return true
			})
			key := f.name
			if f.recv != "" {
				key = f.recv + "." + f.name
			}
			out[key] = f
		}
	}
	return out
}

func checkpointProductionSources(t *testing.T) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = raw
	}
	return files
}

// byName resolves a local name to every declaration it may denote: a function
// of that name and every method of that name on any receiver (the receiver of
// a selector call is not resolved, so this over-approximates).
func byName(funcs map[string]*ckpFunc) map[string][]string {
	idx := map[string][]string{}
	for key, f := range funcs {
		idx[f.name] = append(idx[f.name], key)
	}
	return idx
}

// ownerLockSourceViolations checks the store-side half of CKP-16:
//   - no Store method other than withOwned takes the store lock unowned
//     (withLocked/withLockedAfter are promoted from *Reader);
//   - every Store mutation reaches withOwned through Store methods;
//   - no Reader method reaches a directory-changing primitive except through
//     sweepOrphanTemps, and no Reader method references withOwned or a
//     Store-only method.
func ownerLockSourceViolations(t *testing.T, files map[string][]byte) []string {
	t.Helper()
	funcs := parseCheckpointFuncs(t, files)
	idx := byName(funcs)
	var out []string
	storeMethods := map[string]bool{}
	for _, f := range funcs {
		if f.recv == "Store" {
			storeMethods[f.name] = true
		}
	}
	for key, f := range funcs {
		if f.recv == "Store" && f.name != "withOwned" && len(f.lockRefs) > 0 {
			out = append(out, key+" takes the store lock without the owner proof at "+strings.Join(f.lockRefs, ", "))
		}
	}
	for _, name := range storeMutations {
		seen := map[string]bool{}
		var reaches func(key string) bool
		reaches = func(key string) bool {
			if seen[key] {
				return false
			}
			seen[key] = true
			f := funcs[key]
			if f == nil {
				return false
			}
			if f.calls["withOwned"] {
				return true
			}
			for callee := range f.calls {
				if storeMethods[callee] && reaches("Store."+callee) {
					return true
				}
			}
			return false
		}
		if !reaches("Store." + name) {
			out = append(out, "Store."+name+" does not reach withOwned")
		}
	}
	for _, name := range readerMethods {
		root := "Reader." + name
		if funcs[root] == nil {
			out = append(out, root+" not declared")
			continue
		}
		seen := map[string]bool{}
		var walk func(key string, path []string)
		walk = func(key string, path []string) {
			if seen[key] {
				return
			}
			seen[key] = true
			f := funcs[key]
			path = append(path, key)
			for _, p := range mutatingPrims {
				if f.prims[p] {
					out = append(out, root+" reaches "+p+" via "+strings.Join(path, " -> "))
				}
			}
			for callee := range f.calls {
				if callee == "sweepOrphanTemps" {
					continue // debris repair under the store lock, see withLocked
				}
				if callee == "ordinaryPublicationFile" {
					// Opens an existing stage O_RDWR and adds O_CREAT only
					// when create is true; the opened handle is only
					// stat-checked. Reader paths must pass a literal false.
					for _, arg := range f.pubCreate {
						if arg != "false" {
							out = append(out, root+" may create a publication stage (create="+arg+") via "+strings.Join(path, " -> "))
						}
					}
					continue
				}
				if callee == "withOwned" || storeMethods[callee] && !readerHas(funcs, callee) {
					out = append(out, root+" references Store-only "+callee+" via "+strings.Join(path, " -> "))
					continue
				}
				for _, k := range idx[callee] {
					if funcs[k].recv == "Store" {
						continue
					}
					walk(k, path)
				}
			}
		}
		walk(root, nil)
	}
	sort.Strings(out)
	return out
}

func readerHas(funcs map[string]*ckpFunc, name string) bool { return funcs["Reader."+name] != nil }

// TestStoreMutationsAreOwnedInSource pins CKP-16 in this package's sources: a
// mutation cannot drop its owner re-proof, and a Reader cannot reach a write.
func TestStoreMutationsAreOwnedInSource(t *testing.T) {
	for _, v := range ownerLockSourceViolations(t, checkpointProductionSources(t)) {
		t.Error(v)
	}
}

// TestStoreMutationOwnerSourceGuardRejectsBypasses injects each bypass into
// the real sources and requires the guard to report it.
func TestStoreMutationOwnerSourceGuardRejectsBypasses(t *testing.T) {
	base := checkpointProductionSources(t)
	if v := ownerLockSourceViolations(t, base); len(v) != 0 {
		t.Fatalf("baseline not clean: %v", v)
	}
	for name, tc := range map[string]struct{ file, old, new, want string }{
		"mutation takes the store lock unowned": {"ownership.go",
			"func (s *Store) Retire(ctx context.Context, id, pin string) (Ownership, error) {\n\tvar out Ownership\n\te := s.withOwned(",
			"func (s *Store) Retire(ctx context.Context, id, pin string) (Ownership, error) {\n\tvar out Ownership\n\te := s.withLocked(",
			"Store.Retire takes the store lock without the owner proof"},
		"reader writes a record": {"metadata.go",
			"func (s *Reader) ReadOwnershipMetadata(ctx context.Context, id, pin string) (Manifest, Ownership, error) {",
			"func (s *Reader) ReadOwnershipMetadata(ctx context.Context, id, pin string) (Manifest, Ownership, error) {\n\t_ = unix.Unlinkat(s.fd, id, 0)",
			"Reader.ReadOwnershipMetadata reaches unix.Unlinkat"},
		"reader creates a publication stage": {"collection_ordinary_publication.go",
			"f, err := ordinaryPublicationFile(root, name, false)",
			"f, err := ordinaryPublicationFile(root, name, true)",
			"Reader.ValidateOrdinaryTerminalPublicationStage may create a publication stage (create=true)"},
		"reader calls a writing helper": {"metadata.go",
			"func (s *Reader) ReadOwnershipMetadata(ctx context.Context, id, pin string) (Manifest, Ownership, error) {",
			"func (s *Reader) ReadOwnershipMetadata(ctx context.Context, id, pin string) (Manifest, Ownership, error) {\n\t_ = zzWriteHelper(s.fd)",
			"Reader.ReadOwnershipMetadata reaches unix.O_CREAT via Reader.ReadOwnershipMetadata -> zzWriteHelper"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string][]byte{}
			for k, v := range base {
				files[k] = v
			}
			raw := string(files[tc.file])
			if !strings.Contains(raw, tc.old) {
				t.Fatalf("%s lacks the anchor %q", tc.file, tc.old)
			}
			files[tc.file] = []byte(strings.Replace(raw, tc.old, tc.new, 1))
			files["zz_bypass.go"] = []byte("package checkpoint\n\nimport \"golang.org/x/sys/unix\"\n\nfunc zzWriteHelper(root int) error {\n\t_, e := unix.Openat(root, \"x\", unix.O_CREAT, 0600)\n\treturn e\n}\n")
			found := false
			for _, v := range ownerLockSourceViolations(t, files) {
				if strings.Contains(v, tc.want) {
					found = true
				}
			}
			if !found {
				t.Fatalf("guard missed %s (want %q)", name, tc.want)
			}
		})
	}
}
