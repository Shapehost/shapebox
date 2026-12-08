package hostpath

// Origin analysis behind the SEC-16 host path inventory (see
// inventory_test.go). It type-checks every non-test package below internal/
// and cmd/ for GOOS=linux from `go list -export` data, finds every call of
// path/filepath.Join and path.Join and traces each argument back to its
// origins:
//
//   - constants, package variables and fields of config types (category a);
//   - values the host generated itself: integers, hex encodings, temporary
//     names, fields only ever assigned from category (a)/(b) values
//     (category b);
//   - fields of records decoded from the wire or from disk (struct fields with
//     a json tag, unless the type is listed as config), directory entry names
//     and link targets (category c).
//
// Local variables are followed to every assignment in the function, function
// parameters to every static call site, function results to every return
// statement and unexported struct fields to every assignment and composite
// literal. A category (c) leaf is validated when an accepted validator is
// applied to it: a regular expression whose pattern hostpath.SafePattern
// accepts, a function that only returns such a match, or hostpath.Component,
// hostpath.ID or hostpath.Join. For a record field the validator may be
// anywhere in the analyzed code (the convention is the command's Valid
// method); for a directory entry it must be in the same function.

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const modulePath = "github.com/shapehost/shapebox"

type category string

const (
	catA category = "a" // constants or config
	catB category = "b" // host-generated
	catC category = "c" // untrusted or less-trusted origin
	catU category = "?" // origin not resolved
)

type leaf struct {
	Cat       category
	Kind      string // const, pkgvar, config, numeric, hex, hostgen, field, direntry, readlink, unresolved
	Detail    string
	Validated bool
	Via       string // validator that proved a (c) leaf
	Trail     string // innermost call site the leaf was passed through (diagnostics only)
}

func (l leaf) String() string {
	s := string(l.Cat) + ":" + l.Kind
	if l.Detail != "" {
		s += ":" + l.Detail
	}
	if l.Cat == catC {
		if l.Validated {
			s += "[validated:" + l.Via + "]"
		} else {
			s += "[UNVALIDATED]"
		}
	}
	return s
}

type joinSite struct {
	Pos    token.Position
	Rel    string // file relative to the repo root
	Func   string
	Call   string
	Args   []string
	Leaves []leaf
}

func (s joinSite) Category() category {
	worst := catA
	rank := map[category]int{catA: 0, catB: 1, catC: 2, catU: 3}
	for _, l := range s.Leaves {
		if rank[l.Cat] > rank[worst] {
			worst = l.Cat
		}
	}
	return worst
}

type loadedPkg struct {
	Path  string
	Dir   string
	Files []*ast.File
	Info  *types.Info
	Types *types.Package
}

type funcInfo struct {
	pkg  *loadedPkg
	decl *ast.FuncDecl
	obj  *types.Func
}

type callSite struct {
	pkg    *loadedPkg
	call   *ast.CallExpr
	caller *funcInfo
}

type ifaceCall struct {
	iface *types.Interface
	site  callSite
}

type fieldWrite struct {
	pkg  *loadedPkg
	expr ast.Expr
	fn   *funcInfo
}

type analysis struct {
	root  string
	fset  *token.FileSet
	pkgs  []*loadedPkg
	funcs map[string]*funcInfo    // FullName → declaration
	calls map[string][]callSite   // FullName → static call sites
	field map[*types.Var]string   // field object → "pkg.Type.Field"
	write map[string][]fieldWrite // field key → assigned expressions

	rangeOf    map[*types.Var]ast.Expr // range value variable → ranged expression
	fieldCalls map[string][]callSite   // func-typed field key → calls through it
	ifaceCalls map[string][]ifaceCall  // method name → calls through an interface
	safeRegexp map[string]bool         // package-level regexp vars ("pkg.name") accepted by SafePattern
	safeFunc   map[string]bool         // validator functions (FullName)
	validated  map[string]string       // field key → validator that is applied to it somewhere

	// #655 review: writes the assignment index cannot see.
	addrField map[string]bool             // field key → its address is taken (&x.F): writes through the pointer are not followed
	decoded   map[string]bool             // field key → an exported field of a type passed to a JSON decoder (tag or not)
	convFrom  map[string][]*types.Var     // field key → same-position fields of struct values converted to its type
	escapes   map[string]bool             // FullName → the function is used as a value other than a call argument: its callers are not all known
	callbacks map[string][]callSite       // FullName → calls that pass the function as an argument (followed through the callee's parameter)
	pkgWrites map[*types.Var][]fieldWrite // package-level variable → assignments inside functions

	tables inventoryTables

	used     map[string]bool // table entries that matched
	memo     map[string][]leaf
	visiting map[string]bool
	depth    int
	cut      int // cycles and depth cut-offs seen; results computed across one are not memoized
}

func (a *analysis) remember(key string, before int, out []leaf) {
	if a.cut == before {
		a.memo[key] = out
	}
}

// inventoryTables are the explicit allowlists of categories (a) and (b).
type inventoryTables struct {
	// configTypes lists struct types ("pkg.Type", pkg relative to the module)
	// whose fields are configuration (category a), with the reason.
	configTypes map[string]string
	// configFields lists single fields that are configuration.
	configFields map[string]string
	// hostTypes lists struct types whose fields the host fills itself from
	// validated or host-generated values (category b).
	hostTypes map[string]string
	// hostFields lists single host-generated fields.
	hostFields map[string]string
	// hostFuncs lists functions ("pkg.Func" FullName relative to the module)
	// whose string results are host-generated (category b).
	hostFuncs map[string]string
	// untrustedFields lists fields without a json tag whose value is still
	// less trusted (for example copied from a decoded record).
	untrustedFields map[string]string
	// configPackages lists packages (relative to internal/ or the module)
	// whose record fields are all operator configuration: one-run lab tools
	// whose inputs are compiled-in specifications or the tool's own
	// root-owned plans.
	configPackages map[string]string
	// reviewedValidators lists functions accepted as validators after manual
	// review (multi-component path checks the regexp policy cannot express).
	reviewedValidators map[string]string
	// reviewedFields lists category (c) fields shown validated by review.
	reviewedFields map[string]string
	// reviewedSites lists join sites ("func|call") whose remaining unresolved
	// or unvalidated leaves were reviewed by hand. The entry pins exactly
	// those leaves: a site whose set changes (a new caller, a new argument)
	// fails the guard again.
	reviewedSites map[string]reviewedSite
}

type reviewedSite struct {
	why    string
	leaves []string
}

var loaded struct {
	sync.Mutex
	m map[string]*analysis
}

// loadAnalysis analyzes the packages matching patterns below root (a module
// root); results are cached per root.
func loadAnalysis(root string, t inventoryTables, patterns ...string) (*analysis, error) {
	loaded.Lock()
	defer loaded.Unlock()
	if a, ok := loaded.m[root]; ok {
		return a, nil
	}
	if len(patterns) == 0 {
		patterns = []string{"./internal/...", "./cmd/..."}
	}
	a, err := newAnalysis(root, t, patterns)
	if err != nil {
		return nil, err
	}
	if loaded.m == nil {
		loaded.m = map[string]*analysis{}
	}
	loaded.m[root] = a
	return a, nil
}

type listedPkg struct {
	ImportPath string
	Dir        string
	Export     string
	GoFiles    []string
	Standard   bool
	Error      *struct{ Err string }
}

func newAnalysis(root string, t inventoryTables, patterns []string) (*analysis, error) {
	cmd := exec.Command("go", append([]string{"list", "-deps", "-export", "-json=ImportPath,Dir,Export,GoFiles,Standard,Error"}, patterns...)...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w", err)
	}
	exports := map[string]string{}
	var mine []listedPkg
	dec := json.NewDecoder(strings.NewReader(string(out)))
	for dec.More() {
		var p listedPkg
		if err := dec.Decode(&p); err != nil {
			return nil, err
		}
		if p.Error != nil {
			return nil, fmt.Errorf("%s: %s", p.ImportPath, p.Error.Err)
		}
		exports[p.ImportPath] = p.Export
		if strings.HasPrefix(p.ImportPath, modulePath+"/") {
			mine = append(mine, p)
		}
	}
	a := &analysis{
		root: root, fset: token.NewFileSet(), funcs: map[string]*funcInfo{}, calls: map[string][]callSite{},
		field: map[*types.Var]string{}, write: map[string][]fieldWrite{}, safeRegexp: map[string]bool{},
		rangeOf: map[*types.Var]ast.Expr{}, ifaceCalls: map[string][]ifaceCall{}, fieldCalls: map[string][]callSite{},
		safeFunc: map[string]bool{}, validated: map[string]string{}, tables: t, used: map[string]bool{}, memo: map[string][]leaf{}, visiting: map[string]bool{},
		addrField: map[string]bool{}, decoded: map[string]bool{}, convFrom: map[string][]*types.Var{}, escapes: map[string]bool{}, callbacks: map[string][]callSite{}, pkgWrites: map[*types.Var][]fieldWrite{},
	}
	lookup := func(path string) (io.ReadCloser, error) {
		f, ok := exports[path]
		if !ok || f == "" {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(f)
	}
	for _, p := range mine {
		lp := &loadedPkg{Path: p.ImportPath, Dir: p.Dir}
		for _, f := range p.GoFiles {
			af, err := parser.ParseFile(a.fset, filepath.Join(p.Dir, f), nil, parser.ParseComments)
			if err != nil {
				return nil, err
			}
			lp.Files = append(lp.Files, af)
		}
		lp.Info = &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
		conf := types.Config{Importer: importer.ForCompiler(a.fset, "gc", lookup)}
		tp, err := conf.Check(p.ImportPath, a.fset, lp.Files, lp.Info)
		if err != nil {
			return nil, fmt.Errorf("type-check %s: %w", p.ImportPath, err)
		}
		lp.Types = tp
		a.pkgs = append(a.pkgs, lp)
	}
	a.index()
	return a, nil
}

func short(path string) string {
	return strings.TrimPrefix(strings.TrimPrefix(path, modulePath+"/"), "internal/")
}

func (a *analysis) nameFields(p *types.Package, seen map[*types.Package]bool) {
	if p == nil || seen[p] {
		return
	}
	seen[p] = true
	for _, n := range p.Scope().Names() {
		tn, ok := p.Scope().Lookup(n).(*types.TypeName)
		if !ok {
			continue
		}
		if st, ok := tn.Type().Underlying().(*types.Struct); ok {
			for i := 0; i < st.NumFields(); i++ {
				a.field[st.Field(i)] = short(p.Path()) + "." + n + "." + st.Field(i).Name()
			}
		}
	}
	for _, i := range p.Imports() {
		if strings.HasPrefix(i.Path(), modulePath+"/") {
			a.nameFields(i, seen)
		}
	}
}

func (a *analysis) fieldKey(v *types.Var) string {
	if k, ok := a.field[v]; ok {
		return k
	}
	pos := a.fset.Position(v.Pos())
	pkg := ""
	if v.Pkg() != nil {
		pkg = short(v.Pkg().Path())
	}
	return fmt.Sprintf("%s.<anon:%s:%d>.%s", pkg, filepath.Base(pos.Filename), pos.Line, v.Name())
}

func funcKey(f *types.Func) string { return shortName(f.Origin().FullName()) }

func shortName(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, modulePath+"/internal/", ""), modulePath+"/", "")
}

// stringish reports whether values of t can carry path text: a string, or a
// slice, array, map or pointer of such. Struct values are followed through
// their fields only.
func stringish(t types.Type) bool {
	if t == nil {
		return true
	}
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Info()&types.IsString != 0 || u.Kind() == types.UntypedNil
	case *types.Slice:
		return stringish(u.Elem())
	case *types.Array:
		return stringish(u.Elem())
	case *types.Map:
		return stringish(u.Key()) || stringish(u.Elem())
	case *types.Pointer:
		return stringish(u.Elem())
	}
	return false
}

func (a *analysis) index() {
	seen := map[*types.Package]bool{}
	for _, p := range a.pkgs {
		a.nameFields(p.Types, seen)
	}
	for _, p := range a.pkgs {
		for _, f := range p.Files {
			for _, d := range f.Decls {
				switch d := d.(type) {
				case *ast.FuncDecl:
					if o, ok := p.Info.Defs[d.Name].(*types.Func); ok {
						a.funcs[funcKey(o)] = &funcInfo{pkg: p, decl: d, obj: o}
					}
				case *ast.GenDecl:
					a.indexRegexps(p, d)
					ast.Inspect(d, func(n ast.Node) bool {
						switch n := n.(type) {
						case *ast.CompositeLit:
							a.indexLiteral(p, nil, n)
						case *ast.CallExpr:
							if fn := calledFunc(p.Info, n); fn != nil {
								k := funcKey(fn)
								a.calls[k] = append(a.calls[k], callSite{pkg: p, call: n})
							}
						}
						return true
					})
				}
			}
		}
	}
	for _, p := range a.pkgs {
		for _, f := range p.Files {
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				fi := a.funcs[funcKey(p.Info.Defs[fd.Name].(*types.Func))]
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.CallExpr:
						if s, ok := ast.Unparen(n.Fun).(*ast.SelectorExpr); ok {
							if sel := p.Info.Selections[s]; sel != nil && sel.Kind() == types.FieldVal {
								k := a.fieldKey(sel.Obj().(*types.Var))
								a.fieldCalls[k] = append(a.fieldCalls[k], callSite{pkg: p, call: n, caller: fi})
							}
						}
						if fn := calledFunc(p.Info, n); fn != nil {
							k := funcKey(fn)
							a.calls[k] = append(a.calls[k], callSite{pkg: p, call: n, caller: fi})
							if sig, ok := fn.Type().(*types.Signature); ok && sig.Recv() != nil {
								if it, ok := sig.Recv().Type().Underlying().(*types.Interface); ok {
									a.ifaceCalls[fn.Name()] = append(a.ifaceCalls[fn.Name()], ifaceCall{it, callSite{pkg: p, call: n, caller: fi}})
								}
							}
						}
					case *ast.RangeStmt:
						if id, ok := n.Value.(*ast.Ident); ok {
							if v, ok := p.Info.Defs[id].(*types.Var); ok {
								a.rangeOf[v] = n.X
							}
						}
					case *ast.AssignStmt:
						for i, l := range n.Lhs {
							// x.F[k] = v: k (and a string v) are writes to F.
							ix, ok := l.(*ast.IndexExpr)
							if !ok {
								continue
							}
							if s, ok := ast.Unparen(ix.X).(*ast.SelectorExpr); ok {
								if sel := p.Info.Selections[s]; sel != nil && sel.Kind() == types.FieldVal {
									k := a.fieldKey(sel.Obj().(*types.Var))
									if stringish(p.Info.Types[ix.Index].Type) {
										a.write[k] = append(a.write[k], fieldWrite{p, ix.Index, fi})
									}
									if len(n.Lhs) == len(n.Rhs) && stringish(p.Info.Types[n.Rhs[i]].Type) {
										a.write[k] = append(a.write[k], fieldWrite{p, n.Rhs[i], fi})
									}
								}
							}
						}
						if len(n.Lhs) == len(n.Rhs) {
							for i, l := range n.Lhs {
								if s, ok := l.(*ast.SelectorExpr); ok {
									if sel := p.Info.Selections[s]; sel != nil && sel.Kind() == types.FieldVal {
										k := a.fieldKey(sel.Obj().(*types.Var))
										a.write[k] = append(a.write[k], fieldWrite{p, n.Rhs[i], fi})
									}
								}
							}
						}
					case *ast.CompositeLit:
						a.indexLiteral(p, fi, n)
					}
					return true
				})
			}
		}
	}
	a.indexHiddenWrites()
	// Validator functions: a function with one string parameter whose body is
	// `return <accepted validator>(param)` (possibly negated or combined with
	// &&), for example guestfile.ValidName or guestexecjob.ValidID.
	for changed := true; changed; {
		changed = false
		for k, f := range a.funcs {
			if a.safeFunc[k] || f.decl.Body == nil || len(f.decl.Body.List) != 1 {
				continue
			}
			r, ok := f.decl.Body.List[0].(*ast.ReturnStmt)
			if !ok || len(r.Results) != 1 {
				continue
			}
			sig := f.obj.Type().(*types.Signature)
			if sig.Params().Len() != 1 {
				continue
			}
			param := sig.Params().At(0)
			if a.validatesObject(f.pkg, r.Results[0], param) {
				a.safeFunc[k] = true
				changed = true
			}
		}
	}
	for _, k := range []string{"hostpath.Component", "hostpath.ID", "hostpath.Join"} {
		a.safeFunc[k] = true
	}
	for k := range a.tables.reviewedValidators {
		a.safeFunc[k] = true
	}
	// Record fields with an accepted validator applied somewhere, whose
	// verdict decides a refusal there (#655 review: an inverted or discarded
	// verdict does not count).
	for _, p := range a.pkgs {
		for _, f := range p.Files {
			inspectStack(f, func(n ast.Node, stack []ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				via := a.validatorName(p, c)
				if via == "" || !a.checked(p.Info, calledFunc(p.Info, c), stack) {
					return true
				}
				mark := func(e ast.Expr) {
					if s, ok := ast.Unparen(e).(*ast.SelectorExpr); ok {
						if sel := p.Info.Selections[s]; sel != nil && sel.Kind() == types.FieldVal {
							k := a.fieldKey(sel.Obj().(*types.Var))
							if _, ok := a.validated[k]; !ok {
								a.validated[k] = via
							}
						}
					}
				}
				for _, arg := range c.Args {
					mark(arg)
					// for _, id := range []string{s.A, s.B} { re.MatchString(id) }
					if id, ok := ast.Unparen(arg).(*ast.Ident); ok {
						if v, ok := p.Info.Uses[id].(*types.Var); ok {
							if cl, ok := a.rangeOf[v].(*ast.CompositeLit); ok {
								for _, el := range cl.Elts {
									mark(el)
								}
							}
						}
					}
				}
				return true
			})
		}
	}
	a.propagateEquality()
}

type equality struct {
	field string
	other ast.Expr
	c     ctx
}

// propagateEquality marks a record field validated when the code compares it
// (== or !=) with a validated field or with an expression over a local
// variable the same function validates, for example `c.SnapshotID ==
// c.Source.SnapshotID` or `in.ExecID != parts[0]`.
func (a *analysis) propagateEquality() {
	var edges []equality
	keys := make([]string, 0, len(a.funcs))
	for k := range a.funcs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		f := a.funcs[k]
		if f.decl.Body == nil {
			continue
		}
		c := ctx{f.pkg, f}
		// Polarity: +1 where a true expression means "valid" (a bool return),
		// -1 where it means "refuse" (an if condition). x == y validates x
		// under +1, x != y under -1; ! flips, && and || keep the polarity.
		var walk func(e ast.Expr, pol int)
		walk = func(e ast.Expr, pol int) {
			switch x := ast.Unparen(e).(type) {
			case *ast.UnaryExpr:
				if x.Op == token.NOT {
					walk(x.X, -pol)
				}
			case *ast.BinaryExpr:
				switch x.Op {
				case token.LAND, token.LOR:
					// In a refusing condition each operand of || alone
					// forces the refusal, an operand of && does not; in a
					// bool return it is the other way round (#655 review).
					if (x.Op == token.LOR) == (pol < 0) {
						walk(x.X, pol)
						walk(x.Y, pol)
					}
				case token.EQL, token.NEQ:
					if (x.Op == token.EQL) != (pol > 0) {
						return
					}
					for _, pair := range [][2]ast.Expr{{x.X, x.Y}, {x.Y, x.X}} {
						if s, ok := ast.Unparen(pair[0]).(*ast.SelectorExpr); ok {
							if sel := f.pkg.Info.Selections[s]; sel != nil && sel.Kind() == types.FieldVal {
								edges = append(edges, equality{a.fieldKey(sel.Obj().(*types.Var)), pair[1], c})
							}
						}
					}
				}
			}
		}
		returnsBool := false
		if r := f.obj.Type().(*types.Signature).Results(); r.Len() == 1 {
			if b, ok := r.At(0).Type().Underlying().(*types.Basic); ok && b.Kind() == types.Bool {
				returnsBool = true
			}
		}
		ast.Inspect(f.decl.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.IfStmt:
				walk(n.Cond, -1)
			case *ast.ReturnStmt:
				if returnsBool && len(n.Results) == 1 {
					walk(n.Results[0], +1)
				}
			}
			return true
		})
	}
	local := map[*types.Var]string{}
	for changed := true; changed; {
		changed = false
		for _, e := range edges {
			if _, ok := a.validated[e.field]; ok {
				continue
			}
			via := ""
			if s, ok := ast.Unparen(e.other).(*ast.SelectorExpr); ok {
				if sel := e.c.pkg.Info.Selections[s]; sel != nil && sel.Kind() == types.FieldVal {
					if v, ok := a.validated[a.fieldKey(sel.Obj().(*types.Var))]; ok {
						via = "equal to " + a.fieldKey(sel.Obj().(*types.Var)) + " (" + v + ")"
					}
				}
			}
			if v := rootVar(e.c.pkg.Info, e.other); via == "" && v != nil {
				// The compared expression itself must be what the validator
				// checked: parts[0] is not validated by a check of parts[1]
				// (#655 review).
				r := ""
				if id, ok := ast.Unparen(e.other).(*ast.Ident); ok && e.c.pkg.Info.Uses[id] == v {
					seen := false
					if r, seen = local[v]; !seen {
						r = a.validatedInFunc(e.c, v)
						local[v] = r
					}
				} else {
					r = a.validatedExprInFunc(e.c, e.other)
				}
				if r != "" {
					via = "equal to validated " + types.ExprString(e.other) + " (" + r + ")"
				}
			}
			if via != "" {
				a.validated[e.field] = via
				changed = true
			}
		}
	}
}

func (a *analysis) indexLiteral(p *loadedPkg, fi *funcInfo, n *ast.CompositeLit) {
	t := p.Info.Types[n].Type
	if t == nil {
		return
	}
	if pt, ok := t.(*types.Pointer); ok {
		t = pt.Elem()
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return
	}
	for i, e := range n.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok {
				if v, ok := p.Info.Uses[id].(*types.Var); ok && v.IsField() {
					k := a.fieldKey(v)
					a.write[k] = append(a.write[k], fieldWrite{p, kv.Value, fi})
				}
			}
		} else if i < st.NumFields() {
			k := a.fieldKey(st.Field(i))
			a.write[k] = append(a.write[k], fieldWrite{p, e, fi})
		}
	}
}

func (a *analysis) indexRegexps(p *loadedPkg, d *ast.GenDecl) {
	if d.Tok != token.VAR {
		return
	}
	for _, s := range d.Specs {
		vs := s.(*ast.ValueSpec)
		for i, name := range vs.Names {
			if i >= len(vs.Values) {
				continue
			}
			c, ok := vs.Values[i].(*ast.CallExpr)
			if !ok || len(c.Args) != 1 {
				continue
			}
			fn := calledFunc(p.Info, c)
			if fn == nil || fn.Pkg() == nil || fn.Pkg().Path() != "regexp" || fn.Name() != "MustCompile" {
				continue
			}
			tv := p.Info.Types[c.Args[0]]
			if tv.Value == nil || tv.Value.Kind() != constant.String {
				continue
			}
			re, err := regexp.Compile(constant.StringVal(tv.Value))
			if err == nil && SafePattern(re) == nil {
				a.safeRegexp[short(p.Path)+"."+name.Name] = true
			}
		}
	}
}

func calledFunc(info *types.Info, c *ast.CallExpr) *types.Func {
	switch f := ast.Unparen(c.Fun).(type) {
	case *ast.Ident:
		fn, _ := info.Uses[f].(*types.Func)
		return fn
	case *ast.SelectorExpr:
		fn, _ := info.Uses[f.Sel].(*types.Func)
		return fn
	case *ast.IndexExpr: // generic instantiation
		if id, ok := f.X.(*ast.Ident); ok {
			fn, _ := info.Uses[id].(*types.Func)
			return fn
		}
	}
	return nil
}

// validatorName returns the accepted validator a call applies, or "".
func (a *analysis) validatorName(p *loadedPkg, c *ast.CallExpr) string {
	fn := calledFunc(p.Info, c)
	if fn == nil {
		return ""
	}
	if fn.Pkg() != nil && fn.Pkg().Path() == "regexp" && (fn.Name() == "MatchString" || fn.Name() == "FindStringSubmatch") {
		s, ok := ast.Unparen(c.Fun).(*ast.SelectorExpr)
		if !ok {
			return ""
		}
		var obj types.Object
		switch x := ast.Unparen(s.X).(type) {
		case *ast.Ident:
			obj = p.Info.Uses[x]
		case *ast.SelectorExpr:
			obj = p.Info.Uses[x.Sel]
		}
		if v, ok := obj.(*types.Var); ok && v.Pkg() != nil && v.Parent() == v.Pkg().Scope() {
			k := short(v.Pkg().Path()) + "." + v.Name()
			if a.safeRegexp[k] {
				return "regexp " + k
			}
		}
		return ""
	}
	if k := funcKey(fn); a.safeFunc[k] {
		if _, ok := a.tables.reviewedValidators[k]; ok {
			a.used["reviewedValidators "+k] = true
		}
		return k
	}
	return ""
}

// validatesObject reports whether e is an accepted validator applied to obj.
func (a *analysis) validatesObject(p *loadedPkg, e ast.Expr, obj types.Object) bool {
	switch x := ast.Unparen(e).(type) {
	case *ast.BinaryExpr:
		if x.Op == token.LAND {
			return a.validatesObject(p, x.X, obj) || a.validatesObject(p, x.Y, obj)
		}
	case *ast.CallExpr:
		if a.validatorName(p, x) == "" {
			return false
		}
		for _, arg := range x.Args {
			if id, ok := ast.Unparen(arg).(*ast.Ident); ok && p.Info.Uses[id] == obj {
				return true
			}
		}
	}
	return false
}

// --- origin tracing -------------------------------------------------------

type ctx struct {
	pkg *loadedPkg
	fn  *funcInfo
}

const maxDepth = 24

func (a *analysis) origins(c ctx, e ast.Expr) []leaf {
	if a.depth > maxDepth {
		a.cut++
		return []leaf{{Cat: catU, Kind: "unresolved", Detail: "depth"}}
	}
	a.depth++
	defer func() { a.depth-- }()
	info := c.pkg.Info
	tv := info.Types[e]
	if tv.Value != nil {
		return []leaf{{Cat: catA, Kind: "const"}}
	}
	if tv.Type != nil {
		if b, ok := tv.Type.Underlying().(*types.Basic); ok && b.Info()&(types.IsInteger|types.IsBoolean) != 0 {
			return []leaf{{Cat: catB, Kind: "numeric"}}
		}
	}
	switch x := e.(type) {
	case *ast.ParenExpr:
		return a.origins(c, x.X)
	case *ast.StarExpr:
		return a.origins(c, x.X)
	case *ast.UnaryExpr:
		if x.Op == token.ARROW {
			// A value received from a channel: the sends are not followed.
			return []leaf{{Cat: catU, Kind: "unresolved", Detail: "channel receive " + types.ExprString(x.X)}}
		}
		return a.origins(c, x.X)
	case *ast.BinaryExpr:
		return append(a.origins(c, x.X), a.origins(c, x.Y)...)
	case *ast.IndexExpr:
		return a.origins(c, x.X)
	case *ast.SliceExpr:
		return a.origins(c, x.X)
	case *ast.Ident:
		return a.identOrigins(c, x)
	case *ast.SelectorExpr:
		if sel := info.Selections[x]; sel != nil && sel.Kind() == types.FieldVal {
			// A field of a package-level table (compile-time layout).
			if base := pkgVarBase(info, x.X); base != nil {
				return []leaf{{Cat: catA, Kind: "pkgvar", Detail: short(base.Pkg().Path()) + "." + base.Name() + "." + x.Sel.Name}}
			}
			return a.fieldOrigins(sel.Obj().(*types.Var))
		}
		if v, ok := info.Uses[x.Sel].(*types.Var); ok && v.Pkg() != nil && v.Parent() == v.Pkg().Scope() {
			return a.pkgVarOrigins(v)
		}
	case *ast.CallExpr:
		return a.callOrigins(c, x)
	case *ast.CompositeLit:
		var out []leaf
		isMap := false
		if tv.Type != nil {
			_, isMap = tv.Type.Underlying().(*types.Map)
		}
		for _, el := range x.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				if isMap && stringish(info.Types[kv.Key].Type) {
					out = append(out, a.origins(c, kv.Key)...)
				}
				el = kv.Value
			}
			if stringish(info.Types[el].Type) {
				out = append(out, a.origins(c, el)...)
			}
		}
		return out
	}
	return []leaf{{Cat: catU, Kind: "unresolved", Detail: fmt.Sprintf("%T %s", e, types.ExprString(e))}}
}

func (a *analysis) identOrigins(c ctx, x *ast.Ident) []leaf {
	o := c.pkg.Info.Uses[x]
	if o == nil {
		o = c.pkg.Info.Defs[x]
	}
	if _, ok := o.(*types.Nil); ok {
		return nil
	}
	v, ok := o.(*types.Var)
	if !ok {
		return []leaf{{Cat: catU, Kind: "unresolved", Detail: "ident " + x.Name}}
	}
	if v.Pkg() != nil && v.Parent() == v.Pkg().Scope() {
		return a.pkgVarOrigins(v)
	}
	if c.fn == nil || c.fn.decl.Body == nil {
		return []leaf{{Cat: catU, Kind: "unresolved", Detail: "no function for " + x.Name}}
	}
	key := fmt.Sprintf("var %s %d", funcKey(c.fn.obj), v.Pos())
	if r, ok := a.memo[key]; ok {
		return r
	}
	if a.visiting[key] {
		a.cut++
		return nil
	}
	a.visiting[key] = true
	defer delete(a.visiting, key)
	before := a.cut
	var out, paramLeaves []leaf
	// Parameters of the declared function: follow every static call site,
	// and (below) every assignment to the parameter inside the function, so
	// `name = c.Name` after the call is not lost (#655 review).
	sig := c.fn.obj.Type().(*types.Signature)
	isParam := false
	for i := 0; i < sig.Params().Len(); i++ {
		if sig.Params().At(i) == v {
			paramLeaves, isParam = a.paramOrigins(c.fn, i, sig), true
			break
		}
	}
	if !isParam && sig.Recv() == v {
		out = []leaf{{Cat: catU, Kind: "unresolved", Detail: "receiver " + v.Name()}}
		a.remember(key, before, out)
		return out
	}
	found := false
	inspectStack(c.fn.decl.Body, func(n ast.Node, stack []ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			for i, l := range n.Lhs {
				// m[k] = x: the key and the element are origins of m.
				if ix, ok := l.(*ast.IndexExpr); ok {
					if id, ok := ast.Unparen(ix.X).(*ast.Ident); ok && c.pkg.Info.Uses[id] == v {
						found = true
						if stringish(c.pkg.Info.Types[ix.Index].Type) {
							out = append(out, a.origins(c, ix.Index)...)
						}
						if len(n.Lhs) == len(n.Rhs) && stringish(c.pkg.Info.Types[n.Rhs[i]].Type) {
							out = append(out, a.origins(c, n.Rhs[i])...)
						}
					}
					continue
				}
				id, ok := l.(*ast.Ident)
				if !ok || (c.pkg.Info.Defs[id] != v && c.pkg.Info.Uses[id] != v) {
					continue
				}
				found = true
				if len(n.Lhs) == len(n.Rhs) {
					out = append(out, a.origins(c, n.Rhs[i])...)
				} else if len(n.Rhs) == 1 {
					out = append(out, a.tupleOrigins(c, n.Rhs[0], i)...)
				}
			}
		case *ast.ValueSpec:
			for i, id := range n.Names {
				if c.pkg.Info.Defs[id] != v {
					continue
				}
				found = true
				if len(n.Values) == len(n.Names) {
					out = append(out, a.origins(c, n.Values[i])...)
				} else if len(n.Values) == 1 {
					out = append(out, a.tupleOrigins(c, n.Values[0], i)...)
				}
			}
		case *ast.RangeStmt:
			for i, l := range []ast.Expr{n.Key, n.Value} {
				id, ok := l.(*ast.Ident)
				if !ok || (c.pkg.Info.Defs[id] != v && c.pkg.Info.Uses[id] != v) {
					continue
				}
				found = true
				if i == 0 {
					if t := c.pkg.Info.Types[n.X].Type; t != nil {
						switch t.Underlying().(type) {
						case *types.Chan:
							// The sends are not followed (#655 review).
							out = append(out, leaf{Cat: catU, Kind: "unresolved", Detail: "channel receive " + types.ExprString(n.X)})
							continue
						case *types.Map, *types.Signature:
							// Map keys and iterator values are followed
							// below (#655 review).
						default:
							out = append(out, leaf{Cat: catB, Kind: "numeric"})
							continue
						}
					}
				}
				// Ranging a map literal: the key variable takes the keys, the
				// value variable the values.
				if cl, ok := ast.Unparen(n.X).(*ast.CompositeLit); ok {
					if t := c.pkg.Info.Types[cl].Type; t != nil {
						if _, ok := t.Underlying().(*types.Map); ok {
							for _, el := range cl.Elts {
								if kv, ok := el.(*ast.KeyValueExpr); ok {
									if i == 0 {
										out = append(out, a.origins(c, kv.Key)...)
									} else if stringish(c.pkg.Info.Types[kv.Value].Type) {
										out = append(out, a.origins(c, kv.Value)...)
									}
								}
							}
							continue
						}
					}
				}
				out = append(out, a.origins(c, n.X)...)
			}
		case *ast.UnaryExpr:
			// &v: writes through the pointer are not followed (#655 review).
			if id, ok := ast.Unparen(n.X).(*ast.Ident); ok && n.Op == token.AND && c.pkg.Info.Uses[id] == v && stringish(v.Type()) {
				found = true
				out = append(out, a.addressOrigins(c, v, stack))
			}
		case *ast.FuncLit:
			i := 0
			for _, f := range n.Type.Params.List {
				for _, id := range f.Names {
					if c.pkg.Info.Defs[id] == v {
						found = true
						out = append(out, a.closureParamOrigins(c, n, i, v)...)
					}
					i++
				}
				if len(f.Names) == 0 {
					i++
				}
			}
		}
		return true
	})
	if !found && !isParam {
		out = []leaf{{Cat: catU, Kind: "unresolved", Detail: "no assignment to " + v.Name()}}
	}
	// A directory entry name is validated when the function applies an
	// accepted validator to the variable that holds it.
	for i := range out {
		if out[i].Cat == catC && !out[i].Validated && out[i].Kind != "field" {
			if via := a.validatedInFunc(c, v); via != "" {
				out[i].Validated, out[i].Via = true, via
			}
		}
	}
	out = append(paramLeaves, out...)
	a.remember(key, before, out)
	return out
}

// validatedInFunc returns the validator whose checked verdict covers v (or v
// with a constant affix trimmed, see isValidatedForm) in v's function.
func (a *analysis) validatedInFunc(c ctx, v *types.Var) string {
	return a.validatedInFuncDepth(c, v, 0)
}

func (a *analysis) validatedInFuncDepth(c ctx, v *types.Var, depth int) string {
	if c.fn == nil || c.fn.decl.Body == nil || depth > 4 {
		return ""
	}
	via := ""
	inspectStack(c.fn.decl, func(n ast.Node, stack []ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || via != "" {
			return via == ""
		}
		if name := a.validatorName(c.pkg, call); name != "" {
			if !a.checked(c.pkg.Info, calledFunc(c.pkg.Info, call), stack) {
				return true
			}
			for _, arg := range call.Args {
				if isValidatedForm(c.pkg.Info, arg, v) {
					via = name
				}
			}
			return true
		}
		// Passed unchanged to a module function that validates that parameter.
		fn := calledFunc(c.pkg.Info, call)
		if fn == nil {
			return true
		}
		f, ok := a.funcs[funcKey(fn)]
		if !ok || f.decl.Body == nil {
			return true
		}
		sig := f.obj.Type().(*types.Signature)
		// A helper that returns a verdict must have it checked here; one
		// without results refuses by panicking or exiting.
		if sig.Results().Len() > 0 && !a.checked(c.pkg.Info, fn, stack) {
			return true
		}
		for j, arg := range call.Args {
			if id, ok := ast.Unparen(arg).(*ast.Ident); ok && c.pkg.Info.Uses[id] == v && j < sig.Params().Len() {
				if r := a.validatedInFuncDepth(ctx{f.pkg, f}, sig.Params().At(j), depth+1); r != "" {
					via = r + " in " + funcKey(f.obj)
				}
			}
		}
		return true
	})
	return via
}

// isValidatedForm reports whether a validator applied to e validates v: e is
// v itself, a conversion of it, or v with a constant prefix or suffix trimmed
// (strings.TrimSuffix(name, ".json")). A slice, an index or a split of v is
// not: validating name[:32] or strings.Split(name, "/")[0] says nothing
// about the rest of name (#655 review).
func isValidatedForm(info *types.Info, e ast.Expr, v *types.Var) bool {
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		return info.Uses[x] == v
	case *ast.CallExpr:
		if tv := info.Types[x.Fun]; tv.IsType() && len(x.Args) == 1 {
			return isValidatedForm(info, x.Args[0], v)
		}
		if fn := calledFunc(info, x); fn != nil && len(x.Args) == 2 {
			switch fn.Origin().FullName() {
			case "strings.TrimSuffix", "strings.TrimPrefix":
				return info.Types[x.Args[1]].Value != nil && isValidatedForm(info, x.Args[0], v)
			}
		}
	}
	return false
}

// validatedExprInFunc returns the validator whose checked verdict covers
// exactly the expression e in c's function.
func (a *analysis) validatedExprInFunc(c ctx, e ast.Expr) string {
	if c.fn == nil || c.fn.decl.Body == nil {
		return ""
	}
	want, root := types.ExprString(ast.Unparen(e)), rootVar(c.pkg.Info, e)
	via := ""
	inspectStack(c.fn.decl, func(n ast.Node, stack []ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || via != "" {
			return via == ""
		}
		if name := a.validatorName(c.pkg, call); name != "" && a.checked(c.pkg.Info, calledFunc(c.pkg.Info, call), stack) {
			for _, arg := range call.Args {
				if types.ExprString(ast.Unparen(arg)) == want && rootVar(c.pkg.Info, arg) == root {
					via = name
				}
			}
		}
		return true
	})
	return via
}

// rootVar returns the local variable e is derived from (v, v[i], v[i:j] or a
// pass-through function of v).
func rootVar(info *types.Info, e ast.Expr) *types.Var {
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		if v, ok := info.Uses[x].(*types.Var); ok && !v.IsField() && v.Pkg() != nil && v.Parent() != v.Pkg().Scope() {
			return v
		}
	case *ast.IndexExpr:
		return rootVar(info, x.X)
	case *ast.SliceExpr:
		return rootVar(info, x.X)
	case *ast.CallExpr:
		if fn := calledFunc(info, x); fn != nil && passThrough[fn.Origin().FullName()] && len(x.Args) > 0 {
			return rootVar(info, x.Args[0])
		}
	}
	return nil
}

// pkgVarBase returns the package-level variable a selector chain starts at.
func pkgVarBase(info *types.Info, e ast.Expr) *types.Var {
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		if v, ok := info.Uses[x].(*types.Var); ok && v.Pkg() != nil && v.Parent() == v.Pkg().Scope() {
			return v
		}
	case *ast.SelectorExpr:
		if v, ok := info.Uses[x.Sel].(*types.Var); ok && !v.IsField() && v.Pkg() != nil && v.Parent() == v.Pkg().Scope() {
			return v
		}
		if sel := info.Selections[x]; sel != nil && sel.Kind() == types.FieldVal {
			return pkgVarBase(info, x.X)
		}
	}
	return nil
}

// enclosing returns the chain of nodes from root down to target.
func enclosing(root ast.Node, target ast.Node) []ast.Node {
	var stack, found []ast.Node
	ast.Inspect(root, func(n ast.Node) bool {
		if found != nil {
			return false
		}
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		if n == target {
			found = append([]ast.Node(nil), stack...)
			return false
		}
		return true
	})
	return found
}

var walkFuncs = map[string]bool{"path/filepath.WalkDir": true, "path/filepath.Walk": true, "io/fs.WalkDir": true}

// closureParamOrigins follows parameter i of the function literal lit: to
// the calls of the local variable the literal is assigned to, to the calls of
// the parameter of the module function it is passed to, or, for a walk
// callback, to the walk root plus a directory entry leaf.
func (a *analysis) closureParamOrigins(c ctx, lit *ast.FuncLit, i int, v *types.Var) []leaf {
	chain := enclosing(c.fn.decl.Body, lit)
	// A literal whose callers cannot be followed (stored in a field or passed
	// on) is an entry point: its parameter must be validated in the
	// enclosing function, as for an exported entry with no static caller.
	unresolved := []leaf{{Cat: catC, Kind: "entry", Detail: "closure parameter " + v.Name() + " in " + funcKey(c.fn.obj)}}
	if via := a.validatedInFunc(c, v); via != "" {
		unresolved[0].Validated, unresolved[0].Via = true, via
	}
	if len(chain) < 2 {
		return unresolved
	}
	info := c.pkg.Info
	var out []leaf
	callsOf := func(fv types.Object, body ast.Node, cc ctx) bool {
		any := false
		ast.Inspect(body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && cc.pkg.Info.Uses[id] == fv && i < len(call.Args) {
				any = true
				out = append(out, a.origins(cc, call.Args[i])...)
			}
			return true
		})
		return any
	}
	switch p := chain[len(chain)-2].(type) {
	case *ast.KeyValueExpr:
		// T{field: func(...) {...}}: follow the calls through the field.
		if len(chain) >= 3 {
			if id, ok := p.Key.(*ast.Ident); ok {
				if fv, ok := info.Uses[id].(*types.Var); ok && fv.IsField() {
					if sites := a.fieldCalls[a.fieldKey(fv)]; len(sites) > 0 {
						for _, s := range sites {
							if i < len(s.call.Args) {
								out = append(out, a.origins(ctx{s.pkg, s.caller}, s.call.Args[i])...)
							}
						}
						return out
					}
				}
			}
		}
	case *ast.AssignStmt:
		for j, r := range p.Rhs {
			if r == lit && j < len(p.Lhs) {
				if id, ok := p.Lhs[j].(*ast.Ident); ok {
					fv := info.Defs[id]
					if fv == nil {
						fv = info.Uses[id]
					}
					if fv != nil && callsOf(fv, c.fn.decl.Body, c) {
						return out
					}
				}
			}
		}
	case *ast.ValueSpec:
		for j, r := range p.Values {
			if r == lit && j < len(p.Names) {
				if fv := info.Defs[p.Names[j]]; fv != nil && callsOf(fv, c.fn.decl.Body, c) {
					return out
				}
			}
		}
	case *ast.CallExpr:
		fn := calledFunc(info, p)
		if fn == nil {
			return unresolved
		}
		if walkFuncs[fn.Origin().FullName()] && len(p.Args) == 2 {
			if i != 0 {
				return unresolved
			}
			// WalkDir yields root joined with readdir names only.
			l := leaf{Cat: catC, Kind: "direntry", Detail: "walk " + fn.Name(), Validated: true, Via: "readdir"}
			return append(a.origins(c, p.Args[0]), l)
		}
		f, ok := a.funcs[funcKey(fn)]
		if !ok || f.decl.Body == nil {
			return unresolved
		}
		for j, arg := range p.Args {
			if arg != lit {
				continue
			}
			sig := f.obj.Type().(*types.Signature)
			if j >= sig.Params().Len() {
				return unresolved
			}
			if callsOf(sig.Params().At(j), f.decl.Body, ctx{f.pkg, f}) {
				return out
			}
		}
	}
	return unresolved
}

func (a *analysis) paramOrigins(fn *funcInfo, i int, sig *types.Signature) []leaf {
	sites := a.calls[funcKey(fn.obj)]
	if sig.Recv() != nil {
		// Calls through an interface the receiver type implements.
		// Types from export data and from source are different objects, so
		// match the interface method by name and signature spelling without
		// parameter names (an over-approximation: every implementation gets
		// every caller; #655 review: with names, an interface spelling its
		// results differently from the method never matched).
		for _, ic := range a.ifaceCalls[fn.obj.Name()] {
			for m := 0; m < ic.iface.NumMethods(); m++ {
				if im := ic.iface.Method(m); im.Name() == fn.obj.Name() && sigSpelling(im.Type().(*types.Signature)) == sigSpelling(sig) {
					sites = append(sites, ic.site)
				}
			}
		}
	}
	through, unfollowed := a.callbackOrigins(fn, i)
	if len(sites) == 0 && len(through) == 0 || a.escapes[funcKey(fn.obj)] || unfollowed {
		// An entry point (called through a function value or from outside the
		// analyzed code): the parameter is less trusted and must be validated
		// in the function itself. A function also used as a value (a method
		// value or a callback) is one too, whatever its static callers pass
		// (#655 review).
		v := sig.Params().At(i)
		if b, ok := v.Type().Underlying().(*types.Basic); ok && b.Info()&(types.IsInteger|types.IsBoolean) != 0 {
			return []leaf{{Cat: catB, Kind: "numeric"}}
		}
		l := leaf{Cat: catC, Kind: "entry", Detail: "parameter " + v.Name() + " of " + funcKey(fn.obj)}
		if via := a.validatedInFunc(ctx{fn.pkg, fn}, v); via != "" {
			l.Validated, l.Via = true, via
		}
		return []leaf{l}
	}
	raw := through
	for _, s := range sites {
		start := len(raw)
		raw = append(raw, a.siteOrigins(s, i, sig)...)
		p := a.fset.Position(s.call.Pos())
		for j := start; j < len(raw); j++ {
			if raw[j].Trail == "" {
				raw[j].Trail = fmt.Sprintf("%s:%d", filepath.Base(p.Filename), p.Line)
			}
		}
	}
	return raw
}

func (a *analysis) siteOrigins(s callSite, i int, sig *types.Signature) []leaf {
	var out []leaf
	{
		args := s.call.Args
		if sig.Variadic() && i == sig.Params().Len()-1 {
			if s.call.Ellipsis.IsValid() {
				if i < len(args) {
					out = append(out, a.origins(ctx{s.pkg, s.caller}, args[i])...)
				}
			} else {
				for _, x := range args[min(i, len(args)):] {
					out = append(out, a.origins(ctx{s.pkg, s.caller}, x)...)
				}
			}
			return out
		}
		if i < len(args) {
			if len(args) == 1 && sig.Params().Len() > 1 {
				out = append(out, a.tupleOrigins(ctx{s.pkg, s.caller}, args[0], i)...)
			} else {
				out = append(out, a.origins(ctx{s.pkg, s.caller}, args[i])...)
			}
		}
	}
	return out
}

// tupleOrigins returns the origins of result i of the call expression e.
func (a *analysis) tupleOrigins(c ctx, e ast.Expr, i int) []leaf {
	call, ok := ast.Unparen(e).(*ast.CallExpr)
	if !ok {
		if ta, ok := ast.Unparen(e).(*ast.TypeAssertExpr); ok && i == 0 {
			return a.origins(c, ta.X)
		}
		if ix, ok := ast.Unparen(e).(*ast.IndexExpr); ok && i == 0 {
			return a.origins(c, ix.X)
		}
		if u, ok := ast.Unparen(e).(*ast.UnaryExpr); ok && u.Op == token.ARROW && i == 0 {
			return a.origins(c, u)
		}
		return []leaf{{Cat: catB, Kind: "numeric"}} // comma-ok boolean
	}
	return a.resultOrigins(c, call, i)
}

func (a *analysis) callOrigins(c ctx, x *ast.CallExpr) []leaf {
	info := c.pkg.Info
	// Conversions.
	if tv := info.Types[x.Fun]; tv.IsType() && len(x.Args) == 1 {
		return a.origins(c, x.Args[0])
	}
	return a.resultOrigins(c, x, 0)
}

var passThrough = map[string]bool{
	"path/filepath.Join": true, "path.Join": true, "path/filepath.Dir": true, "path/filepath.Clean": true,
	"path/filepath.FromSlash": true, "path/filepath.ToSlash": true, "path/filepath.Base": true, "path.Clean": true,
	"path.Base": true, "path.Dir": true, "strings.TrimSuffix": true, "strings.TrimPrefix": true,
	"strings.TrimSpace": true, "strings.ToLower": true, "strings.Join": true, "strings.Split": true,
	"strings.Fields": true, "strings.SplitN": true, "strings.ReplaceAll": true, "strings.Replace": true, "strings.Repeat": true,
	"fmt.Sprintf": true, "fmt.Sprint": true, "path/filepath.Abs": true, "path/filepath.EvalSymlinks": true,
	"strings.Cut": true, "strings.CutSuffix": true, "strings.CutPrefix": true, "path/filepath.Split": true,
	"path/filepath.Rel": true, "strings.Trim": true, "strings.TrimRight": true, "strings.TrimLeft": true,
}

var hostSources = map[string]string{
	"os.MkdirTemp": "temporary directory", "os.TempDir": "temporary directory", "os.UserHomeDir": "process environment",
	"os.Getwd": "process working directory", "os.Executable": "process executable", "os.Getenv": "process environment",
	"os.LookupEnv": "process environment", "os.Hostname": "host name", "encoding/hex.EncodeToString": "hex encoding",
	"strconv.Itoa": "integer", "strconv.FormatInt": "integer", "strconv.FormatUint": "integer", "time.Now": "clock",
	"(time.Time).Format": "clock", "(time.Time).UTC": "clock", "runtime.GOOS": "build", "runtime.GOARCH": "build",
	"(*os.File).Name": "path the host opened", "crypto/rand.Text": "random", "os.CreateTemp": "temporary file",
	"(testing.TB).TempDir": "test temporary directory", "(*testing.common).TempDir": "test temporary directory",
}

// configSources are the root operator's command line: category (a), the same
// trust as root-owned configuration.
var configSources = map[string]string{
	"(*flag.FlagSet).String": "operator flag", "flag.String": "operator flag", "(*flag.FlagSet).Arg": "operator argument",
	"flag.Arg": "operator argument", "(*flag.FlagSet).Args": "operator argument", "flag.Args": "operator argument",
	"(*flag.FlagSet).StringVar": "operator flag", "flag.StringVar": "operator flag",
}

var untrustedSources = map[string]string{
	"(os.DirEntry).Name": "direntry", "(io/fs.DirEntry).Name": "direntry", "(io/fs.FileInfo).Name": "direntry",
	"(*os.File).Readdirnames": "direntry", "(*os.File).ReadDir": "direntry", "os.ReadDir": "direntry",
	"os.Readlink": "readlink", "os.ReadFile": "file", "io.ReadAll": "file",
}

func (a *analysis) resultOrigins(c ctx, x *ast.CallExpr, i int) []leaf {
	fn := calledFunc(c.pkg.Info, x)
	if id, ok := ast.Unparen(x.Fun).(*ast.Ident); ok && fn == nil {
		if b, ok := c.pkg.Info.Uses[id].(*types.Builtin); ok {
			switch b.Name() {
			case "append":
				var out []leaf
				for _, arg := range x.Args {
					out = append(out, a.origins(c, arg)...)
				}
				return out
			case "new":
				// *p = v writes through the pointer are not followed.
				if len(x.Args) == 1 && stringish(c.pkg.Info.Types[x.Args[0]].Type) {
					return []leaf{{Cat: catU, Kind: "unresolved", Detail: "new(" + types.ExprString(x.Args[0]) + ")"}}
				}
				return nil
			case "make", "len", "cap":
				return nil
			}
		}
	}
	if fn == nil {
		if s, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr); ok {
			if v, ok := c.pkg.Info.Uses[s.Sel].(*types.Var); ok && v.IsField() {
				return []leaf{{Cat: catU, Kind: "unresolved", Detail: "func field " + a.fieldKey(v)}}
			}
		}
		return []leaf{{Cat: catU, Kind: "unresolved", Detail: "dynamic call " + types.ExprString(x.Fun)}}
	}
	name := shortName(fn.Origin().FullName())
	if passThrough[fn.Origin().FullName()] {
		var out []leaf
		for _, arg := range x.Args {
			out = append(out, a.origins(c, arg)...)
		}
		return out
	}
	if why, ok := configSources[fn.Origin().FullName()]; ok {
		return []leaf{{Cat: catA, Kind: "config", Detail: why}}
	}
	if why, ok := hostSources[fn.Origin().FullName()]; ok {
		return []leaf{{Cat: catB, Kind: "hostgen", Detail: why}}
	}
	if kind, ok := untrustedSources[fn.Origin().FullName()]; ok {
		l := leaf{Cat: catC, Kind: kind, Detail: name}
		if kind == "direntry" {
			// A name the kernel returned from readdir is one component: never
			// "." or "..", no '/', no NUL, at most NAME_MAX bytes. What it
			// names is still attacker-chosen (symlink, FIFO), which is the
			// open's job, not the join's.
			l.Validated, l.Via = true, "readdir"
		}
		if c.fn != nil && c.fn.decl.Body != nil {
			want := types.ExprString(x)
			inspectStack(c.fn.decl, func(n ast.Node, stack []ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || l.Validated {
					return !l.Validated
				}
				if via := a.validatorName(c.pkg, call); via != "" && a.checked(c.pkg.Info, calledFunc(c.pkg.Info, call), stack) {
					for _, arg := range call.Args {
						if types.ExprString(ast.Unparen(arg)) == want {
							l.Validated, l.Via = true, via
						}
					}
				}
				return true
			})
		}
		return []leaf{l}
	}
	if why, ok := a.tables.hostFuncs[name]; ok {
		a.used["hostFuncs "+name] = true
		return []leaf{{Cat: catB, Kind: "hostgen", Detail: name + " (" + why + ")"}}
	}
	if a.safeFunc[name] && name == "hostpath.Join" {
		return []leaf{{Cat: catC, Kind: "field", Detail: "hostpath.Join", Validated: true, Via: "hostpath.Join"}}
	}
	f, ok := a.funcs[name]
	if !ok || f.decl.Body == nil {
		return []leaf{{Cat: catU, Kind: "unresolved", Detail: "call " + name}}
	}
	key := fmt.Sprintf("result %s %d", name, i)
	if r, ok := a.memo[key]; ok {
		return r
	}
	if a.visiting[key] {
		a.cut++
		return nil
	}
	a.visiting[key] = true
	defer delete(a.visiting, key)
	before := a.cut
	var out []leaf
	sig := f.obj.Type().(*types.Signature)
	ast.Inspect(f.decl.Body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		r, ok := n.(*ast.ReturnStmt)
		if !ok {
			return true
		}
		if len(r.Results) == sig.Results().Len() && i < len(r.Results) {
			out = append(out, a.origins(ctx{f.pkg, f}, r.Results[i])...)
		} else if len(r.Results) == 1 {
			out = append(out, a.tupleOrigins(ctx{f.pkg, f}, r.Results[0], i)...)
		} else if len(r.Results) == 0 && sig.Results().Len() > i && sig.Results().At(i).Name() != "" {
			out = append(out, leaf{Cat: catU, Kind: "unresolved", Detail: "named result of " + name})
		}
		return true
	})
	// Results of a function whose parameters reach the result, called with
	// arguments from this call site, are followed through the parameters
	// already (paramOrigins visits every static caller), so nothing more here.
	a.remember(key, before, out)
	return out
}

func (a *analysis) fieldOrigins(v *types.Var) []leaf {
	k := a.fieldKey(v)
	typ := k[:strings.LastIndex(k, ".")]
	pkg := typ[:strings.LastIndex(typ, ".")]
	if _, ok := a.tables.configFields[k]; ok {
		a.used["configFields "+k] = true
		return []leaf{{Cat: catA, Kind: "config", Detail: k}}
	}
	if _, ok := a.tables.configTypes[typ]; ok {
		a.used["configTypes "+typ] = true
		return []leaf{{Cat: catA, Kind: "config", Detail: k}}
	}
	if _, ok := a.tables.configPackages[pkg]; ok {
		a.used["configPackages "+pkg] = true
		return []leaf{{Cat: catA, Kind: "config", Detail: k}}
	}
	if _, ok := a.tables.hostFields[k]; ok {
		a.used["hostFields "+k] = true
		return []leaf{{Cat: catB, Kind: "hostgen", Detail: k}}
	}
	if _, ok := a.tables.hostTypes[typ]; ok {
		a.used["hostTypes "+typ] = true
		return []leaf{{Cat: catB, Kind: "hostgen", Detail: k}}
	}
	if b, ok := v.Type().Underlying().(*types.Basic); ok && b.Info()&(types.IsInteger|types.IsBoolean) != 0 {
		return []leaf{{Cat: catB, Kind: "numeric"}}
	}
	_, untrusted := a.tables.untrustedFields[k]
	if untrusted {
		a.used["untrustedFields "+k] = true
	}
	if untrusted || a.hasJSONTag(v) || a.decoded[k] {
		l := leaf{Cat: catC, Kind: "field", Detail: k}
		if via, ok := a.validated[k]; ok {
			l.Validated, l.Via = true, via
		} else if _, ok := a.tables.reviewedFields[k]; ok {
			a.used["reviewedFields "+k] = true
			l.Validated, l.Via = true, "reviewed"
		}
		return []leaf{l}
	}
	// A host-internal field: follow every assignment and literal.
	key := "field " + k
	if r, ok := a.memo[key]; ok {
		return r
	}
	if a.visiting[key] {
		a.cut++
		return nil
	}
	a.visiting[key] = true
	defer delete(a.visiting, key)
	before := a.cut
	var out []leaf
	for _, w := range a.write[k] {
		out = append(out, a.origins(ctx{w.pkg, w.fn}, w.expr)...)
	}
	for _, src := range a.convFrom[k] {
		out = append(out, a.fieldOrigins(src)...)
	}
	if a.addrField[k] {
		out = append(out, leaf{Cat: catU, Kind: "unresolved", Detail: "address of field " + k + " taken"})
	}
	if len(a.write[k]) == 0 && len(a.convFrom[k]) == 0 && !a.addrField[k] {
		out = []leaf{{Cat: catU, Kind: "unresolved", Detail: "field " + k + " is never assigned"}}
	}
	a.remember(key, before, out)
	return out
}

var tagCache = map[*types.Var]bool{}

func (a *analysis) hasJSONTag(v *types.Var) bool {
	if r, ok := tagCache[v]; ok {
		return r
	}
	r := false
	// Find the struct that owns v among named types we indexed.
	k := a.fieldKey(v)
	for _, p := range a.pkgs {
		for _, n := range p.Types.Scope().Names() {
			tn, ok := p.Types.Scope().Lookup(n).(*types.TypeName)
			if !ok {
				continue
			}
			st, ok := tn.Type().Underlying().(*types.Struct)
			if !ok {
				continue
			}
			for i := 0; i < st.NumFields(); i++ {
				if a.fieldKey(st.Field(i)) == k {
					tag, ok := reflect.StructTag(st.Tag(i)).Lookup("json")
					r = ok && tag != "-"
				}
			}
		}
	}
	// Anonymous and imported structs: look at the field's own declaration.
	if !r && strings.Contains(k, "<anon:") {
		r = a.anonTag(v)
	}
	tagCache[v] = r
	return r
}

func (a *analysis) anonTag(v *types.Var) bool {
	for _, p := range a.pkgs {
		for _, f := range p.Files {
			found := false
			ast.Inspect(f, func(n ast.Node) bool {
				fl, ok := n.(*ast.Field)
				if !ok || fl.Tag == nil {
					return !found
				}
				for _, id := range fl.Names {
					if p.Info.Defs[id] == v {
						tag, _ := strconv.Unquote(fl.Tag.Value)
						j, ok := reflect.StructTag(tag).Lookup("json")
						found = ok && j != "-"
					}
				}
				return !found
			})
			if found {
				return true
			}
		}
	}
	return false
}

// joinSites returns every path/filepath.Join and path.Join call with the
// origins of its arguments.
func (a *analysis) joinSites() []joinSite {
	var out []joinSite
	for _, p := range a.pkgs {
		for _, f := range p.Files {
			for _, d := range f.Decls {
				var fi *funcInfo
				var body ast.Node = d
				name := "<package>"
				if fd, ok := d.(*ast.FuncDecl); ok {
					fi = a.funcs[funcKey(p.Info.Defs[fd.Name].(*types.Func))]
					name = funcKey(fi.obj)
				}
				ast.Inspect(body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					fn := calledFunc(p.Info, call)
					if fn == nil || fn.Pkg() == nil || fn.Name() != "Join" || (fn.Pkg().Path() != "path/filepath" && fn.Pkg().Path() != "path") {
						return true
					}
					pos := a.fset.Position(call.Pos())
					rel, _ := filepath.Rel(a.root, pos.Filename)
					s := joinSite{Pos: pos, Rel: filepath.ToSlash(rel), Func: name, Call: fn.Pkg().Path() + ".Join"}
					for _, arg := range call.Args {
						s.Args = append(s.Args, types.ExprString(arg))
						if fi == nil {
							s.Leaves = append(s.Leaves, a.origins(ctx{p, nil}, arg)...)
						} else {
							s.Leaves = append(s.Leaves, a.origins(ctx{p, fi}, arg)...)
						}
					}
					s.Leaves = dedupe(s.Leaves)
					out = append(out, s)
					return true
				})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Rel != out[j].Rel {
			return out[i].Rel < out[j].Rel
		}
		return out[i].Pos.Offset < out[j].Pos.Offset
	})
	return out
}

func dedupe(ls []leaf) []leaf {
	seen := map[string]bool{}
	var out []leaf
	for _, l := range ls {
		if !seen[l.String()] {
			seen[l.String()] = true
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// --- writes the assignment index cannot see (#655 review) ------------------

// decodeFuncs are the decoders whose destination argument receives bytes from
// the wire or from disk; every exported field of the destination's type is
// decoded by name whether or not it has a json tag.
var decodeFuncs = map[string]int{
	"encoding/json.Unmarshal": 1, "(*encoding/json.Decoder).Decode": 0,
}

// indexHiddenWrites records what the assignment index misses: a field whose
// address is taken (writes through the pointer), types filled by a JSON
// decoder, struct conversions (T2(t1) copies t1's fields into T2's), functions
// used as values (a method value or callback has callers that are not static
// call sites) and assignments to package-level variables.
func (a *analysis) indexHiddenWrites() {
	for _, p := range a.pkgs {
		for _, f := range p.Files {
			called := map[*ast.Ident]bool{}
			ast.Inspect(f, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok {
					switch x := ast.Unparen(c.Fun).(type) {
					case *ast.Ident:
						called[x] = true
					case *ast.SelectorExpr:
						called[x.Sel] = true
					case *ast.IndexExpr:
						if id, ok := x.X.(*ast.Ident); ok {
							called[id] = true
						} else if s, ok := x.X.(*ast.SelectorExpr); ok {
							called[s.Sel] = true
						}
					case *ast.IndexListExpr:
						if id, ok := x.X.(*ast.Ident); ok {
							called[id] = true
						} else if s, ok := x.X.(*ast.SelectorExpr); ok {
							called[s.Sel] = true
						}
					}
				}
				return true
			})
			for _, d := range f.Decls {
				var fi *funcInfo
				if fd, ok := d.(*ast.FuncDecl); ok {
					fi = a.funcs[funcKey(p.Info.Defs[fd.Name].(*types.Func))]
				}
				inspectStack(d, func(n ast.Node, stack []ast.Node) bool {
					switch n := n.(type) {
					case *ast.Ident:
						if fn, ok := p.Info.Uses[n].(*types.Func); ok && !called[n] {
							if _, mine := a.funcs[funcKey(fn)]; mine {
								// f or x.M passed as an argument is followed
								// through the callee; any other use is not.
								value, at := ast.Node(n), len(stack)-2
								if at >= 0 {
									if s, ok := stack[at].(*ast.SelectorExpr); ok && s.Sel == n {
										value, at = s, at-1
									}
								}
								arg := false
								if at >= 0 {
									if call, ok := stack[at].(*ast.CallExpr); ok && call.Fun != value {
										a.callbacks[funcKey(fn)] = append(a.callbacks[funcKey(fn)], callSite{pkg: p, call: call, caller: fi})
										arg = true
									}
								}
								if !arg {
									a.escapes[funcKey(fn)] = true
								}
							}
						}
					case *ast.UnaryExpr:
						if n.Op == token.AND {
							if s, ok := ast.Unparen(n.X).(*ast.SelectorExpr); ok {
								if sel := p.Info.Selections[s]; sel != nil && sel.Kind() == types.FieldVal && stringish(sel.Obj().Type()) {
									a.addrField[a.fieldKey(sel.Obj().(*types.Var))] = true
								}
							}
						}
					case *ast.CallExpr:
						if tv := p.Info.Types[n.Fun]; tv.IsType() && len(n.Args) == 1 {
							a.indexConversion(tv.Type, p.Info.Types[n.Args[0]].Type)
						}
						if fn := calledFunc(p.Info, n); fn != nil {
							if i, ok := decodeFuncs[fn.Origin().FullName()]; ok && i < len(n.Args) {
								a.markDecoded(p.Info.Types[n.Args[i]].Type, map[types.Type]bool{})
							}
						}
					case *ast.AssignStmt:
						if fi == nil || len(n.Lhs) != len(n.Rhs) {
							break
						}
						for i, l := range n.Lhs {
							if id, ok := ast.Unparen(l).(*ast.Ident); ok {
								if v, ok := p.Info.Uses[id].(*types.Var); ok && v.Pkg() != nil && v.Parent() == v.Pkg().Scope() && stringish(v.Type()) {
									a.pkgWrites[v] = append(a.pkgWrites[v], fieldWrite{p, n.Rhs[i], fi})
								}
							}
						}
					}
					return true
				})
			}
		}
	}
}

func structOf(t types.Type) *types.Struct {
	if t == nil {
		return nil
	}
	if pt, ok := t.Underlying().(*types.Pointer); ok {
		t = pt.Elem()
	}
	st, _ := t.Underlying().(*types.Struct)
	return st
}

func (a *analysis) indexConversion(to, from types.Type) {
	dst, src := structOf(to), structOf(from)
	if dst == nil || src == nil || dst == src || dst.NumFields() != src.NumFields() {
		return
	}
	for i := 0; i < dst.NumFields(); i++ {
		k := a.fieldKey(dst.Field(i))
		if a.fieldKey(src.Field(i)) != k {
			a.convFrom[k] = append(a.convFrom[k], src.Field(i))
		}
	}
}

func (a *analysis) markDecoded(t types.Type, seen map[types.Type]bool) {
	if t == nil || seen[t] {
		return
	}
	seen[t] = true
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		a.markDecoded(u.Elem(), seen)
	case *types.Slice:
		a.markDecoded(u.Elem(), seen)
	case *types.Array:
		a.markDecoded(u.Elem(), seen)
	case *types.Map:
		a.markDecoded(u.Elem(), seen)
	case *types.Struct:
		for i := 0; i < u.NumFields(); i++ {
			f := u.Field(i)
			if !f.Exported() && !f.Embedded() {
				continue
			}
			if tag, ok := reflect.StructTag(u.Tag(i)).Lookup("json"); ok && tag == "-" {
				continue
			}
			a.decoded[a.fieldKey(f)] = true
			a.markDecoded(f.Type(), seen)
		}
	}
}

// pkgVarOrigins: a package-level variable is compile-time layout (category
// a) plus whatever functions assign to it.
func (a *analysis) pkgVarOrigins(v *types.Var) []leaf {
	out := []leaf{{Cat: catA, Kind: "pkgvar", Detail: short(v.Pkg().Path()) + "." + v.Name()}}
	key := fmt.Sprintf("pkgvar %s %d", v.Name(), v.Pos())
	if r, ok := a.memo[key]; ok {
		return r
	}
	if a.visiting[key] {
		a.cut++
		return out
	}
	a.visiting[key] = true
	defer delete(a.visiting, key)
	before := a.cut
	for _, w := range a.pkgWrites[v] {
		out = append(out, a.origins(ctx{w.pkg, w.fn}, w.expr)...)
	}
	a.remember(key, before, out)
	return out
}

// --- validator verdicts (#655 review) ---------------------------------------

// verdict is what a validator call (or an expression over it) evaluates to
// when the value it checks is invalid.
type verdict int

const (
	vFalse  verdict = iota // a bool validator: false
	vTrue                  // a derived bool: true
	vNonNil                // an error validator: a non-nil error
	vNil                   // FindStringSubmatch: a nil slice
	vZero                  // len of a nil slice: 0
)

// inspectStack is ast.Inspect with the chain of enclosing nodes (outermost
// first, n itself last).
func inspectStack(root ast.Node, f func(n ast.Node, stack []ast.Node) bool) {
	var stack []ast.Node
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		if !f(n, stack) {
			stack = stack[:len(stack)-1]
			return false
		}
		return true
	})
}

// enclosingBody returns the innermost function body in stack and its type.
func enclosingBody(stack []ast.Node) (ast.Node, *ast.FuncType) {
	for i := len(stack) - 1; i >= 0; i-- {
		switch f := stack[i].(type) {
		case *ast.FuncLit:
			return f.Body, f.Type
		case *ast.FuncDecl:
			return f.Body, f.Type
		}
	}
	return nil, nil
}

// checked reports whether the verdict of the validator call at the top of
// stack decides a refusal: an invalid value forces an if or tagless-switch
// case condition true, a bool return false or an error return non-nil,
// possibly through !, &&, ||, == / != nil, len(m) comparisons and variables
// the verdict is stored in. A discarded, inverted, or merely logged verdict
// does not count, nor does a conjunction in a refusing condition (the
// refusal also depends on the other operand).
func (a *analysis) checked(info *types.Info, fn *types.Func, stack []ast.Node) bool {
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Results().Len() == 0 {
		return false
	}
	v, idx := vFalse, 0
	last := sig.Results().At(sig.Results().Len() - 1).Type()
	switch {
	case types.Identical(last, types.Universe.Lookup("error").Type()):
		v, idx = vNonNil, sig.Results().Len()-1
	case fn.Name() == "FindStringSubmatch":
		v = vNil
	}
	return a.forces(info, stack, v, idx, 0)
}

func (a *analysis) forces(info *types.Info, stack []ast.Node, v verdict, idx, depth int) bool {
	if depth > 3 {
		return false
	}
	for i := len(stack) - 2; i >= 0; i-- {
		cur, parent := stack[i+1], stack[i]
		switch p := parent.(type) {
		case *ast.ParenExpr:
			continue
		case *ast.UnaryExpr:
			if p.Op != token.NOT || (v != vTrue && v != vFalse) {
				return false
			}
			v = vTrue + vFalse - v
			continue
		case *ast.BinaryExpr:
			other := p.Y
			if p.Y == cur {
				other = p.X
			}
			switch {
			case p.Op == token.LAND && v == vFalse, p.Op == token.LOR && v == vTrue:
				continue
			case (p.Op == token.EQL || p.Op == token.NEQ) && (v == vNil || v == vNonNil) && info.Types[other].IsNil():
				// nil == nil and non-nil != nil are true.
				if (p.Op == token.EQL) == (v == vNil) {
					v = vTrue
				} else {
					v = vFalse
				}
				continue
			case (p.Op == token.EQL || p.Op == token.NEQ) && (v == vTrue || v == vFalse || v == vZero) && info.Types[other].Value != nil:
				x := constant.MakeBool(v == vTrue)
				if v == vZero {
					x = constant.MakeInt64(0)
				}
				l, r := x, info.Types[other].Value
				if p.Y == cur {
					l, r = r, l
				}
				if l.Kind() != r.Kind() {
					return false
				}
				if constant.Compare(l, p.Op, r) {
					v = vTrue
				} else {
					v = vFalse
				}
				continue
			case (p.Op == token.LSS || p.Op == token.LEQ || p.Op == token.GTR || p.Op == token.GEQ) && v == vZero && info.Types[other].Value != nil:
				l, r := constant.MakeInt64(0), info.Types[other].Value
				if p.Y == cur {
					l, r = r, l
				}
				if r.Kind() != constant.Int || l.Kind() != constant.Int {
					return false
				}
				if constant.Compare(l, p.Op, r) {
					v = vTrue
				} else {
					v = vFalse
				}
				continue
			}
			return false
		case *ast.CallExpr:
			if id, ok := ast.Unparen(p.Fun).(*ast.Ident); ok && v == vNil && len(p.Args) == 1 {
				if b, ok := info.Uses[id].(*types.Builtin); ok && b.Name() == "len" {
					v = vZero
					continue
				}
			}
			return false
		case *ast.IfStmt:
			return p.Cond == cur && v == vTrue
		case *ast.CaseClause:
			if v != vTrue || i == 0 {
				return false
			}
			sw, ok := stack[i-1].(*ast.BlockStmt)
			if !ok || i < 2 {
				return false
			}
			s, ok := stack[i-2].(*ast.SwitchStmt)
			return ok && s.Tag == nil && sw == s.Body
		case *ast.ReturnStmt:
			_, ft := enclosingBody(stack[:i+1])
			if ft == nil || ft.Results == nil {
				return false
			}
			var results []types.Type
			for _, f := range ft.Results.List {
				t := info.Types[f.Type].Type
				for n := max(1, len(f.Names)); n > 0; n-- {
					results = append(results, t)
				}
			}
			if len(p.Results) == 1 && len(results) > 1 && p.Results[0] == cur && i+2 == len(stack) && idx < len(results) {
				// return f(...) of a call with the same results: the
				// verdict is returned at its own position.
				if types.Identical(results[idx], types.Universe.Lookup("error").Type()) {
					return v == vNonNil
				}
				if b, ok := results[idx].Underlying().(*types.Basic); ok && b.Kind() == types.Bool {
					return v == vFalse
				}
				return false
			}
			for j, r := range p.Results {
				if r != cur || j >= len(results) || len(p.Results) != len(results) {
					continue
				}
				if b, ok := results[j].Underlying().(*types.Basic); ok && b.Kind() == types.Bool {
					return v == vFalse
				}
				// An error verdict returned to the caller (the caller's check
				// is the caller's site, not proven here).
				return v == vNonNil && types.Identical(results[j], types.Universe.Lookup("error").Type())
			}
			return false
		case *ast.AssignStmt, *ast.ValueSpec:
			var lhs []ast.Expr
			var rhs []ast.Expr
			if as, ok := p.(*ast.AssignStmt); ok {
				lhs, rhs = as.Lhs, as.Rhs
			} else {
				vs := p.(*ast.ValueSpec)
				for _, n := range vs.Names {
					lhs = append(lhs, n)
				}
				rhs = vs.Values
			}
			target := -1
			for j, r := range rhs {
				if r == cur {
					target = j
				}
			}
			if target < 0 {
				return false
			}
			if len(rhs) == 1 && len(lhs) > 1 && i+2 == len(stack) {
				target = idx // the verdict's position in the call's results
			} else if len(rhs) == 1 && len(lhs) > 1 {
				return false
			}
			if target >= len(lhs) {
				return false
			}
			id, ok := lhs[target].(*ast.Ident)
			if !ok || id.Name == "_" {
				return false
			}
			obj := info.Defs[id]
			if obj == nil {
				obj = info.Uses[id]
			}
			body, _ := enclosingBody(stack[:i+1])
			if obj == nil || body == nil {
				return false
			}
			found := false
			inspectStack(body, func(n ast.Node, st []ast.Node) bool {
				if found {
					return false
				}
				if u, ok := n.(*ast.Ident); ok && u != id && info.Uses[u] == obj && a.forces(info, st, v, 0, depth+1) {
					found = true
				}
				return true
			})
			return found
		default:
			return false
		}
	}
	return false
}

// addressOrigins is the origin of a local variable whose address is taken
// (the top of stack is the &v expression): the root operator's flag (category
// a), an out-parameter in a configuration package (category a), or otherwise
// a value some callee writes, which is less trusted unless the function
// validates the variable.
func (a *analysis) addressOrigins(c ctx, v *types.Var, stack []ast.Node) leaf {
	if len(stack) >= 2 {
		if call, ok := stack[len(stack)-2].(*ast.CallExpr); ok {
			if fn := calledFunc(c.pkg.Info, call); fn != nil {
				if why, ok := configSources[fn.Origin().FullName()]; ok {
					return leaf{Cat: catA, Kind: "config", Detail: why}
				}
			}
		}
	}
	pkg := short(c.pkg.Path)
	if _, ok := a.tables.configPackages[pkg]; ok {
		a.used["configPackages "+pkg] = true
		return leaf{Cat: catA, Kind: "config", Detail: "out-parameter " + v.Name() + " in " + pkg}
	}
	l := leaf{Cat: catC, Kind: "outparam", Detail: "address of " + v.Name() + " taken in " + funcKey(c.fn.obj)}
	if via := a.validatedInFunc(c, v); via != "" {
		l.Validated, l.Via = true, via
	}
	return l
}

// callbackOrigins follows a function passed as an argument (a callback or a
// method value) to the calls the callee makes through that parameter, also
// when the callee passes the parameter on to another module function, and
// returns the origins of argument i there. unfollowed is set when a callee
// cannot be followed: not module code, a variadic parameter, or a parameter
// that is stored or used other than called or passed on.
func (a *analysis) callbackOrigins(fn *funcInfo, i int) (out []leaf, unfollowed bool) {
	type hop struct {
		t *funcInfo
		j int
	}
	var work []hop
	seen := map[string]bool{}
	push := func(info *types.Info, call *ast.CallExpr, j int) bool {
		callee := calledFunc(info, call)
		if callee == nil || j < 0 {
			return false
		}
		var targets []*funcInfo
		if t, ok := a.funcs[funcKey(callee)]; ok {
			targets = append(targets, t)
		} else if sig, ok := callee.Type().(*types.Signature); ok && sig.Recv() != nil {
			if _, isIface := sig.Recv().Type().Underlying().(*types.Interface); isIface {
				// Every module method of that name and signature spelling.
				want := sigSpelling(sig)
				for _, t := range a.funcs {
					ts := t.obj.Type().(*types.Signature)
					if t.obj.Name() == callee.Name() && ts.Recv() != nil && sigSpelling(ts) == want {
						targets = append(targets, t)
					}
				}
			}
		}
		for _, t := range targets {
			if k := fmt.Sprintf("%s %d", funcKey(t.obj), j); !seen[k] {
				seen[k] = true
				work = append(work, hop{t, j})
			}
		}
		return len(targets) > 0
	}
	for _, s := range a.callbacks[funcKey(fn.obj)] {
		j := -1
		for k, arg := range s.call.Args {
			if refersTo(s.pkg.Info, arg, fn.obj) {
				j = k
			}
		}
		if !push(s.pkg.Info, s.call, j) {
			return nil, true
		}
	}
	for len(work) > 0 {
		h := work[0]
		work = work[1:]
		ts := h.t.obj.Type().(*types.Signature)
		if h.t.decl.Body == nil || h.j >= ts.Params().Len() || ts.Variadic() && h.j == ts.Params().Len()-1 {
			return nil, true
		}
		param := ts.Params().At(h.j)
		bad := false
		inspectStack(h.t.decl.Body, func(n ast.Node, stack []ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok || h.t.pkg.Info.Uses[id] != param || bad {
				return !bad
			}
			call, ok := stack[len(stack)-2].(*ast.CallExpr)
			switch {
			case !ok:
				bad = true
			case ast.Unparen(call.Fun) == id:
				if i < len(call.Args) {
					out = append(out, a.origins(ctx{h.t.pkg, h.t}, call.Args[i])...)
				}
			default:
				j := -1
				for k, arg := range call.Args {
					if ast.Unparen(arg) == id {
						j = k
					}
				}
				bad = !push(h.t.pkg.Info, call, j)
			}
			return true
		})
		if bad {
			return nil, true
		}
	}
	return out, false
}

// refersTo reports whether e is fn itself or a method value of fn.
func refersTo(info *types.Info, e ast.Expr, fn *types.Func) bool {
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		f, _ := info.Uses[x].(*types.Func)
		return f != nil && funcKey(f) == funcKey(fn)
	case *ast.SelectorExpr:
		f, _ := info.Uses[x.Sel].(*types.Func)
		return f != nil && funcKey(f) == funcKey(fn)
	}
	return false
}

// sigSpelling spells a signature without receiver and parameter names, so an
// interface method from export data matches its implementations in source.
func sigSpelling(sig *types.Signature) string {
	strip := func(t *types.Tuple) *types.Tuple {
		vs := make([]*types.Var, t.Len())
		for i := range vs {
			vs[i] = types.NewParam(token.NoPos, nil, "", t.At(i).Type())
		}
		return types.NewTuple(vs...)
	}
	return types.TypeString(types.NewSignatureType(nil, nil, nil, strip(sig.Params()), strip(sig.Results()), sig.Variadic()), nil)
}

// fsSinks are the filesystem calls whose path arguments (indexes) are
// checked for path text built without filepath.Join.
var fsSinks = map[string][]int{
	"os.Open": {0}, "os.OpenFile": {0}, "os.Create": {0}, "os.ReadFile": {0}, "os.WriteFile": {0},
	"os.Remove": {0}, "os.RemoveAll": {0}, "os.Rename": {0, 1}, "os.Mkdir": {0}, "os.MkdirAll": {0},
	"os.Lstat": {0}, "os.Stat": {0}, "os.Readlink": {0}, "os.Symlink": {0, 1}, "os.Link": {0, 1},
	"os.Chmod": {0}, "os.Chown": {0}, "os.Lchown": {0}, "os.Truncate": {0}, "os.ReadDir": {0},
	"os.Chtimes": {0}, "os.DirFS": {0}, "os.CopyFS": {0}, "os.MkdirTemp": {0, 1}, "os.CreateTemp": {0, 1},
	"golang.org/x/sys/unix.Open": {0}, "golang.org/x/sys/unix.Openat": {1}, "golang.org/x/sys/unix.Openat2": {1},
	"golang.org/x/sys/unix.Mkdir": {0}, "golang.org/x/sys/unix.Mkdirat": {1}, "golang.org/x/sys/unix.Unlink": {0},
	"golang.org/x/sys/unix.Unlinkat": {1}, "golang.org/x/sys/unix.Rmdir": {0}, "golang.org/x/sys/unix.Rename": {0, 1},
	"golang.org/x/sys/unix.Renameat": {1, 3}, "golang.org/x/sys/unix.Renameat2": {1, 3}, "golang.org/x/sys/unix.Stat": {0},
	"golang.org/x/sys/unix.Lstat": {0}, "golang.org/x/sys/unix.Fstatat": {1}, "golang.org/x/sys/unix.Statx": {1},
	"golang.org/x/sys/unix.Readlink": {0}, "golang.org/x/sys/unix.Readlinkat": {1}, "golang.org/x/sys/unix.Symlink": {0, 1},
	"golang.org/x/sys/unix.Symlinkat": {0, 2}, "golang.org/x/sys/unix.Link": {0, 1}, "golang.org/x/sys/unix.Linkat": {1, 3},
	"golang.org/x/sys/unix.Chmod": {0}, "golang.org/x/sys/unix.Fchmodat": {1}, "golang.org/x/sys/unix.Chown": {0},
	"golang.org/x/sys/unix.Lchown": {0}, "golang.org/x/sys/unix.Fchownat": {1}, "golang.org/x/sys/unix.Mknod": {0},
	"golang.org/x/sys/unix.Mknodat": {1}, "golang.org/x/sys/unix.Truncate": {0}, "golang.org/x/sys/unix.Access": {0},
	"golang.org/x/sys/unix.Faccessat": {1}, "golang.org/x/sys/unix.Mount": {0, 1}, "golang.org/x/sys/unix.Unmount": {0},
	"golang.org/x/sys/unix.Chdir": {0}, "golang.org/x/sys/unix.Chroot": {0}, "golang.org/x/sys/unix.Utimes": {0},
	"golang.org/x/sys/unix.UtimesNanoAt": {1}, "golang.org/x/sys/unix.Statfs": {0}, "golang.org/x/sys/unix.Getxattr": {0},
	"golang.org/x/sys/unix.Lgetxattr": {0}, "golang.org/x/sys/unix.Setxattr": {0}, "golang.org/x/sys/unix.Lsetxattr": {0},
}

// concatSites returns every filesystem call (fsSinks) whose path argument is
// text built with + or fmt.Sprintf around a "/" literal instead of
// filepath.Join, directly or through a local variable assigned in the same
// function, with the origins of that argument (#655 review).
func (a *analysis) concatSites() []joinSite {
	var out []joinSite
	built := func(info *types.Info, e ast.Expr) bool {
		switch x := ast.Unparen(e).(type) {
		case *ast.BinaryExpr:
			if x.Op != token.ADD {
				return false
			}
			for _, o := range flattenAdd(x) {
				if tv := info.Types[o]; tv.Value != nil && tv.Value.Kind() == constant.String && strings.Contains(constant.StringVal(tv.Value), "/") {
					return true
				}
			}
		case *ast.CallExpr:
			if fn := calledFunc(info, x); fn != nil && fn.Origin().FullName() == "fmt.Sprintf" && len(x.Args) > 1 {
				if tv := info.Types[x.Args[0]]; tv.Value != nil && strings.Contains(constant.StringVal(tv.Value), "/") {
					return true
				}
			}
		}
		return false
	}
	for _, p := range a.pkgs {
		for _, f := range p.Files {
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				fi := a.funcs[funcKey(p.Info.Defs[fd.Name].(*types.Func))]
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					fn := calledFunc(p.Info, call)
					if fn == nil {
						return true
					}
					for _, i := range fsSinks[fn.Origin().FullName()] {
						if i >= len(call.Args) {
							continue
						}
						arg := call.Args[i]
						hit := built(p.Info, arg)
						if id, ok := ast.Unparen(arg).(*ast.Ident); ok && !hit {
							v, _ := p.Info.Uses[id].(*types.Var)
							ast.Inspect(fd.Body, func(m ast.Node) bool {
								if as, ok := m.(*ast.AssignStmt); ok && len(as.Lhs) == len(as.Rhs) {
									for k, l := range as.Lhs {
										if lid, ok := l.(*ast.Ident); ok && v != nil && (p.Info.Defs[lid] == v || p.Info.Uses[lid] == v) && built(p.Info, as.Rhs[k]) {
											hit = true
										}
									}
								}
								return !hit
							})
						}
						if !hit {
							continue
						}
						pos := a.fset.Position(call.Pos())
						rel, _ := filepath.Rel(a.root, pos.Filename)
						s := joinSite{Pos: pos, Rel: filepath.ToSlash(rel), Func: funcKey(fi.obj), Call: fn.Origin().FullName(), Args: []string{types.ExprString(arg)}}
						s.Leaves = dedupe(a.origins(ctx{p, fi}, arg))
						out = append(out, s)
					}
					return true
				})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Rel != out[j].Rel {
			return out[i].Rel < out[j].Rel
		}
		return out[i].Pos.Offset < out[j].Pos.Offset
	})
	return out
}

func isString(t types.Type) bool {
	b, ok := t.(*types.Basic)
	if t != nil && !ok {
		b, ok = t.Underlying().(*types.Basic)
	}
	return ok && b.Info()&types.IsString != 0
}

func flattenAdd(e ast.Expr) []ast.Expr {
	if b, ok := ast.Unparen(e).(*ast.BinaryExpr); ok && b.Op == token.ADD {
		return append(flattenAdd(b.X), flattenAdd(b.Y)...)
	}
	return []ast.Expr{e}
}
