package legacylayout_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/d03teardown"
	"github.com/shapehost/shapebox/internal/legacylayout"
	"github.com/shapehost/shapebox/internal/m3teardown"
)

const repoRoot = "../.."

// frozenLayout lists every value of the frozen layout. Its digest is pinned
// below, so a sweep that rewrites the names here and in the package together
// still fails.
func frozenLayout() []string {
	return []string{
		legacylayout.LabHostname, legacylayout.LabRoot, legacylayout.DataRoot,
		legacylayout.ControlPlaneUnit, legacylayout.ControlPlaneAccount, legacylayout.ControlPlaneConfig,
		legacylayout.ControlPlaneInstall, legacylayout.ObjectStoreUnit,
		legacylayout.ServiceConfigRoot, legacylayout.ServiceReleaseRoot, legacylayout.ServiceReleaseDirs,
		legacylayout.ServiceNetworkConfig, legacylayout.ServiceHelperConfig, legacylayout.UnitDir,
		legacylayout.WantsDir, legacylayout.NodeUnit, legacylayout.HelperUnit, legacylayout.NetworkUnit,
		legacylayout.NodeMountTarget, legacylayout.NodeCredentialsDir, legacylayout.HelperRuntimeDir,
		legacylayout.RuntimeAccount, strconv.Itoa(legacylayout.RuntimeUID),
		legacylayout.HelperCgroupRoot, legacylayout.NodeCgroup, legacylayout.HelperCgroup,
		legacylayout.M0Cgroup, legacylayout.HelperSmokeCgroup, legacylayout.HelperPersistCgroup,
		strings.Join(legacylayout.CgroupRoots(), " "),
	}
}

// frozenLayoutSHA256 is the SHA-256 of frozenLayout joined by newlines. It
// never changes.
const frozenLayoutSHA256 = "f168e3d266223c0b5099ef3f85bf9f173d7f027dafc6b5cbc2e1b34a1e2730ec"

func TestFrozenLayoutUnchanged(t *testing.T) {
	sum := sha256.Sum256([]byte(strings.Join(frozenLayout(), "\n")))
	if got := hex.EncodeToString(sum[:]); got != frozenLayoutSHA256 {
		t.Fatalf("the frozen agents-cloud layout changed (sha256 %s, pinned %s): its values are what the historical lab tools were reviewed against and never change", got, frozenLayoutSHA256)
	}
	for _, v := range frozenLayout() {
		if !strings.Contains(v, "agents-cloud") && v != strconv.Itoa(legacylayout.RuntimeUID) && v != legacylayout.UnitDir && v != legacylayout.WantsDir {
			t.Errorf("frozen value %q does not carry the agents-cloud name", v)
		}
	}
}

// TestProductLayoutLeftTheFrozenOne: since the on-host rename (rename slice
// R8) the product code the historical tools call uses the shapebox names, so
// Check refuses and the historical real-host adapters do not run (their
// historical mode is retired; the pinned binaries stay buildable at their
// pinned commits). Exactly the renamed names differ: the unit directory and
// the numeric IDs did not change.
func TestProductLayoutLeftTheFrozenOne(t *testing.T) {
	err := legacylayout.Check()
	if !errors.Is(err, legacylayout.ErrProductLayoutChanged) {
		t.Fatalf("Check = %v, want ErrProductLayoutChanged", err)
	}
	same := map[string]bool{"serviceinstall unit directory": true, "serviceinstall runtime UID": true, "serviceinstall runtime GID": true}
	names := legacylayout.ProductNames()
	if len(names) != 16 {
		t.Fatalf("ProductNames has %d entries, want 16", len(names))
	}
	for _, n := range names {
		if differs := n.Frozen != n.Product; differs == same[n.What] {
			t.Errorf("%s: product %q, frozen %q (want differing %v)", n.What, n.Product, n.Frozen, !same[n.What])
		}
		if !same[n.What] && !strings.Contains(n.Product, "shapebox") {
			t.Errorf("%s: product %q is not a shapebox name", n.What, n.Product)
		}
		if quoted := fmt.Sprintf("%s is %q, frozen %q", n.What, n.Product, n.Frozen); strings.Contains(err.Error(), quoted) == same[n.What] {
			t.Errorf("Check's message and %s disagree: %v", n.What, err)
		}
	}
}

// TestHostLinkAliasFrozen pins the pre-rename alias prefix, which is outside
// the layout digest.
func TestHostLinkAliasFrozen(t *testing.T) {
	if legacylayout.HostLinkAliasPrefix != "agents-cloud:" {
		t.Fatalf("HostLinkAliasPrefix = %q", legacylayout.HostLinkAliasPrefix)
	}
}

func TestCheckRefusesADifferingName(t *testing.T) {
	for _, n := range legacylayout.ProductNames() {
		if n.Frozen == "" || n.Product == "" {
			t.Errorf("%s: empty value", n.What)
		}
	}
	err := legacylayout.CheckNames([]legacylayout.Name{{What: "node unit", Frozen: legacylayout.NodeUnit, Product: "shapebox-node.service"}})
	if !errors.Is(err, legacylayout.ErrProductLayoutChanged) || !strings.Contains(err.Error(), `node unit is "shapebox-node.service"`) {
		t.Fatalf("got %v", err)
	}
}

// TestHistoricalConstantsMatchFrozen: the historical tools spell their own
// names, and those equal the frozen layout.
func TestHistoricalConstantsMatchFrozen(t *testing.T) {
	for _, c := range []struct {
		what      string
		got, want any
	}{
		{"m3teardown.Hostname", m3teardown.Hostname, legacylayout.LabHostname},
		{"m3teardown.LabRoot", m3teardown.LabRoot, legacylayout.LabRoot},
		{"m3teardown.DataRoot", m3teardown.DataRoot, legacylayout.DataRoot},
		{"m3teardown.CPUnit", m3teardown.CPUnit, legacylayout.ControlPlaneUnit},
		{"m3teardown.CPUser", m3teardown.CPUser, legacylayout.ControlPlaneAccount},
		{"m3teardown.CPEtc", m3teardown.CPEtc, legacylayout.ControlPlaneConfig},
		{"m3teardown.CPOpt", m3teardown.CPOpt, legacylayout.ControlPlaneInstall},
		{"m3teardown.ObjectStoreUnit", m3teardown.ObjectStoreUnit, legacylayout.ObjectStoreUnit},
		{"m3teardown.ConfigRoot", m3teardown.ConfigRoot, legacylayout.ServiceConfigRoot},
		{"m3teardown.ReleaseRoot", m3teardown.ReleaseRoot, legacylayout.ServiceReleaseRoot},
		{"m3teardown.NetworkConfig", m3teardown.NetworkConfig, legacylayout.ServiceNetworkConfig},
		{"m3teardown.HelperConfig", m3teardown.HelperConfig, legacylayout.ServiceHelperConfig},
		{"m3teardown.UnitDir", m3teardown.UnitDir, legacylayout.UnitDir},
		{"m3teardown.WantsDir", m3teardown.WantsDir, legacylayout.WantsDir},
		{"m3teardown.NodeUnit", m3teardown.NodeUnit, legacylayout.NodeUnit},
		{"m3teardown.HelperUnit", m3teardown.HelperUnit, legacylayout.HelperUnit},
		{"m3teardown.NetworkUnit", m3teardown.NetworkUnit, legacylayout.NetworkUnit},
		{"m3teardown.MountTarget", m3teardown.MountTarget, legacylayout.NodeMountTarget},
		{"m3teardown.NodeCredentials", m3teardown.NodeCredentials, legacylayout.NodeCredentialsDir},
		{"m3teardown.HelperRuntimeDir", m3teardown.HelperRuntimeDir, legacylayout.HelperRuntimeDir},
		{"m3teardown.NodeUser", m3teardown.NodeUser, legacylayout.RuntimeAccount},
		{"m3teardown.NodeUID", m3teardown.NodeUID, legacylayout.RuntimeUID},
		{"m3teardown.NodeGID", m3teardown.NodeGID, legacylayout.RuntimeUID},
		{"d03teardown.Hostname", d03teardown.Hostname, legacylayout.LabHostname},
		{"d03teardown.DataRoot", d03teardown.DataRoot, legacylayout.DataRoot},
		{"d03teardown.ObjectStoreUnit", d03teardown.ObjectStoreUnit, legacylayout.ObjectStoreUnit},
		{"d03teardown.ConfigRoot", d03teardown.ConfigRoot, legacylayout.ServiceConfigRoot},
		{"d03teardown.ReleaseRoot", d03teardown.ReleaseRoot, legacylayout.ServiceReleaseRoot},
		{"d03teardown.NetworkConfig", d03teardown.NetworkConfig, legacylayout.ServiceNetworkConfig},
		{"d03teardown.UnitDir", d03teardown.UnitDir, legacylayout.UnitDir},
		{"d03teardown.WantsDir", d03teardown.WantsDir, legacylayout.WantsDir},
		{"d03teardown.NodeUnit", d03teardown.NodeUnit, legacylayout.NodeUnit},
		{"d03teardown.HelperUnit", d03teardown.HelperUnit, legacylayout.HelperUnit},
		{"d03teardown.NetworkUnit", d03teardown.NetworkUnit, legacylayout.NetworkUnit},
		{"d03teardown.MountTarget", d03teardown.MountTarget, legacylayout.NodeMountTarget},
		{"d03teardown.HelperCgroup", d03teardown.HelperCgroup, legacylayout.HelperCgroup},
		{"d03teardown.HelperRuntimeDir", d03teardown.HelperRuntimeDir, legacylayout.HelperRuntimeDir},
		{"d03teardown.ServiceName", d03teardown.ServiceName, legacylayout.RuntimeAccount},
		{"d03teardown.ServiceUID", d03teardown.ServiceUID, legacylayout.RuntimeUID},
		{"d03teardown.ServiceGID", d03teardown.ServiceGID, legacylayout.RuntimeUID},
	} {
		if fmt.Sprint(c.got) != fmt.Sprint(c.want) {
			t.Errorf("%s = %v, frozen layout %v", c.what, c.got, c.want)
		}
	}
}

// historicalDirs are the historical lab teardown and purge packages and
// their commands (docs/design/rename-shapebox.md §5).
var historicalDirs = []string{
	"internal/m3teardown", "internal/d03teardown", "internal/m3purge", "internal/m5purge",
	"internal/purgeholders", // Shared only by the two historical purge tools. Scan its imports too.
	"cmd/lab-m5-teardown", "cmd/lab-m5-purge", "cmd/lab-m3-teardown", "cmd/lab-m3-purge", "cmd/lab-d03-teardown",
}

const pairedStoreReader = "internal/m3teardown/m5_published_store_linux_test.go:"

// allowedProductRefs are the only identifiers of live product packages the
// historical packages (tests included) name: functions, types, a recovery sentinel, the systemd
// journal message IDs of idleexit and the schema migrations their database
// tests apply. None is an on-host name. Adding
// one needs a review that it embeds no live on-host name, or a frozen-layout
// check (ProductNames) of the names it does embed.
var allowedProductRefs = map[string]bool{
	// Only the paired reader decodes the current transition schema and
	// checks the recovery sentinel. None of these supplies a host name.
	pairedStoreReader + "hostruntime.TransitionCleanupResult": true,
	pairedStoreReader + "hostruntime.HostGeneration":          true,
	pairedStoreReader + "hostruntime.ErrRecoveryRequired":     true,

	"hostruntime.StagedPersistentNetwork":                               true,
	"hostruntime.VerifyCompletedShutdownHistory":                        true,
	"hostruntime.VerifyTransitionCleanedCheckpointHistory":              true,
	"idleexit.MessageResources":                                         true,
	"idleexit.MessageStarted":                                           true,
	"idleexit.MessageStopped":                                           true,
	"idleexit.MessageStopping":                                          true,
	"idleexit.MessageSuccess":                                           true,
	"idleexit.Observation":                                              true,
	"idleexit.Observe":                                                  true,
	"idleexit.Props":                                                    true,
	"idleexit.Record":                                                   true,
	"idleexit.Stopped":                                                  true,
	"migrations.Apply":                                                  true,
	"serviceinstall.DeriveTeardownFile":                                 true,
	"serviceinstall.ForwardingSnapshot":                                 true,
	"serviceinstall.ObserveIPv4Forwarding":                              true,
	"serviceinstall.ParsePlan":                                          true,
	"serviceinstall.ReleaseAbandonedStagedNetwork":                      true,
	"serviceinstall.TeardownFile":                                       true,
	"serviceinstall.TeardownLayoutOf":                                   true,
	"serviceinstall.TeardownSourcePin":                                  true,
	"serviceinstall.VerifyForwardingRuntimeDrained":                     true,
	"serviceinstall.VerifyForwardingRuntimeDrainedExceptHeld":           true,
	"serviceinstall.VerifyForwardingRuntimeResidueAbsent":               true,
	"serviceinstall.VerifyForwardingWorkspaceDrained":                   true,
	"serviceinstall.VerifyForwardingWorkspaceDrainedExcept":             true,
	"serviceinstall.VerifyForwardingWorkspaceDrainedExceptHeld":         true,
	"serviceinstall.VerifyForwardingWorkspaceDrainedExceptStaged":       true,
	"serviceinstall.VerifyIPv4ForwardingNotPreparedAfterReboot":         true,
	"serviceinstall.VerifyIPv4ForwardingNotPreparedAfterRebootFromPlan": true,
	"serviceinstall.VerifyIPv4ForwardingPrepared":                       true,
	"serviceinstall.VerifyIPv4ForwardingPreparedExceptHeld":             true,
	"serviceinstall.VerifyIPv4ForwardingPreparedExceptStaged":           true,
	"serviceinstall.VerifyIPv4ForwardingRolledBack":                     true,
}

func modulePath(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^module\s+(\S+)\s*$`).FindSubmatch(b)
	if m == nil {
		t.Fatal("go.mod has no module line")
	}
	return string(m[1])
}

type goFile struct {
	path string
	file *ast.File
}

func parseDir(t *testing.T, dir string) []goFile {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(repoRoot, dir))
	if err != nil {
		t.Fatal(err)
	}
	var out []goFile
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		p := filepath.Join(repoRoot, dir, e.Name())
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, goFile{dir + "/" + e.Name(), f})
	}
	if len(out) == 0 {
		t.Fatalf("%s has no Go files", dir)
	}
	return out
}

// TestHistoricalToolsTakeNoLiveName: the historical packages name nothing of
// a live product package but the reviewed functions and types in
// allowedProductRefs, so they cannot pick up a live constant or variable
// (a unit name, a path) that the rename would change under them.
func TestHistoricalToolsTakeNoLiveName(t *testing.T) {
	mod := modulePath(t)
	historical := map[string]bool{mod + "/internal/legacylayout": true}
	for _, d := range historicalDirs {
		historical[mod+"/"+d] = true
	}
	used := map[string]bool{}
	for _, d := range historicalDirs {
		for _, f := range parseDir(t, d) {
			imports := map[string]string{}
			for _, spec := range f.file.Imports {
				path, _ := strconv.Unquote(spec.Path.Value)
				if !strings.HasPrefix(path, mod+"/") || historical[path] {
					continue
				}
				name := filepath.Base(path)
				if spec.Name != nil {
					name = spec.Name.Name
				}
				if name == "." || name == "_" {
					t.Errorf("%s: %s import of %s", f.path, name, path)
					continue
				}
				imports[name] = filepath.Base(path)
			}
			ast.Inspect(f.file, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				x, ok := sel.X.(*ast.Ident)
				if !ok {
					return true
				}
				pkg, ok := imports[x.Name]
				if !ok {
					return true
				}
				ref := pkg + "." + sel.Sel.Name
				if scoped := f.path + ":" + ref; allowedProductRefs[scoped] {
					ref = scoped
				}
				used[ref] = true
				if !allowedProductRefs[ref] {
					t.Errorf("%s names %s: a historical lab tool takes no name from a live product package (spell it in the package, equal to internal/legacylayout)", f.path, ref)
				}
				return true
			})
		}
	}
	var stale []string
	for ref := range allowedProductRefs {
		if !used[ref] {
			stale = append(stale, ref)
		}
	}
	sort.Strings(stale)
	if len(stale) != 0 {
		t.Errorf("allowedProductRefs entries no historical package uses (remove them): %v", stale)
	}
}

// checksLayout: st is if err := legacylayout.Check(); err != nil { return nil, err }.
func checksLayout(st ast.Stmt) bool {
	is, ok := st.(*ast.IfStmt)
	if !ok || is.Else != nil || len(is.Body.List) != 1 {
		return false
	}
	as, ok := is.Init.(*ast.AssignStmt)
	if !ok || as.Tok != token.DEFINE || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return false
	}
	errID, ok := as.Lhs[0].(*ast.Ident)
	if !ok {
		return false
	}
	c, ok := as.Rhs[0].(*ast.CallExpr)
	if !ok || len(c.Args) != 0 {
		return false
	}
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Check" {
		return false
	}
	if x, ok := sel.X.(*ast.Ident); !ok || x.Name != "legacylayout" {
		return false
	}
	cond, ok := is.Cond.(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ {
		return false
	}
	if l, ok := cond.X.(*ast.Ident); !ok || l.Name != errID.Name {
		return false
	}
	if r, ok := cond.Y.(*ast.Ident); !ok || r.Name != "nil" {
		return false
	}
	ret, ok := is.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 2 {
		return false
	}
	r, ok := ret.Results[1].(*ast.Ident)
	return ok && r.Name == errID.Name
}

// TestHistoricalHostAdaptersCheckLayout: each historical real-host adapter
// refuses to run when the product layout left the frozen one.
func TestHistoricalHostAdaptersCheckLayout(t *testing.T) {
	for _, path := range []string{"internal/m3teardown/host_linux.go", "internal/d03teardown/host_linux.go"} {
		var found *ast.FuncDecl
		for _, f := range parseDir(t, filepath.Dir(path)) {
			if f.path != path {
				continue
			}
			for _, d := range f.file.Decls {
				if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "NewHost" {
					found = fn
				}
			}
		}
		if found == nil {
			t.Fatalf("%s: no NewHost", path)
		}
		// Exactly if err := legacylayout.Check(); err != nil { return nil, err }
		// at the top level of NewHost: a discarded result does not refuse.
		checked := false
		for _, st := range found.Body.List {
			if checksLayout(st) {
				checked = true
			}
		}
		if !checked {
			t.Errorf("%s: NewHost does not refuse on legacylayout.Check (if err := legacylayout.Check(); err != nil { return nil, err })", path)
		}
	}
}
