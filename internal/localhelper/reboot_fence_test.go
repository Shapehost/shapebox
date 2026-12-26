package localhelper

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestWithRebootRecoveryFenceBindsConfiguredRegistry(t *testing.T) {
	p := hostruntime.Profile{Version: 1, Workspace: "/srv/runtime"}
	if got := withRebootRecoveryFence(Config{}, p); !reflect.DeepEqual(got, p) {
		t.Fatal("profile changed without reboot recovery configuration")
	}
	identity := hostruntime.ObjectIdentity{Device: 1, Inode: 2}
	c := Config{RebootRecovery: &RebootRecoveryConfig{StateDirectory: "/var/lib/shapebox/reboot", StateDirectoryIdentity: identity}}
	got := withRebootRecoveryFence(c, p)
	if want := hostruntime.WithRecoveryState(p, c.RebootRecovery.StateDirectory, identity); !reflect.DeepEqual(got, want) || reflect.DeepEqual(got, p) {
		t.Fatal("configured reboot recovery registry not bound")
	}
}

// TestRuntimeOpensBindRebootRecoveryFence keeps every helper mode that opens a
// runtime fleet or manager (ordinary and historical recovery) on a profile
// bound to the reboot recovery registry. An unbound profile silently disables
// the hostruntime fence.
func TestRuntimeOpensBindRebootRecoveryFence(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	opens := map[string]bool{"NewPersistentFleet": true, "NewDelegatedPersistentFleet": true, "NewPersistentManager": true, "OpenRetainedRecoveryFleet": true}
	checked := 0
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			bound := false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch f := call.Fun.(type) {
				case *ast.Ident:
					if f.Name == "withRebootRecoveryFence" {
						bound = true
					}
				case *ast.SelectorExpr:
					if x, ok := f.X.(*ast.Ident); ok && x.Name == "hostruntime" && opens[f.Sel.Name] {
						checked++
						if !bound {
							t.Errorf("%s: %s opens %s without binding the reboot recovery fence", fset.Position(call.Pos()), fn.Name.Name, f.Sel.Name)
						}
					}
				}
				return true
			})
		}
	}
	if checked < 4 {
		t.Fatalf("found only %d runtime opens; scanner is stale", checked)
	}
}
