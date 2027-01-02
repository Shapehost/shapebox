package hostruntime

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

const rebootFleetSource = "internal/hostruntime/fleet_reboot_linux.go"
const rebootFleetCaller = "internal/serviceinstall/upgrade_reboot_owner_linux.go:rebootReview.withFiles"

// Every reference is checked, including inactive build tags and function
// values. The exported creation primitive is reserved for the guarded
// installed recovery owner; a new caller requires explicit review here.
func scanRebootFleetSources(sources []lockSource) []string {
	declared := map[string]string{
		"ClaimRebootFleet": rebootFleetSource + ":ClaimRebootFleet",
		"rebootFleetReady": rebootFleetSource + ":rebootFleetReady",
	}
	callers := map[string]string{"ClaimRebootFleet": rebootFleetCaller, "rebootFleetReady": declared["ClaimRebootFleet"]}
	wantCalls := map[string]int{"ClaimRebootFleet": 1, "rebootFleetReady": 2}
	decls, calls := map[string]int{}, map[string]int{}
	var failures []string
	for _, src := range sources {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, src.path, src.raw, 0)
		if err != nil {
			failures = append(failures, src.path+": "+err.Error())
			continue
		}
		if src.path == rebootFleetSource && !strings.HasPrefix(string(src.raw), "//go:build linux\n\n") {
			failures = append(failures, src.path+": primitive must be ordinary Linux code")
		}
		for _, decl := range file.Decls {
			where := src.path + ":<package>"
			allowed := map[*ast.Ident]bool{}
			if fn, ok := decl.(*ast.FuncDecl); ok {
				where = src.path + ":" + funcName(fn)
				if expected, protected := declared[fn.Name.Name]; protected {
					decls[fn.Name.Name]++
					allowed[fn.Name] = where == expected && fn.Recv == nil
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				var id *ast.Ident
				switch callee := call.Fun.(type) {
				case *ast.Ident:
					id = callee
				case *ast.SelectorExpr:
					id = callee.Sel
				}
				if id != nil && callers[id.Name] != "" {
					calls[id.Name]++
					allowed[id] = where == callers[id.Name]
					if id.Name == "rebootFleetReady" {
						args := []string{"ctx", "limits", "previousBoot", "currentBoot", "check"}
						if len(call.Args) != len(args) {
							allowed[id] = false
						} else {
							for i, arg := range call.Args {
								value, ok := arg.(*ast.Ident)
								if !ok || value.Name != args[i] {
									allowed[id] = false
								}
							}
						}
					}
				}
				return true
			})
			ast.Inspect(decl, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if ok && (declared[id.Name] != "" && !allowed[id] || id.Name == "INS01RebootFleet") {
					failures = append(failures, where+": unreviewed reference to "+id.Name)
				}
				return true
			})
		}
	}
	for name := range declared {
		if decls[name] != 1 || calls[name] != wantCalls[name] {
			failures = append(failures, fmt.Sprintf("%s: %d declarations, %d calls", name, decls[name], calls[name]))
		}
	}
	return failures
}

func TestRebootFleetCallerGuard(t *testing.T) {
	for _, failure := range scanRebootFleetSources(moduleLockSources(t)) {
		t.Error(failure)
	}
}

func TestRebootFleetGuardRefusals(t *testing.T) {
	base := []lockSource{
		{path: rebootFleetSource, raw: []byte("//go:build linux\n\npackage hostruntime\nfunc ClaimRebootFleet() { rebootFleetReady(ctx, limits, previousBoot, currentBoot, check); rebootFleetReady(ctx, limits, previousBoot, currentBoot, check) }\nfunc rebootFleetReady() {}")},
		{path: "internal/serviceinstall/upgrade_reboot_owner_linux.go", raw: []byte("package serviceinstall\nfunc (r *rebootReview) withFiles() { hostruntime.ClaimRebootFleet() }")},
	}
	if got := scanRebootFleetSources(base); len(got) != 0 {
		t.Fatal("valid source fixture refused", got)
	}
	for name, extra := range map[string]string{
		"direct":       "func other() { hostruntime.ClaimRebootFleet() }",
		"alias":        "func other() { f := hostruntime.ClaimRebootFleet; f() }",
		"import_alias": "func other() { hr.ClaimRebootFleet() }",
		"dot_import":   "func other() { ClaimRebootFleet() }",
		"package":      "var escaped = hostruntime.ClaimRebootFleet",
		"initializer":  "var escaped = hostruntime.ClaimRebootFleet()",
		"private":      "func other() { rebootFleetReady() }",
		"old_entry":    "func other() { hostruntime.INS01RebootFleet() }",
	} {
		t.Run(name, func(t *testing.T) {
			sources := append(append([]lockSource(nil), base...), lockSource{path: "internal/other/caller.go", raw: []byte("package other\n" + extra)})
			if len(scanRebootFleetSources(sources)) == 0 {
				t.Fatal("unreviewed reference accepted")
			}
		})
	}
	for name, change := range map[string]func([]lockSource){
		"missing_caller": func(s []lockSource) { s[1].raw = []byte("package serviceinstall") },
		"wrong_owner": func(s []lockSource) {
			s[1].raw = []byte("package serviceinstall\nfunc (r *other) withFiles() { hostruntime.ClaimRebootFleet() }")
		},
		"guard_alias": func(s []lockSource) {
			s[0].raw = []byte(strings.Replace(string(s[0].raw), "rebootFleetReady(ctx,", "rebootFleetReady(other,", 1))
		},
		"test_tag": func(s []lockSource) {
			s[0].raw = []byte(strings.Replace(string(s[0].raw), "//go:build linux", "//go:build linux && integration", 1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			sources := append([]lockSource(nil), base...)
			change(sources)
			if len(scanRebootFleetSources(sources)) == 0 {
				t.Fatal("changed boundary accepted")
			}
		})
	}
}
