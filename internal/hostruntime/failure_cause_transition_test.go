package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// CKP-12 remainder: a failed transition preparation or launch keeps its
// typed cause. Transition stages are named, the shared runtime boot stages
// still win when the boot failed, and no error text reaches the cause.
func TestTransitionResumeFailureCausePerStage(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want FailureCause
	}{
		{"provenance generation drift", checkpointResumeFailure("transition_provenance", withHostDetail("root host generation changed", fmt.Errorf("%s: %w", failureSecret, ErrGenerationConflict))),
			FailureCause{Version: 1, Stage: "transition_provenance", Class: "unknown", Message: "root host generation changed"}},
		{"provenance capture detail", checkpointResumeFailure("transition_provenance", withHostDetail("target capture", withHostDetail("capture order", ErrRecoveryRequired))),
			FailureCause{Version: 1, Stage: "transition_provenance", Class: "recovery_required", Message: "target capture: capture order"}},
		{"payload errno", checkpointResumeFailure("transition_payload", &os.PathError{Op: "open", Path: "/" + failureSecret, Err: syscall.ENOENT}),
			FailureCause{Version: 1, Stage: "transition_payload", Class: "not_found", Errno: int(syscall.ENOENT), ErrnoName: errnoName(syscall.ENOENT)}},
		{"route retired", checkpointResumeFailure("transition_route", ErrRecoveryRequired),
			FailureCause{Version: 1, Stage: "transition_route", Class: "recovery_required"}},
		{"capacity busy", checkpointResumeFailure("fleet_capacity", ErrBusy),
			FailureCause{Version: 1, Stage: "fleet_capacity", Class: "busy"}},
		// verify's tag inside the boot's before-spawn guard: the first tag
		// in the chain wins over the boot stage and the launch core stage.
		{"verify inside boot", checkpointResumeFailure("backend_start", checkpointResumeFailure("runtime_preparation", checkpointResumeFailure("transition_source_fence", ErrRecoveryRequired))),
			FailureCause{Version: 1, Stage: "transition_source_fence", Class: "recovery_required"}},
		{"runtime boot stage", errors.Join(checkpointResumeFailure("backend_start", checkpointResumeFailure("network_rebind", withHostDetail("restore gate guest route", &hostCommandError{text: "bounded network command failed", program: "ip", exit: 2}))), ErrRecoveryRequired),
			FailureCause{Version: 1, Stage: "network_rebind", Class: "unknown", Message: "restore gate guest route: ip exit 2"}},
		{"session canceled", checkpointResumeFailure("transition_session", fmt.Errorf("%s: %w", failureSecret, context.Canceled)),
			FailureCause{Version: 1, Stage: "transition_session", Class: "canceled"}},
		{"untagged stage", &CheckpointResumeFailure{Stage: "guest_said_" + failureSecret, Err: ErrBusy},
			FailureCause{Version: 1, Stage: "unknown", Class: "busy"}},
		{"opaque", errors.New(failureSecret),
			FailureCause{Version: 1, Stage: "unknown", Class: "unknown"}},
		{"invalid result", nil,
			FailureCause{Version: 1, Stage: "response_validation", Class: "invalid_result"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := TransitionResumeFailureCause(tc.err)
			if runtime.GOOS != "linux" && tc.want.Errno != 0 {
				tc.want.Errno, tc.want.ErrnoName = 0, ""
			}
			if got != tc.want || !got.Valid() {
				t.Fatalf("cause\n got %+v (valid %t)\nwant %+v", got, got.Valid(), tc.want)
			}
			raw, _ := json.Marshal(got)
			for _, leak := range []string{"GUEST_SECRET", "private", "token", "\x1b", "\\u001b", "said"} {
				if strings.Contains(string(raw), leak) {
					t.Fatalf("cause leaked %q: %s", leak, raw)
				}
			}
		})
	}
	// The ordinary projection never emits a transition-only stage, so the
	// v1 checkpoint_resume_failure event keeps its exact stage set.
	if c := CheckpointResumeFailureCause(checkpointResumeFailure("transition_payload", ErrBusy)); c.Stage != "unknown" || c.Class != "busy" {
		t.Fatal("ordinary projection named a transition stage", c)
	}
	for stage := range transitionResumeStages {
		if resumeDiagnosticStages[stage] || !TransitionOnlyStage(stage) {
			t.Fatal("transition stage overlaps the ordinary set", stage)
		}
		if !(FailureCause{Version: 1, Stage: stage, Class: "unknown"}).Valid() {
			t.Fatal("transition stage refused", stage)
		}
	}
	if TransitionOnlyStage("manager_claim") || TransitionOnlyStage("unknown") {
		t.Fatal("ordinary stage reported transition-only")
	}
}

func TestTransitionRefusalCause(t *testing.T) {
	want := FailureCause{Version: 1, Stage: "transition_generation", Class: "invalid", Message: "node generation changed"}
	if got := TransitionRefusalCause("transition_generation", "invalid", "node generation changed"); got != want {
		t.Fatal("refusal cause", got)
	}
	for _, bad := range [][3]string{
		{"manager_claim", "invalid", "x"},              // not a transition stage
		{"transition_generation", "exit", "x"},         // class out of set
		{"transition_generation", "invalid", "/etc/x"}, // detail out of pattern
		{"transition_generation", "invalid", failureSecret},
		{"transition_authority", "permission", strings.Repeat("a", MaxFailureCauseMessage+1)},
	} {
		if c := TransitionRefusalCause(bad[0], bad[1], bad[2]); c != (FailureCause{}) || c.Valid() {
			t.Fatalf("%q accepted: %+v", bad, c)
		}
	}
}

// Provenance: every message detail in host code is a string literal (or a
// literal joined with the constant stage name of the network steps), and
// every stage tag is a literal or the function's own stage variable. No
// call can carry err.Error(), guest output or request bytes into a cause.
func TestFailureCauseDetailsAreHostLiterals(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal(err)
	}
	literal := func(e ast.Expr) bool {
		l, ok := e.(*ast.BasicLit)
		return ok && l.Kind == token.STRING
	}
	stageIdent := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		return ok && id.Name == "stage"
	}
	calls := map[string]int{}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		// #668 review: a cause message is set only by failureCauseDetails
		// (host details of the chain) and TransitionRefusalCause (whose
		// callers the helper scan pins to literals).
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			allowed := name == "failure_cause.go" && (fn.Name.Name == "failureCauseDetails" || fn.Name.Name == "TransitionRefusalCause")
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch v := n.(type) {
				case *ast.CompositeLit:
					if id, ok := v.Type.(*ast.Ident); ok && id.Name == "FailureCause" {
						for _, el := range v.Elts {
							kv, ok := el.(*ast.KeyValueExpr)
							if !ok {
								t.Errorf("%s: positional FailureCause literal", fset.Position(v.Pos()))
							} else if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "Message" && !allowed {
								t.Errorf("%s: FailureCause literal sets Message outside the projection", fset.Position(v.Pos()))
							}
						}
					}
				case *ast.AssignStmt:
					for _, lhs := range v.Lhs {
						if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "Message" && !allowed {
							t.Errorf("%s: assigns a Message field outside the cause projection", fset.Position(v.Pos()))
						}
					}
				}
				return true
			})
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			id, ok := call.Fun.(*ast.Ident)
			if !ok {
				return true
			}
			arg := call.Args[0]
			switch id.Name {
			case "withHostDetail":
				calls[id.Name]++
				if bin, ok := arg.(*ast.BinaryExpr); ok && bin.Op == token.ADD && literal(bin.X) && stageIdent(bin.Y) {
					return true
				}
				// CKP-108: the guard's mismatch detail names the differing
				// top-level JSON fields of host structs (their tags, never
				// values); TestTransitionProvenanceRefusalNamesTheDifference
				// pins its form and bound. Only the provenance file may use it.
				if inner, ok := arg.(*ast.CallExpr); ok && name == "checkpoint_transition_provenance.go" {
					if fn, ok := inner.Fun.(*ast.Ident); ok && fn.Name == "transitionFieldDifference" {
						return true
					}
				}
				if !literal(arg) {
					t.Errorf("%s: withHostDetail detail is not a host literal", fset.Position(call.Pos()))
				}
			case "checkpointResumeFailure":
				calls[id.Name]++
				if !literal(arg) && !stageIdent(arg) {
					t.Errorf("%s: checkpointResumeFailure stage is not a literal or the stage variable", fset.Position(call.Pos()))
				}
			}
			return true
		})
	}
	// The transition provenance and launch tags of this change are present.
	if calls["withHostDetail"] < 20 || calls["checkpointResumeFailure"] < 12 {
		t.Fatalf("scan found too few call sites: %v", calls)
	}
}
