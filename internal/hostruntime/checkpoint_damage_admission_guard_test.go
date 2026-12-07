package hostruntime

import (
	"go/ast"
	"testing"
)

// TestCheckpointDamageAdmissionCallerGuard: the damage admission (CKP-117)
// tolerates the probed capture's unreadable metadata, so its projection may
// admit only the read-only diagnosis. Each step may be named only by the one
// function listed for it: a second product caller (a claim, an abort, a
// collection, S2's fence) must be reviewed and listed here.
func TestCheckpointDamageAdmissionCallerGuard(t *testing.T) {
	type site struct{ fn, recv string }
	steps := map[string]site{
		"checkpointDamageProbeManager":   {"ProbeCheckpointDamage", "PersistentFleet"},
		"readCheckpointDamageProjection": {"checkpointDamageProbeManager", "PersistentFleet"},
		"checkpointDamageTolerance":      {"readCheckpointDamageProjection", ""},
		"damageTolerated":                {"readCheckpointAccountingProjectionWith", ""},
	}
	recv := func(fn *ast.FuncDecl) string {
		if fn.Recv == nil || len(fn.Recv.List) == 0 {
			return ""
		}
		x := fn.Recv.List[0].Type
		if s, ok := x.(*ast.StarExpr); ok {
			x = s.X
		}
		if id, ok := x.(*ast.Ident); ok {
			return id.Name
		}
		return "?"
	}
	seen := map[string]int{}
	for _, h := range hostruntimeFuncs(t) {
		ast.Inspect(h.fn.Body, func(n ast.Node) bool {
			// A selector's name is an *ast.Ident too, so this sees calls,
			// method values and type names alike, each once.
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			name := id.Name
			want, ok := steps[name]
			if !ok {
				return true
			}
			if h.fn.Name.Name != want.fn || recv(h.fn) != want.recv {
				t.Errorf("%s %s references the damage admission step %s: only %s may", h.file, h.fn.Name.Name, name, want.fn)
			}
			seen[name]++
			return true
		})
	}
	for name := range steps {
		if seen[name] != 1 {
			t.Errorf("damage admission step %s referenced %d times, want 1 (guard is stale?)", name, seen[name])
		}
	}
}
