package transitiontest

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
)

// seedValues runs the fixture builders once and indexes every struct value
// reachable from their results by type. Fuzz targets use it to seed request
// bodies with real, self-consistent commands, executions and receipts
// (SEC-14). A builder that panics (refuses its own fixture) fails every
// caller, so a broken builder cannot silently shrink the seed corpus.
var seedValues = sync.OnceValue(func() map[reflect.Type]reflect.Value {
	var roots []any
	try := func(build func() []any) { roots = append(roots, runSeedBuilder(len(roots), build)...) }
	r := OrdinaryResume()
	r.MachineCommandSHA256 = strings.Repeat("9", 64) // bound, as the CP issues it
	try(func() []any { c, v := Resume(); return []any{c, v} })
	try(func() []any { return []any{r} })
	try(func() []any {
		return []any{Terminal(), Disposal(), PredecessorDisposal(), AmbiguousDisposal(), ResumeExecution()}
	})
	try(func() []any { c, v := Collect(); return []any{c, v, CollectResult(c, c.IssuedAt)} })
	try(func() []any { c := Cleanup(); return []any{c, CleanupResult(c, c.IssuedAt), Observation(c.IssuedAt)} })
	try(func() []any {
		return []any{TerminalExecution(), TerminalResult(), DisposalExecution(), DisposalResult(), PredecessorDisposalExecution(), PredecessorDisposalResult()}
	})
	try(func() []any {
		a, b, c := Ambiguous()
		return []any{a, b, c, AmbiguousDisposalExecution(), AmbiguousDisposalResult()}
	})
	try(func() []any { c, v := TransitionCleanup(); return []any{c, v, ResumeResult()} })
	try(func() []any {
		return []any{ResumeRetirementExecution(), ResumeRetirementResult(), ResumeRetirementRefusal()}
	})
	try(func() []any { c, v := Suspend(); return []any{c, v, Discovery()} })
	try(func() []any { return []any{Launched(r), RecoveryObservation(r)} })
	try(func() []any { return []any{Refusal(r)} })
	try(func() []any { c, v := Abort(r); return []any{c, v} })
	try(func() []any { c, v := CheckpointCollect(); return []any{c, v} })
	try(func() []any { c, v := CheckpointCleanup(); return []any{c, v} })
	try(func() []any { c, v := Cold(r); return []any{c, v} })
	try(func() []any { c, v := ColdDisposal(r); return []any{c, v} })
	try(func() []any { c, v := ColdLaunchRecovery(r); return []any{c, v} })
	try(func() []any { c, v := ColdContainedRecovery(r); return []any{c, v} })
	try(func() []any { c, e, v := OrdinaryRecovery(r); return []any{c, e, v} })
	try(func() []any { c, e, v := OrdinaryRecoveryRepair(r); return []any{c, e, v} })
	try(func() []any { c, e, v := OrdinaryDisposal(r); return []any{c, e, v} })
	try(func() []any { c, _, e, v := OrdinaryCleanup(r); return []any{c, e, v} })
	try(func() []any {
		c := Export(strings.Repeat("e6", 16), "node-a")
		return []any{c, ExportReleased(c, "verified")}
	})
	out := map[reflect.Type]reflect.Value{}
	var walk func(reflect.Value, int)
	walk = func(v reflect.Value, depth int) {
		if depth > 8 || !v.IsValid() {
			return
		}
		switch v.Kind() {
		case reflect.Pointer:
			if !v.IsNil() {
				walk(v.Elem(), depth)
			}
		case reflect.Slice:
			if v.Len() > 0 {
				walk(v.Index(0), depth+1)
			}
		case reflect.Struct:
			if _, seen := out[v.Type()]; !seen {
				out[v.Type()] = v
			}
			for i := 0; i < v.NumField(); i++ {
				if v.Type().Field(i).IsExported() {
					walk(v.Field(i), depth+1)
				}
			}
		}
	}
	for _, v := range roots {
		walk(reflect.ValueOf(v), 0)
	}
	return out
})

// runSeedBuilder runs one seed builder and re-panics with its position if the
// builder panics.
func runSeedBuilder(at int, build func() []any) []any {
	defer func() {
		if r := recover(); r != nil {
			panic(fmt.Sprintf("transitiontest: seed builder after %d roots panicked: %v", at, r))
		}
	}()
	return build()
}

// FillSeed sets dst (a pointer to a struct) to a fixture value of its type,
// or else sets each of its exported fields, and pointers to them, that has a
// fixture value. It reports whether anything was set.
func FillSeed(dst any) bool {
	values := seedValues()
	v := reflect.ValueOf(dst)
	if v.Kind() != reflect.Pointer || v.IsNil() {
		return false
	}
	v = v.Elem()
	if c, ok := values[v.Type()]; ok {
		v.Set(c)
		return true
	}
	if v.Kind() != reflect.Struct {
		return false
	}
	filled := false
	for i := 0; i < v.NumField(); i++ {
		if !v.Type().Field(i).IsExported() {
			continue
		}
		f := v.Field(i)
		if c, ok := values[f.Type()]; ok {
			f.Set(c)
			filled = true
		} else if f.Kind() == reflect.Pointer {
			if c, ok := values[f.Type().Elem()]; ok {
				p := reflect.New(f.Type().Elem())
				p.Elem().Set(c)
				f.Set(p)
				filled = true
			}
		}
	}
	return filled
}
