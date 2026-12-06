package transitiontest

import (
	"strings"
	"testing"
)

// Every seed builder runs without panicking, and a builder that panics fails
// the caller instead of being skipped.
func TestSeedBuildersDoNotPanic(t *testing.T) {
	if n := len(seedValues()); n < 50 {
		t.Fatalf("only %d seed types", n)
	}
	defer func() {
		r := recover()
		if s, ok := r.(string); !ok || !strings.Contains(s, "seed builder after 3 roots panicked: broken") {
			t.Fatalf("panicking builder not reported: %v", r)
		}
	}()
	runSeedBuilder(3, func() []any { panic("broken") })
	t.Fatal("panicking builder was skipped")
}
