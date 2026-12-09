package guestexec

import (
	"testing"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

// TestSEC16HostileComponentsRefused injects every SEC-16 hostile path
// component into the command's category (c) identifier, which the host joins
// into journal paths, and requires the public validator to refuse it.
func TestSEC16HostileComponentsRefused(t *testing.T) {
	c := commandFixture()
	if func(c Command) bool { return c.Validate() != nil }(c) {
		t.Fatal("fixture is not valid")
	}
	mutations, found := hostpathtest.Mutate(c, map[string]bool{"guestexec.Command.ExecID": true})
	if !found["guestexec.Command.ExecID"] || len(mutations) != len(hostpathtest.Components()) {
		t.Fatalf("fixture has no guestexec.Command.ExecID (%d mutations)", len(mutations))
	}
	for _, m := range mutations {
		if !func(c Command) bool { return c.Validate() != nil }(m.Value.(Command)) {
			t.Errorf("%s = %s %q accepted", m.Path, m.Case.Name, m.Case.Value)
		}
	}
}
