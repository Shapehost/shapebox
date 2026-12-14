package main

import (
	"os"
	"testing"
)

func TestRefusesOverrides(t *testing.T) {
	old := os.Args
	t.Cleanup(func() { os.Args = old })
	for _, arg := range []string{"apply", "--decision=accept-loss", "--inventory=x", "--plan=x", "--output=x", "--help", ""} {
		os.Args = []string{"plan", arg}
		r := report{Status: "refused"}
		if inspect(&r) || r.Reason != "no_arguments_permitted" || r.Status != "refused" || r.Applicable || r.Digest != "" {
			t.Fatalf("unexpected result for %q: %+v", arg, r)
		}
	}
}

func TestRefusesNonRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("never inspect a real installation from tests")
	}
	old := os.Args
	t.Cleanup(func() { os.Args = old })
	os.Args = []string{"plan"}
	r := report{Status: "refused"}
	if inspect(&r) || r.Reason != "root_required" {
		t.Fatalf("unexpected non-root result: %+v", r)
	}
}
