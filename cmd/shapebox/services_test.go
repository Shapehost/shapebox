package main

import (
	"io"
	"testing"
)

func TestServiceInstallFlags(t *testing.T) {
	for _, args := range [][]string{{"node", "service-plan"}, {"node", "service-apply"}, {"node", "service-plan", "--config", "/missing", "--output", "/missing", "--plan", "/missing"}, {"node", "service-apply", "--plan", "/missing", "--output", "/missing"}, {"node", "service-apply", "--plan", "/missing", "extra"}} {
		if err := run(args, io.Discard); err == nil {
			t.Fatalf("accepted invalid flags: %v", args)
		}
	}
}
