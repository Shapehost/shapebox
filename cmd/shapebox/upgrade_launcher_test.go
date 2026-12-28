package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

func TestUpgradeLauncherRefusal(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, args := range [][]string{
		{"node", "upgrade-supervisor-check"},
		{"node", "upgrade-supervisor-check", "--plan-sha256", strings.ToUpper(digest)},
		{"node", "upgrade-supervisor-check", "--plan-sha256", digest, "--apply"},
		{"node", "upgrade-supervisor-check", "--plan-sha256", digest, "--plan-sha256", digest},
		{serviceinstall.UpgradeSupervisorChildCommand},
		{serviceinstall.UpgradeSupervisorChildCommand, digest, "invalid-boot", "invalid-deadline"},
	} {
		var out bytes.Buffer
		if err := run(args, &out); err == nil || out.Len() != 0 {
			t.Fatalf("unexpected launcher response to %q: %q, %v", args, out.String(), err)
		}
	}
}
