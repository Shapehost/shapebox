package serviceinstall

import (
	"context"
	"testing"
)

// TeardownSystemctl allows only stop and reset-failed of one installation
// unit and a bare daemon-reload; every other action or unit is refused
// before any command runs (CKP-02 T3).
func TestTeardownSystemctlAllowlist(t *testing.T) {
	for _, c := range [][]string{
		{"start", nodeUnitName}, {"enable", nodeUnitName}, {"disable", nodeUnitName}, {"mask", nodeUnitName}, {"kill", helperUnitName}, {"restart", helperUnitName},
		{"stop"}, {"stop", nodeUnitName, helperUnitName}, {"stop", "sshd.service"}, {"reset-failed", "agents-cloud-node"},
		{"daemon-reload", nodeUnitName}, {"", nodeUnitName},
	} {
		if TeardownSystemctl(context.Background(), c[0], c[1:]...) == nil {
			t.Fatalf("allowed %q", c)
		}
	}
}
