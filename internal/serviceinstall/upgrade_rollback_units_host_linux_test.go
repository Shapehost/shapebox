//go:build integration

package serviceinstall

import (
	"os"
	"strings"
	"testing"
)

// Exercise the actual systemctl projection on a known Ubuntu test host.
// These are existing system units, never substitutes for installed agents.
func TestRollbackHostUnits(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_ROLLBACK_HOST_READS") != "1" {
		t.Skip("requires explicit read-only systemd review")
	}
	for _, tc := range []struct {
		name, active, sub, state string
		triggered                bool
	}{
		{"systemd-pstore.service", "inactive", "dead", "enabled", false},
		{"systemd-modules-load.service", "active", "exited", "static", false},
		{"systemd-tmpfiles-clean.service", "inactive", "dead", "static", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := ServiceState{LoadState: "loaded", ActiveState: tc.active, SubState: tc.sub, FragmentPath: "/usr/lib/systemd/system/" + tc.name, UnitFileState: tc.state}
			var prior uint64
			for pass := range 2 {
				if current, e := showUpgradeReload(t.Context(), tc.name); e != nil || string(current) != "NeedDaemonReload=no\n" {
					t.Fatal("manager freshness", e, string(current))
				}
				raw, err := showUpgradeUnit(t.Context(), tc.name)
				if err != nil {
					t.Fatal(err)
				}
				group, stamp, err := parseRollbackUnit(raw, tc.name, want)
				if tc.triggered {
					// Validate every other field independently so a missing unit
					// or a different refusal cannot satisfy the timer check.
					const timer = "TriggeredBy=systemd-tmpfiles-clean.timer\n"
					if err != ErrRecoveryRequired || group != "" || stamp != 0 || strings.Count(string(raw), timer) != 1 {
						t.Fatal("expected timer refusal")
					}
					clean := strings.Replace(string(raw), timer, "TriggeredBy=\n", 1)
					group, stamp, err = parseRollbackUnit([]byte(clean), tc.name, want)
				}
				if err != nil || group != "" || stamp == 0 || pass != 0 && stamp != prior {
					t.Fatal("expected stable systemd observation", err)
				}
				prior = stamp
			}
		})
	}
}
