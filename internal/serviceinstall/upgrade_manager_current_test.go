package serviceinstall

import (
	"context"
	"testing"
)

func TestUpgradeManagerCurrent(t *testing.T) {
	const ok = "NeedDaemonReload=no\n"
	for _, tc := range []struct{ name, reply string }{
		{"current", ok}, {"unmanaged", ok}, {"missing", ""}, {"stale", "NeedDaemonReload=yes\n"}, {"duplicate", ok + ok}, {"malformed", "NeedDaemonReload=false\n"}, {"truncated", "NeedDaemonReload=no"}, {"error", ok}, {"canceled", ok}, {"forwarding", "NeedDaemonReload=yes\n"}, {"helper", "NeedDaemonReload=yes\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			p := Plan{Forwarding: &ForwardingPlan{}}
			want := []string{networkUnitName, helperUnitName, nodeUnitName}
			if tc.name == "unmanaged" {
				p.Forwarding = nil
				want = want[1:]
			}
			if tc.name == "forwarding" {
				want = want[:1]
			}
			if tc.name == "helper" {
				want = want[:2]
			}
			calls := 0
			err := requireCurrentUnits(ctx, p, func(_ context.Context, unit string) ([]byte, error) {
				if calls >= len(want) || unit != want[calls] {
					t.Fatal(unit)
				}
				calls++
				if calls < len(want) {
					return []byte(ok), nil
				}
				if tc.name == "error" {
					return []byte(ok), context.Canceled
				}
				if tc.name == "canceled" {
					cancel()
				}
				return []byte(tc.reply), nil
			})
			var expected error = ErrRecoveryRequired
			if tc.name == "current" || tc.name == "unmanaged" {
				expected = nil
			}
			if err != expected || calls != len(want) {
				t.Fatal(err, calls)
			}
		})
	}
}
