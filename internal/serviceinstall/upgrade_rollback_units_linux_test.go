package serviceinstall

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestRollbackUnits(t *testing.T) {
	var installed Plan
	installed.Config.Installer.EnableService = true
	installed.Config.ManagedIPv4Forwarding = true
	installed.Forwarding = &ForwardingPlan{}
	record := func(unit, group, state, active, sub, changed string) string {
		return "Id=" + unit + "\nLoadState=loaded\nActiveState=" + active + "\nSubState=" + sub +
			"\nFragmentPath=/etc/systemd/system/" + unit + "\nUnitFileState=" + state +
			"\nDropInPaths=\nMainPID=0\nJob=\nTriggeredBy=\nControlPID=0\nControlGroup=" + group +
			"\nStateChangeTimestampMonotonic=" + changed + "\n"
	}
	node := record(nodeUnitName, nodeMemoryCgroup, "enabled", "inactive", "dead", "101")
	helper := record(helperUnitName, "", "enabled", "inactive", "dead", "102")
	network := record(networkUnitName, "/system.slice/"+networkUnitName, "static", "active", "exited", "31")
	show := func(_ context.Context, unit string) ([]byte, error) {
		switch unit {
		case nodeUnitName:
			return []byte(node), nil
		case helperUnitName:
			return []byte(helper), nil
		case networkUnitName:
			return []byte(network), nil
		}
		t.Fatal("unexpected service", unit)
		return nil, ErrRecoveryRequired
	}
	t.Run("forward helper", func(t *testing.T) {
		active := strings.Replace(record(helperUnitName, helperMemoryCgroup, "enabled", "active", "running", "102"), "MainPID=0", "MainPID=123", 1)
		const invocation = "0123456789abcdef0123456789abcdef"
		active += "Result=success\nNRestarts=0\nInvocationID=" + invocation + "\nExecMainStartTimestampMonotonic=90\n" + helperPolicyFixture
		read := func(helper string) (stoppedUpgradeUnits, error) {
			return readForwardUnits(t.Context(), installed, func(ctx context.Context, unit string) ([]byte, error) {
				if unit == helperUnitName {
					return []byte(helper), nil
				}
				return show(ctx, unit)
			})
		}
		if got, err := read(active); err != nil || got.helper.MainPID != 123 || got.helper.invocation != invocation || got.helper.started != 90 ||
			got.node.changed != 101 || got.helper.changed != 102 || got.forwarding.changed != 31 {
			t.Fatal("lost forward service observation", got, err)
		}
		observe := func(ctx context.Context, unit string) ([]byte, error) {
			if unit == helperUnitName {
				return []byte(active), nil
			}
			return show(ctx, unit)
		}
		before, err := readForwardUnits(t.Context(), installed, observe)
		if err != nil {
			t.Fatal(err)
		}
		before.bootID = "original"
		for _, tc := range []struct {
			name, unit, field, replacement string
		}{
			{"stable", "", "", ""},
			{"late_job", nodeUnitName, "Job=", "Job=17"},
			{"node_transition", nodeUnitName, "Monotonic=101", "Monotonic=201"},
			{"helper_transition", helperUnitName, "Monotonic=102", "Monotonic=202"},
			{"helper_invocation_drift", helperUnitName, invocation, strings.Repeat("a", 32)},
			{"helper_start_drift", helperUnitName, "Monotonic=90", "Monotonic=91"},
			{"helper_late_restart", helperUnitName, "NRestarts=0", "NRestarts=1"},
			{"forwarding_transition", networkUnitName, "Monotonic=31", "Monotonic=32"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, err := confirmForwardUnits(t.Context(), installed, before, func(ctx context.Context, unit string) ([]byte, error) {
					raw, err := observe(ctx, unit)
					if unit == tc.unit {
						raw = []byte(strings.Replace(string(raw), tc.field, tc.replacement, 1))
					}
					return raw, err
				})
				if tc.unit == "" {
					if err != nil || got != before {
						t.Fatal("lost the original observation", err)
					}
				} else if err != ErrRecoveryRequired || got != (stoppedUpgradeUnits{}) {
					t.Fatal("accepted a late service change", got, err)
				}
			})
		}
		for _, last := range []string{helperUnitName, networkUnitName} {
			plan := installed
			if last == helperUnitName {
				plan.Forwarding = nil
				plan.Config.ManagedIPv4Forwarding = false
			}
			if _, err := readForwardUnits(t.Context(), plan, observe); err != nil {
				t.Fatal("invalid baseline", last, err)
			}
			t.Run("command failure during "+last, func(t *testing.T) {
				reached := false
				got, err := readForwardUnits(t.Context(), plan, func(ctx context.Context, unit string) ([]byte, error) {
					raw, err := observe(ctx, unit)
					if unit == last {
						reached = true
						return raw, errors.New("systemctl failed after writing output")
					}
					return raw, err
				})
				if !reached || t.Context().Err() != nil {
					t.Fatal("did not exercise the final read with a live context")
				}
				if err != ErrRecoveryRequired || got != (stoppedUpgradeUnits{}) {
					t.Fatal("retained observation from a failed command", got, err)
				}
			})
			t.Run("cancel during "+last, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				got, err := readForwardUnits(ctx, plan, func(ctx context.Context, unit string) ([]byte, error) {
					raw, err := observe(ctx, unit)
					if unit == last {
						cancel()
					}
					return raw, err
				})
				if ctx.Err() == nil || err != ErrRecoveryRequired || got != (stoppedUpgradeUnits{}) {
					t.Fatal("retained canceled observation", got, err)
				}
			})
		}
		for _, change := range [][2]string{
			{"Job=", "Job=42"}, {"ControlPID=0", "ControlPID=8"}, {"TriggeredBy=", "TriggeredBy=helper.socket"},
			{"Delegate=yes", "Delegate=no"}, {"NotifyAccess=main\n", ""},
			{"Result=success", "Result=exit-code"}, {"NRestarts=0", "NRestarts=1"},
			{"InvocationID=" + invocation + "\n", ""}, {"ExecMainStartTimestampMonotonic=90\n", ""},
			{"StateChangeTimestampMonotonic=102\n", ""}, {"MainPID=123", "MainPID=0"}, {helperMemoryCgroup, ""},
		} {
			if got, err := read(strings.Replace(active, change[0], change[1], 1)); err != ErrRecoveryRequired || got != (stoppedUpgradeUnits{}) {
				t.Fatal("accepted inconsistent forward helper", change[0], got, err)
			}
		}
	})
	want := rollbackUnits{bootID: hiBootA, nodeControl: nodeMemoryCgroup, forwardingControl: "/system.slice/" + networkUnitName,
		nodeChanged: 101, helperChanged: 102, forwardingChanged: 31}
	if got, err := readRollbackUnits(t.Context(), installed, hiBootA, show); err != nil || got != want {
		t.Fatal("stopped services and retained forwarding", got, err)
	}
	t.Run("disabled without forwarding", func(t *testing.T) {
		got, err := readRollbackUnits(t.Context(), Plan{}, hiBootA, func(_ context.Context, unit string) ([]byte, error) {
			switch unit {
			case nodeUnitName:
				return []byte(record(unit, "", "disabled", "inactive", "dead", "101")), nil
			case helperUnitName:
				return []byte(record(unit, helperMemoryCgroup, "disabled", "inactive", "dead", "102")), nil
			default:
				t.Fatal("queried unmanaged service", unit)
				return nil, ErrRecoveryRequired
			}
		})
		if err != nil || got != (rollbackUnits{bootID: hiBootA, helperControl: helperMemoryCgroup, nodeChanged: 101, helperChanged: 102}) {
			t.Fatal("disabled services", got, err)
		}
	})
	for _, name := range []string{nodeUnitName, helperUnitName, networkUnitName} {
		t.Run(name, func(t *testing.T) {
			got, err := readRollbackUnits(t.Context(), installed, hiBootA, func(ctx context.Context, unit string) ([]byte, error) {
				raw, err := show(ctx, unit)
				if unit == name {
					raw = []byte(strings.Replace(string(raw), "Monotonic=", "Monotonic=7", 1))
				}
				return raw, err
			})
			if err != nil || got == want {
				t.Fatal("missed transition", got, err)
			}
		})
	}
	for name, bad := range map[string]string{
		"wrong service":     strings.Replace(helper, "Id="+helperUnitName, "Id="+nodeUnitName, 1),
		"unloaded":          strings.Replace(helper, "loaded", "not-found", 1),
		"helper running":    record(helperUnitName, helperMemoryCgroup, "enabled", "active", "running", "102"),
		"failed":            strings.Replace(helper, "inactive", "failed", 1),
		"exited":            strings.Replace(helper, "dead", "exited", 1),
		"fragment":          strings.Replace(helper, "/etc/", "/run/", 1),
		"enabled drift":     strings.Replace(helper, "enabled", "disabled", 1),
		"drop-in":           strings.Replace(helper, "DropInPaths=", "DropInPaths=/etc/override", 1),
		"main":              strings.Replace(helper, "MainPID=0", "MainPID=2", 1),
		"control":           strings.Replace(helper, "ControlPID=0", "ControlPID=3", 1),
		"noncanonical PID":  strings.Replace(helper, "MainPID=0", "MainPID=00", 1),
		"activation source": strings.Replace(helper, "TriggeredBy=", "TriggeredBy=test.socket", 1),
		"queued":            strings.Replace(helper, "Job=", "Job=123", 1),
		"missing empty":     strings.Replace(helper, "Job=\n", "", 1),
		"replaced empty":    strings.Replace(helper, "Job=", "Other=", 1),
		"duplicate":         helper + "Job=\n",
		"unknown":           helper + "Other=\n",
		"foreign group":     strings.Replace(helper, "ControlGroup=", "ControlGroup="+nodeMemoryCgroup, 1),
		"child group":       strings.Replace(helper, "ControlGroup=", "ControlGroup="+helperMemoryCgroup+"/smoke", 1),
		"truncated":         strings.TrimSuffix(helper, "\n"),
		"extra newline":     helper + "\n",
		"oversize":          strings.Repeat("x", 4097) + "\n",
		"empty":             "",
		"zero":              strings.Replace(helper, "102", "0", 1),
		"negative":          strings.Replace(helper, "102", "-1", 1),
		"noncanonical":      strings.Replace(helper, "102", "0102", 1),
		"infinity":          strings.Replace(helper, "102", "18446744073709551615", 1),
		"overflow":          strings.Replace(helper, "102", "18446744073709551616", 1),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := readRollbackUnits(t.Context(), installed, hiBootA, func(ctx context.Context, unit string) ([]byte, error) {
				if unit == helperUnitName {
					return []byte(bad), nil
				}
				return show(ctx, unit)
			})
			if err != ErrRecoveryRequired || got != (rollbackUnits{}) {
				t.Fatal("returned partial observation", got, err)
			}
		})
	}
	for _, name := range []string{"bad boot", "command failure", "cancelled", "stopped forwarding", "running node"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			boot := hiBootA
			if name == "bad boot" {
				boot = "invalid"
			}
			got, err := readRollbackUnits(ctx, installed, boot, func(ctx context.Context, unit string) ([]byte, error) {
				if name == "bad boot" {
					t.Fatal("queried service on unknown boot")
				}
				if name == "running node" && unit == nodeUnitName {
					return []byte(record(unit, nodeMemoryCgroup, "enabled", "active", "running", "101")), nil
				}
				if unit == networkUnitName {
					switch name {
					case "cancelled":
						cancel()
					case "command failure":
						return []byte(network), errors.New("unavailable")
					case "stopped forwarding":
						return []byte(record(unit, "", "static", "inactive", "dead", "31")), nil
					}
				}
				return show(ctx, unit)
			})
			if err != ErrRecoveryRequired || got != (rollbackUnits{}) {
				t.Fatal("expected refusal", got, err)
			}
		})
	}
}
