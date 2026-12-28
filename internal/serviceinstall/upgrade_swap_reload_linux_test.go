package serviceinstall

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestUpgradeSwapReload(t *testing.T) {
	for _, name := range []string{
		"stable", "unmanaged", "stale_manager", "missing_reader", "missing_before", "missing_check", "canceled", "authority",
		"verify_network", "verify_helper", "verify_node", "verify_cancel", "pre_transition", "pre_authority",
		"reload_failure", "reload_cancel", "fragment", "dropin", "node_started", "helper_started",
		"forwarding_change", "boot", "late_authority", "late_cancel",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			const boot = "01234567-89ab-cdef-0123-456789abcdef"
			before := rollbackUnits{bootID: boot, nodeChanged: 100, helperChanged: 101}
			var installed Plan
			units := []string{helperUnitName, nodeUnitName}
			if name != "unmanaged" {
				installed.Config.ManagedIPv4Forwarding = true
				installed.Forwarding = &ForwardingPlan{}
				before.forwardingChanged = 80
				units = append([]string{networkUnitName}, units...)
			}
			var verified []string
			var observations, reloads int
			failed := errors.New("injected manager failure")
			check := func(context.Context) error {
				switch name {
				case "authority":
					return failed
				case "pre_authority":
					if observations == 1 {
						return failed
					}
				case "late_authority":
					if observations == 2 {
						return failed
					}
				case "late_cancel":
					if observations == 2 {
						cancel()
					}
				}
				return nil
			}
			switch name {
			case "missing_before":
				before = rollbackUnits{}
			case "missing_check":
				check = nil
			case "canceled":
				cancel()
			}
			r := upgradeSwapReload{
				showReload: func(context.Context, string) ([]byte, error) {
					if reloads != 1 || observations != 1 {
						t.Fatal("unexpected manager check")
					}
					if name == "stale_manager" {
						return []byte("NeedDaemonReload=yes\n"), nil
					}
					return []byte("NeedDaemonReload=no\n"), nil
				},
				verify: func(_ context.Context, path string) error {
					if observations != 0 || reloads != 0 || len(verified) >= len(units) || path != unitPath(units[len(verified)]) {
						t.Fatal("unexpected verification", path)
					}
					unit := units[len(verified)]
					verified = append(verified, unit)
					if name == "verify_cancel" {
						cancel()
					}
					if name == "verify_network" && unit == networkUnitName ||
						name == "verify_helper" && unit == helperUnitName ||
						name == "verify_node" && unit == nodeUnitName {
						return failed
					}
					return nil
				},
				reload: func(context.Context) error {
					reloads++
					if !slices.Equal(verified, units) || observations != 1 || reloads != 1 {
						t.Fatal("unexpected reload")
					}
					switch name {
					case "reload_failure":
						return failed
					case "reload_cancel":
						cancel()
					}
					return nil
				},
				observe: func(step context.Context, plan Plan) (rollbackUnits, error) {
					if !slices.Equal(verified, units) || observations != reloads || plan.Forwarding != installed.Forwarding {
						t.Fatal("unexpected observation")
					}
					observations++
					if observations == 1 {
						first := before
						if name == "pre_transition" {
							first.helperChanged++
						}
						return first, nil
					}
					currentBoot := boot
					if name == "boot" {
						currentBoot = "11234567-89ab-cdef-0123-456789abcdef"
					}
					return readRollbackUnits(step, plan, currentBoot, func(_ context.Context, unit string) ([]byte, error) {
						active, sub, state, stamp := "inactive", "dead", "disabled", "100"
						switch unit {
						case helperUnitName:
							stamp = "101"
						case networkUnitName:
							active, sub, state, stamp = "active", "exited", "static", "80"
							if name == "forwarding_change" {
								stamp = "81"
							}
						}
						if name == "helper_started" && unit == helperUnitName || name == "node_started" && unit == nodeUnitName {
							active, sub = "active", "running"
						}
						raw := "Id=" + unit + "\nLoadState=loaded\nActiveState=" + active + "\nSubState=" + sub +
							"\nFragmentPath=" + unitPath(unit) + "\nUnitFileState=" + state +
							"\nDropInPaths=\nMainPID=0\nJob=\nTriggeredBy=\nControlPID=0\nControlGroup=\nStateChangeTimestampMonotonic=" + stamp + "\n"
						if name == "fragment" && unit == helperUnitName {
							raw = strings.Replace(raw, unitPath(unit), "/run/systemd/system/"+unit, 1)
						}
						if name == "dropin" && unit == nodeUnitName {
							raw = strings.Replace(raw, "DropInPaths=", "DropInPaths=/etc/override.conf", 1)
						}
						return []byte(raw), nil
					})
				},
			}
			if name == "missing_reader" {
				r.showReload = nil
			}
			err := r.runWithFailure(ctx, installed, before, check, func() {
				if name == "stale_manager" {
					t.Fatal("stale manager recorded as command failure")
				}
			})
			wantVerified, wantReloads, wantObservations := len(units), 1, 2
			wantErr := ErrRecoveryRequired
			switch name {
			case "stable", "unmanaged":
				wantErr = nil
			case "missing_reader", "missing_before", "missing_check", "canceled", "authority":
				wantVerified, wantReloads, wantObservations = 0, 0, 0
			case "verify_network", "verify_cancel":
				wantVerified, wantReloads, wantObservations = 1, 0, 0
			case "verify_helper":
				wantVerified, wantReloads, wantObservations = 2, 0, 0
			case "verify_node":
				wantReloads, wantObservations = 0, 0
			case "pre_transition", "pre_authority":
				wantReloads, wantObservations = 0, 1
			case "reload_failure", "reload_cancel", "stale_manager":
				wantObservations = 1
			}
			if err != wantErr || len(verified) != wantVerified || reloads != wantReloads || observations != wantObservations {
				t.Fatal("unexpected result", err, verified, reloads, observations)
			}
		})
	}
}
