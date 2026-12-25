package serviceinstall

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestRunningUpgradeUnits(t *testing.T) {
	for _, name := range []string{"stable", "disabled", "forwarding", "node_stopped", "no_node_group", "shared_pid", "node_transition", "helper_transition", "forwarding_transition", "pending_job", "boot_change", "health_pid", "wrong_digest", "wrong_executable", "canceled", "cgroup_change"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var installed Plan
			state := "enabled"
			if name == "disabled" {
				state = "disabled"
			}
			installed.Config.Installer.EnableService = state == "enabled"
			if name == "forwarding" || name == "forwarding_transition" {
				installed.Forwarding = &ForwardingPlan{}
			}
			boot := "12345678-1234-1234-1234-123456789abc"
			calls := 0
			read := func() (runningUpgradeUnits, error) {
				calls++
				o, err := readRunningUpgradeUnits(ctx, installed, boot, func(_ context.Context, unit string) ([]byte, error) {
					pid, sub, enabled, group := 123, "running", state, "/system.slice/"+unit
					active, changed, job := "active", 100, ""
					switch unit {
					case nodeUnitName:
						if name == "node_stopped" {
							pid, active, sub = 0, "inactive", "dead"
						}
						if name == "no_node_group" {
							group = ""
						}
						if calls == 2 && name == "node_transition" {
							changed++
						}
					case helperUnitName:
						if name != "shared_pid" {
							pid = 234
						}
						if calls == 2 && name == "helper_transition" {
							changed++
						}
						if calls == 2 && name == "pending_job" {
							job = "7"
						}
					case networkUnitName:
						if installed.Forwarding == nil {
							t.Fatal("queried unmanaged forwarding unit")
						}
						pid, sub, enabled = 0, "exited", "static"
						if calls == 2 && name == "forwarding_transition" {
							changed++
						}
					default:
						t.Fatal("unexpected service", unit)
					}
					return fmt.Appendf(nil, "Id=%s\nLoadState=loaded\nActiveState=%s\nSubState=%s\nFragmentPath=%s\nDropInPaths=\nMainPID=%d\nUnitFileState=%s\nControlPID=0\nJob=%s\nTriggeredBy=\nControlGroup=%s\nStateChangeTimestampMonotonic=%d\n", unit, active, sub, unitPath(unit), pid, enabled, job, group, changed), nil
				})
				if err != nil {
					return o, err
				}
				o.cgroupDevice, o.cgroupInode = 1, 2
				if calls == 2 && name == "cgroup_change" {
					o.cgroupInode++
				}
				if calls == 2 && name == "canceled" {
					cancel()
				}
				return o, nil
			}
			first, err := read()
			if name == "node_stopped" || name == "no_node_group" || name == "shared_pid" {
				if err != ErrRecoveryRequired || first != (runningUpgradeUnits{}) {
					t.Fatal("accepted invalid units", first, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			health := Result{Node: first.node.ServiceState, Helper: first.helper.ServiceState}
			digest := strings.Repeat("a", 64)
			helper := upgradeHelperProcess{pid: 234, start: 5, digest: digest, executable: upgradeJournalStamp{Dev: 1, Ino: 3, Size: 10}}
			node := helper
			node.pid, node.start = 123, 9
			switch name {
			case "boot_change":
				boot = "12345678-1234-1234-1234-123456789abd"
			case "health_pid":
				health.Node.MainPID++
			case "wrong_digest":
				helper.digest = strings.Repeat("b", 64)
			case "wrong_executable":
				node.executable.Ino++
			}
			got, err := confirmRunningUpgrade(ctx, first, digest, health, helper, node, read)
			if name == "stable" || name == "disabled" || name == "forwarding" {
				first.process, first.nodeProcess = helper, node
				if err != nil || got != first || calls != 2 || (got.forwarding.changed != 0) != (installed.Forwarding != nil) {
					t.Fatal("lost running service observation", got, err)
				}
			} else if err != ErrRecoveryRequired || got != (runningUpgradeUnits{}) {
				t.Fatal("released changed observation", got, err)
			}
		})
	}
}

func TestUpgradeNodeStart(t *testing.T) {
	stat := []byte("731 (node-agent) S" + strings.Repeat(" 0", 18) + " 42 100\n")
	status := []byte("Uid:\t61002\t61002\t61002\t61002\nGid:\t61002\t61002\t61002\t61002\n")
	if got, err := upgradeProcessStart(731, stat, status, UID); err != nil || got != 42 {
		t.Fatal(got, err)
	}
	if _, err := upgradeHelperStart(731, stat, status); err != ErrRecoveryRequired {
		t.Fatal("node accepted as root helper")
	}
	if _, err := upgradeProcessStart(731, stat, []byte(strings.Replace(string(status), "61002", "0", 1)), UID); err != ErrRecoveryRequired {
		t.Fatal("inconsistent node credentials")
	}
}
