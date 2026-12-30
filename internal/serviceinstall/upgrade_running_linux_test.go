package serviceinstall

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const lifecyclePolicyFixture = "SendSIGKILL=yes\nKillSignal=15\nRestartKillSignal=15\nFinalKillSignal=9\nSendSIGHUP=no\nRemainAfterExit=no\nRestart=on-failure\nRestartUSec=10s\nStartLimitIntervalUSec=5min\nStartLimitBurst=5\nKillMode=control-group\nRestartForceExitStatus=\n"
const helperPolicyFixture = lifecyclePolicyFixture + "OOMPolicy=continue\nTimeoutStopUSec=40s\nSuccessExitStatus=\nRestartPreventExitStatus=\nType=notify\nNotifyAccess=main\nUser=root\nGroup=61002\nDelegate=yes\n"
const nodePolicyFixture = lifecyclePolicyFixture + "TimeoutStopUSec=30s\nSuccessExitStatus=77\nRestartPreventExitStatus=77\nType=simple\nNotifyAccess=none\nUser=61002\nGroup=61002\nDelegate=no\n"

func TestRunningUpgradeUnits(t *testing.T) {
	const invocation = "0123456789abcdef0123456789abcdef"
	const properties = "Result=success\nNRestarts=0\nInvocationID=" + invocation + "\nExecMainStartTimestampMonotonic=90\n"
	invalid := map[string][2]string{
		"node_success_extra":            {"SuccessExitStatus=77", "SuccessExitStatus=1 77"},
		"node_success_empty":            {"SuccessExitStatus=77", "SuccessExitStatus="},
		"node_prevent_missing":          {"RestartPreventExitStatus=77\n", ""},
		"node_prevent_wrong":            {"RestartPreventExitStatus=77", "RestartPreventExitStatus=78"},
		"node_force_revoked":            {"RestartForceExitStatus=", "RestartForceExitStatus=77"},
		"node_force_missing":            {"RestartForceExitStatus=\n", ""},
		"node_restart_policy":           {"Restart=on-failure", "Restart=always"},
		"node_limit_interval_missing":   {"StartLimitIntervalUSec=5min\n", ""},
		"node_limit_interval_disabled":  {"StartLimitIntervalUSec=5min", "StartLimitIntervalUSec=0"},
		"node_limit_interval_changed":   {"StartLimitIntervalUSec=5min", "StartLimitIntervalUSec=10min"},
		"node_limit_interval_duplicate": {"StartLimitIntervalUSec=5min", "StartLimitIntervalUSec=5min\nStartLimitIntervalUSec=5min"},
		"node_limit_burst_missing":      {"StartLimitBurst=5\n", ""},
		"node_limit_burst_disabled":     {"StartLimitBurst=5", "StartLimitBurst=0"},
		"node_limit_burst_changed":      {"StartLimitBurst=5", "StartLimitBurst=1"},
		"node_limit_burst_duplicate":    {"StartLimitBurst=5", "StartLimitBurst=5\nStartLimitBurst=5"},
		"node_restart_delay":            {"RestartUSec=10s", "RestartUSec=1s"},
		"node_stop_timeout":             {"TimeoutStopUSec=30s", "TimeoutStopUSec=infinity"},
		"node_stop_missing":             {"TimeoutStopUSec=30s\n", ""},
		"node_kill_signal":              {"KillSignal=15", "KillSignal=9"},
		"node_restart_signal":           {"RestartKillSignal=15", "RestartKillSignal=9"},
		"node_final_signal":             {"FinalKillSignal=9", "FinalKillSignal=15"},
		"node_sighup":                   {"SendSIGHUP=no", "SendSIGHUP=yes"},
		"node_final_missing":            {"FinalKillSignal=9\n", ""},
		"node_survivors":                {"SendSIGKILL=yes", "SendSIGKILL=no"},
		"node_remain":                   {"RemainAfterExit=no", "RemainAfterExit=yes"},
		"node_kill_mode":                {"KillMode=control-group", "KillMode=process"},
		"node_kill_missing":             {"KillMode=control-group\n", ""},
		"node_type":                     {"Type=simple", "Type=notify"},
		"node_notify":                   {"NotifyAccess=none", "NotifyAccess=main"},
		"node_user":                     {"User=61002", "User=root"},
		"node_group":                    {"Group=61002", "Group=root"},
		"node_delegate":                 {"Delegate=no", "Delegate=yes"},
		"node_delegate_missing":         {"Delegate=no\n", ""},
		"result_failure":                {"Result=success", "Result=exit-code"},
		"result_missing":                {"Result=success\n", ""},
		"restarted":                     {"NRestarts=0", "NRestarts=1"},
		"restart_format":                {"NRestarts=0", "NRestarts=00"},
		"restart_missing":               {"NRestarts=0\n", ""},
		"restart_duplicate":             {"NRestarts=0", "NRestarts=0\nNRestarts=0"},
		"invocation_zero":               {invocation, strings.Repeat("0", 32)},
		"invocation_upper":              {invocation, strings.ToUpper(invocation)},
		"invocation_short":              {invocation, invocation[:31]},
		"invocation_nonhex":             {invocation, strings.Repeat("g", 32)},
		"invocation_missing":            {"InvocationID=" + invocation + "\n", ""},
		"invocation_duplicate":          {invocation, invocation + "\nInvocationID=" + invocation},
		"start_zero":                    {"=90\n", "=0\n"},
		"start_format":                  {"=90\n", "=090\n"},
		"start_late":                    {"=90\n", "=101\n"},
		"start_overflow":                {"=90\n", "=18446744073709551616\n"},
		"start_missing":                 {"ExecMainStartTimestampMonotonic=90\n", ""},
		"start_duplicate":               {"=90\n", "=90\nExecMainStartTimestampMonotonic=90\n"},
	}
	cases := []string{
		"stable", "disabled", "forwarding", "node_stopped", "no_node_group", "shared_pid",
		"node_transition", "helper_transition", "forwarding_transition", "pending_job", "boot_change",
		"health_pid", "wrong_digest", "wrong_executable", "canceled", "cgroup_change", "node_replaced", "supervisor_replaced",
		"start_equal", "late_restart", "invocation_drift", "start_drift",
		"helper_missing", "helper_failed", "helper_restarted",
		"helper_invocation_drift", "helper_start_drift", "helper_late_restart",
	}
	for name := range invalid {
		cases = append(cases, name)
	}
	for _, name := range cases {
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
					extra := ""
					switch unit {
					case nodeUnitName:
						extra = properties + nodePolicyFixture
						if bad, ok := invalid[name]; ok {
							extra = strings.Replace(extra, bad[0], bad[1], 1)
						}
						if name == "start_equal" {
							extra = strings.Replace(extra, "=90\n", "=100\n", 1)
						}
						if calls == 2 {
							switch name {
							case "late_restart":
								extra = strings.Replace(extra, "NRestarts=0", "NRestarts=1", 1)
							case "invocation_drift":
								extra = strings.Replace(extra, invocation, strings.Repeat("a", 32), 1)
							case "start_drift":
								extra = strings.Replace(extra, "=90\n", "=91\n", 1)
							}
						}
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
						const helperID = "abcdef0123456789abcdef0123456789"
						extra = strings.Replace(properties, invocation, helperID, 1) + helperPolicyFixture
						switch name {
						case "helper_missing":
							extra = ""
						case "helper_failed":
							extra = strings.Replace(extra, "Result=success", "Result=exit-code", 1)
						case "helper_restarted":
							extra = strings.Replace(extra, "NRestarts=0", "NRestarts=1", 1)
						}
						if calls == 2 {
							switch name {
							case "helper_invocation_drift":
								extra = strings.Replace(extra, helperID, strings.Repeat("b", 32), 1)
							case "helper_start_drift":
								extra = strings.Replace(extra, "=90\n", "=91\n", 1)
							case "helper_late_restart":
								extra = strings.Replace(extra, "NRestarts=0", "NRestarts=1", 1)
							}
						}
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
					return fmt.Appendf(nil, "Id=%s\nLoadState=loaded\nActiveState=%s\nSubState=%s\nFragmentPath=%s\nDropInPaths=\nMainPID=%d\n%sUnitFileState=%s\nControlPID=0\nJob=%s\nTriggeredBy=\nControlGroup=%s\nStateChangeTimestampMonotonic=%d\n", unit, active, sub, unitPath(unit), pid, extra, enabled, job, group, changed), nil
				})
				if err != nil {
					return o, err
				}
				o.cgroupDevice, o.cgroupInode = 1, 2
				o.nodeInode, o.supervisorInode = 4, 6
				if calls == 2 && name == "node_replaced" {
					o.nodeInode++
				}
				if calls == 2 && name == "supervisor_replaced" {
					o.supervisorInode++
				}
				if calls == 2 && name == "cgroup_change" {
					o.cgroupInode++
				}
				if calls == 2 && name == "canceled" {
					cancel()
				}
				return o, nil
			}
			first, err := read()
			if _, bad := invalid[name]; bad || name == "node_stopped" || name == "no_node_group" || name == "shared_pid" ||
				name == "helper_missing" || name == "helper_failed" || name == "helper_restarted" {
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
			if name == "stable" || name == "disabled" || name == "forwarding" || name == "start_equal" {
				first.process, first.nodeProcess = helper, node
				if err != nil || got != first || calls != 2 || (got.forwarding.changed != 0) != (installed.Forwarding != nil) {
					t.Fatal("lost running service observation", got, err)
				}
			} else if (name == "late_restart" || name == "invocation_drift" || name == "start_drift" ||
				name == "helper_invocation_drift" || name == "helper_start_drift" || name == "helper_late_restart") && calls != 2 {
				t.Fatal("did not reach second observation")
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

func TestActiveHelperPin(t *testing.T) {
	const invocation = "0123456789abcdef0123456789abcdef"
	base := fmt.Sprintf("Id=%s\nLoadState=loaded\nActiveState=active\nSubState=running\nFragmentPath=%s\nDropInPaths=\nMainPID=234\nUnitFileState=enabled\nControlPID=0\nJob=\nTriggeredBy=\nControlGroup=%s\nStateChangeTimestampMonotonic=100\n", helperUnitName, unitPath(helperUnitName), helperMemoryCgroup)
	raw := base + "Result=success\nNRestarts=0\nInvocationID=" + invocation + "\nExecMainStartTimestampMonotonic=90\n" + helperPolicyFixture
	initial, err := parseUpgradeUnitState([]byte(raw), helperUnitName, true)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"helper_oom_stop":                 {"OOMPolicy=continue", "OOMPolicy=stop"},
		"helper_oom_kill":                 {"OOMPolicy=continue", "OOMPolicy=kill"},
		"helper_oom_missing":              {"OOMPolicy=continue\n", ""},
		"helper_oom_duplicate":            {"OOMPolicy=continue", "OOMPolicy=continue\nOOMPolicy=continue"},
		"helper_success_extra":            {"SuccessExitStatus=", "SuccessExitStatus=77"},
		"helper_prevent_extra":            {"RestartPreventExitStatus=", "RestartPreventExitStatus=77"},
		"helper_force_extra":              {"RestartForceExitStatus=", "RestartForceExitStatus=1"},
		"helper_success_missing":          {"SuccessExitStatus=\n", ""},
		"helper_restart_policy":           {"Restart=on-failure", "Restart=no"},
		"helper_limit_interval_missing":   {"StartLimitIntervalUSec=5min\n", ""},
		"helper_limit_interval_disabled":  {"StartLimitIntervalUSec=5min", "StartLimitIntervalUSec=0"},
		"helper_limit_interval_changed":   {"StartLimitIntervalUSec=5min", "StartLimitIntervalUSec=10min"},
		"helper_limit_interval_duplicate": {"StartLimitIntervalUSec=5min", "StartLimitIntervalUSec=5min\nStartLimitIntervalUSec=5min"},
		"helper_limit_burst_missing":      {"StartLimitBurst=5\n", ""},
		"helper_limit_burst_disabled":     {"StartLimitBurst=5", "StartLimitBurst=0"},
		"helper_limit_burst_changed":      {"StartLimitBurst=5", "StartLimitBurst=1"},
		"helper_limit_burst_duplicate":    {"StartLimitBurst=5", "StartLimitBurst=5\nStartLimitBurst=5"},
		"helper_restart_delay":            {"RestartUSec=10s", "RestartUSec=0"},
		"helper_stop_timeout":             {"TimeoutStopUSec=40s", "TimeoutStopUSec=infinity"},
		"helper_stop_missing":             {"TimeoutStopUSec=40s\n", ""},
		"helper_kill_signal":              {"KillSignal=15", "KillSignal=9"},
		"helper_restart_signal":           {"RestartKillSignal=15", "RestartKillSignal=9"},
		"helper_final_signal":             {"FinalKillSignal=9", "FinalKillSignal=15"},
		"helper_sighup":                   {"SendSIGHUP=no", "SendSIGHUP=yes"},
		"helper_final_missing":            {"FinalKillSignal=9\n", ""},
		"helper_survivors":                {"SendSIGKILL=yes", "SendSIGKILL=no"},
		"helper_remain":                   {"RemainAfterExit=no", "RemainAfterExit=yes"},
		"helper_kill_mode":                {"KillMode=control-group", "KillMode=mixed"},
		"helper_restart_missing":          {"Restart=on-failure\n", ""},
		"helper_type":                     {"Type=notify", "Type=simple"},
		"helper_notify":                   {"NotifyAccess=main", "NotifyAccess=all"},
		"helper_user":                     {"User=root", "User=61002"},
		"helper_group":                    {"Group=61002", "Group=root"},
		"helper_delegate":                 {"Delegate=yes", "Delegate=no"},
		"helper_delegate_missing":         {"Delegate=yes\n", ""},
		"invocation_drift":                {invocation, strings.Repeat("a", 32)},
		"start_drift":                     {"=90\n", "=91\n"},
		"stable":                          {"234", "234"}, "pid": {"234\n", "235\n"}, "invocation": {invocation, strings.Repeat("0", 32)}, "changed": {"=100\n", "=101\n"}, "failure": {"Result=success", "Result=exit-code"}, "restart": {"NRestarts=0", "NRestarts=1"},
	} {
		t.Run(name, func(t *testing.T) {
			err := checkActiveHelper(initial, []byte(strings.Replace(raw, change[0], change[1], 1)))
			if name == "stable" {
				if err != nil || initial.invocation != invocation || initial.started != 90 {
					t.Fatal("helper pin", err)
				}
			} else if err != ErrRecoveryRequired {
				t.Fatal("accepted changed helper", err)
			}
		})
	}
}

// The root unit has root:root freezer controls even under delegation.
// Files created by the helper in its children inherit its service group.
func setDelegatedHelperFixture(t *testing.T, helper string) {
	t.Helper()
	journalOK(t, os.Chown(helper, 0, int(GID)))
	for _, name := range []string{"supervisor", "smoke", "persistent"} {
		dir := filepath.Join(helper, name)
		journalOK(t, os.Chown(dir, 0, int(GID)))
		journalOK(t, os.Chmod(dir, 0700))
		files, err := os.ReadDir(dir)
		journalOK(t, err)
		for _, file := range files {
			journalOK(t, os.Chown(filepath.Join(dir, file.Name()), 0, int(GID)))
		}
	}
}

func TestRunningUpgradeGroups(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned fixture directories")
	}
	for _, name := range []string{
		"stable", "service_group", "helper_unknown_gid", "node_service_gid", "slice_service_gid", "root_service_gid",
		"helper_freeze_gid", "child_events_gid", "child_freeze_writable", "smoke_gid", "persistent_writable",
		"node_extra", "supervisor_extra", "helper_extra", "node_child", "supervisor_child", "helper_child",
		"slice_freezing", "helper_frozen", "node_empty", "supervisor_threaded", "node_link",
	} {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			root, err := os.Open(base)
			journalOK(t, err)
			defer root.Close()
			slice := filepath.Join(base, "system.slice")
			helper, node := filepath.Join(slice, helperUnitName), filepath.Join(slice, nodeUnitName)
			supervisor := filepath.Join(helper, "supervisor")
			mkdir := func(path string) { t.Helper(); journalOK(t, os.MkdirAll(path, 0755)) }
			write := func(path, file, value string) {
				t.Helper()
				journalOK(t, os.WriteFile(filepath.Join(path, file), []byte(value), 0600))
			}
			for _, path := range []string{slice, helper, supervisor, node} {
				mkdir(path)
				write(path, "cgroup.type", "domain\n")
				write(path, "cgroup.freeze", "0\n")
				write(path, "cgroup.events", "populated 1\nfrozen 0\n")
				write(path, "cgroup.procs", "")
			}
			mkdir(filepath.Join(slice, "unrelated.service"))
			mkdir(filepath.Join(helper, "persistent"))
			mkdir(filepath.Join(helper, "smoke"))
			write(node, "cgroup.procs", "123\n")
			write(supervisor, "cgroup.procs", "234\n")
			switch name {
			case "service_group", "child_events_gid", "child_freeze_writable", "smoke_gid", "persistent_writable":
				setDelegatedHelperFixture(t, helper)
				switch name {
				case "child_events_gid":
					journalOK(t, os.Chown(filepath.Join(supervisor, "cgroup.events"), 0, 0))
				case "child_freeze_writable":
					journalOK(t, os.Chmod(filepath.Join(supervisor, "cgroup.freeze"), 0664))
				case "smoke_gid":
					journalOK(t, os.Chown(filepath.Join(helper, "smoke"), 0, 1))
				case "persistent_writable":
					journalOK(t, os.Chmod(filepath.Join(helper, "persistent"), 0770))
				}
			case "helper_unknown_gid":
				journalOK(t, os.Chown(helper, 0, 1))
			case "node_service_gid":
				journalOK(t, os.Chown(node, 0, int(GID)))
			case "root_service_gid":
				journalOK(t, os.Chown(base, 0, int(GID)))
			case "slice_service_gid":
				journalOK(t, os.Chown(slice, 0, int(GID)))
			case "helper_freeze_gid":
				journalOK(t, os.Chown(filepath.Join(helper, "cgroup.freeze"), 0, int(GID)))
			case "node_extra":
				write(node, "cgroup.procs", "123\n456\n")
			case "supervisor_extra":
				write(supervisor, "cgroup.procs", "234\n456\n")
			case "helper_extra":
				write(helper, "cgroup.procs", "456\n")
			case "node_child":
				mkdir(filepath.Join(node, "extra"))
			case "supervisor_child":
				mkdir(filepath.Join(supervisor, "extra"))
			case "helper_child":
				mkdir(filepath.Join(helper, "extra"))
			case "slice_freezing":
				write(slice, "cgroup.freeze", "1\n")
			case "helper_frozen":
				write(helper, "cgroup.events", "populated 1\nfrozen 1\n")
			case "node_empty":
				write(node, "cgroup.events", "populated 0\nfrozen 0\n")
			case "supervisor_threaded":
				write(supervisor, "cgroup.type", "threaded\n")
			case "node_link":
				journalOK(t, os.Rename(node, node+".saved"))
				journalOK(t, os.Symlink(node+".saved", node))
			}
			var o runningUpgradeUnits
			o.node.MainPID, o.helper.MainPID = 123, 234
			before := o
			err = o.readRunningGroups(int(root.Fd()))
			if name == "stable" || name == "service_group" {
				journalOK(t, err)
				for path, ino := range map[string]uint64{node: o.nodeInode, supervisor: o.supervisorInode, helper: o.cgroupInode} {
					var st unix.Stat_t
					journalOK(t, unix.Lstat(path, &st))
					if uint64(st.Dev) != o.cgroupDevice || st.Ino != ino {
						t.Fatal("wrong running cgroup identity", path)
					}
				}
			} else if err != ErrRecoveryRequired || o != before {
				t.Fatal("accepted uncertain running group", err)
			}
		})
	}
}

func TestRunningUpgradeProcessLifetime(t *testing.T) {
	for _, gone := range []string{"neither", "node", "helper", "cancel"} {
		t.Run(gone, func(t *testing.T) {
			child := func() *exec.Cmd {
				cmd := exec.Command("/bin/sleep", "60")
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if cmd.ProcessState == nil {
						_ = cmd.Process.Kill()
						_ = cmd.Wait()
					}
				})
				return cmd
			}
			node, helper := child(), child()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := runningUpgradeUnits{bootID: "observed"}
			called := false
			got, err := withRunningProcesses(ctx, node.Process.Pid, helper.Process.Pid, func() (runningUpgradeUnits, error) {
				called = true
				if gone == "cancel" {
					cancel()
				}
				if gone == "node" || gone == "helper" {
					victim := node
					if gone == "helper" {
						victim = helper
					}
					if err := victim.Process.Kill(); err != nil {
						t.Fatal(err)
					}
					if victim.Wait() == nil || victim.ProcessState == nil {
						t.Fatal("child did not exit on signal")
					}
				}
				return want, nil
			})
			if !called {
				t.Fatal("process observation did not run", err)
			}
			if gone == "neither" {
				if err != nil || got != want {
					t.Fatal("live pair refused", err)
				}
			} else if err != ErrRecoveryRequired || got != (runningUpgradeUnits{}) {
				t.Fatal("returned an invalid observation", err)
			}
		})
	}
}
