//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01reboot && !ins01rollback && !ins01fleet && !ins01crash

package serviceinstall

import (
	"strings"
	"testing"
)

func TestINS01RebootReloadContinuity(t *testing.T) {
	before := ins01RebootStopped{installation: "source", boot: "second", device: 12, groups: [5]uint64{1, 2}}
	after := before
	after.node.changed, after.helper.changed = 40, 50
	if !before.matchesReload(before, 40, 50) || !before.matchesReload(after, 40, 50) ||
		!after.matchesReload(after, 51, 52) || before.node.changed != 0 || before.helper.changed != 0 {
		t.Fatal("expected a stable sample or first timestamps during reload")
	}
	if before.matchesReload(after, 41, 50) || before.matchesReload(after, 40, 49) ||
		before.matchesReload(before, 0, 40) || before.matchesReload(before, 41, 40) ||
		after.matchesReload(before, 51, 52) || after.matchesReload(after, 49, 52) {
		t.Fatal("unobserved or reversed transition")
	}
	changed := after
	changed.node.changed = 51
	if after.matchesReload(changed, 51, 52) {
		t.Fatal("existing change stamp replaced")
	}
	for _, mutate := range []func(*ins01RebootStopped){
		func(s *ins01RebootStopped) { s.boot = "other" },
		func(s *ins01RebootStopped) { s.installation = "other" },
		func(s *ins01RebootStopped) { s.device++ },
		func(s *ins01RebootStopped) { s.groups[1]++ },
		func(s *ins01RebootStopped) { s.node.started = 45 },
		func(s *ins01RebootStopped) { s.helper.invocation = "new" },
		func(s *ins01RebootStopped) { s.helper.ActiveState = "active" },
	} {
		changed = after
		mutate(&changed)
		if before.matchesReload(changed, 40, 50) {
			t.Fatal("unrelated change accepted")
		}
	}
}

func ins01RebootUnusedFixture(name, state, changed string) string {
	policy := nodePolicyFixture
	if name == helperUnitName {
		policy = helperPolicyFixture
	}
	return "Id=" + name + "\nLoadState=loaded\nActiveState=inactive\nSubState=dead\nFragmentPath=" + unitPath(name) +
		"\nDropInPaths=\nMainPID=0\nUnitFileState=" + state + "\nControlPID=0\nJob=\nTriggeredBy=\nControlGroup=\nStateChangeTimestampMonotonic=" + changed +
		"\nResult=success\nNRestarts=0\nInvocationID=\nExecMainStartTimestampMonotonic=0\n" + policy +
		"ExecMainExitTimestampMonotonic=0\nActiveEnterTimestampMonotonic=0\nActiveExitTimestampMonotonic=0\nExecMainCode=0\nExecMainStatus=0\n"
}

func TestINS01RebootUnusedUnits(t *testing.T) {
	for _, name := range []string{nodeUnitName, helperUnitName} {
		for _, state := range []string{"enabled", "disabled"} {
			for _, changed := range []string{"0", "100"} {
				t.Run(name+"/"+state+"/"+changed, func(t *testing.T) {
					var p Plan
					p.Config.Installer.EnableService = state == "enabled"
					raw := ins01RebootUnusedFixture(name, state, changed)
					got, err := parseINS01RebootUnusedUnit([]byte(raw), name, p)
					if err != nil || got.MainPID != 0 || got.control != "" || got.invocation != "" || got.started != 0 || (got.changed == 0) != (changed == "0") {
						t.Fatal("lost actual never-started state", got, err)
					}
				})
			}
		}
	}
}

func TestINS01RebootUnusedUnitRefusals(t *testing.T) {
	for _, name := range []string{nodeUnitName, helperUnitName} {
		t.Run(name, func(t *testing.T) {
			var p Plan
			p.Config.Installer.EnableService = true
			raw := ins01RebootUnusedFixture(name, "enabled", "0")
			reject := func(label, input string) {
				t.Helper()
				if got, err := parseINS01RebootUnusedUnit([]byte(input), name, p); err != ErrRecoveryRequired || got != (upgradeUnitObservation{}) {
					t.Fatalf("accepted %s: %+v %v", label, got, err)
				}
			}
			for line := range strings.SplitSeq(strings.TrimSuffix(raw, "\n"), "\n") {
				key, _, _ := strings.Cut(line, "=")
				reject("missing "+key, strings.Replace(raw, line+"\n", "", 1))
				reject("duplicate "+key, raw+line+"\n")
			}
			for _, mutation := range [][2]string{
				{"MainPID=0", "MainPID=123"}, {"ControlPID=0", "ControlPID=123"}, {"NRestarts=0", "NRestarts=1"},
				{"ExecMainStartTimestampMonotonic=0", "ExecMainStartTimestampMonotonic=1"},
				{"ExecMainExitTimestampMonotonic=0", "ExecMainExitTimestampMonotonic=1"},
				{"ActiveEnterTimestampMonotonic=0", "ActiveEnterTimestampMonotonic=1"},
				{"ActiveExitTimestampMonotonic=0", "ActiveExitTimestampMonotonic=1"},
				{"ExecMainCode=0", "ExecMainCode=1"}, {"ExecMainStatus=0", "ExecMainStatus=1"},
				{"StateChangeTimestampMonotonic=0", "StateChangeTimestampMonotonic=00"},
				{"StateChangeTimestampMonotonic=0", "StateChangeTimestampMonotonic=18446744073709551615"},
				{"StateChangeTimestampMonotonic=0", "StateChangeTimestampMonotonic=-1"},
				{"InvocationID=", "InvocationID=00000000000000000000000000000000"},
				{"InvocationID=", "InvocationID=0123456789abcdef0123456789abcdef"},
				{"DropInPaths=", "DropInPaths=/etc/override.conf"}, {"Job=", "Job=87"},
				{"TriggeredBy=", "TriggeredBy=other.socket"}, {"ControlGroup=", "ControlGroup=/system.slice/" + name},
				{"LoadState=loaded", "LoadState=masked"}, {"ActiveState=inactive", "ActiveState=failed"},
				{"SubState=dead", "SubState=exited"}, {"FragmentPath=", "FragmentPath=/other"},
				{"UnitFileState=enabled", "UnitFileState=disabled"}, {"Result=success", "Result=exit-code"},
				{"Restart=on-failure", "Restart=always"}, {"RestartUSec=10s", "RestartUSec=1s"},
				{"StartLimitIntervalUSec=5min", "StartLimitIntervalUSec=0"}, {"StartLimitBurst=5", "StartLimitBurst=0"},
				{"KillMode=control-group", "KillMode=process"}, {"SendSIGKILL=yes", "SendSIGKILL=no"},
				{"KillSignal=15", "KillSignal=9"}, {"RestartKillSignal=15", "RestartKillSignal=9"},
				{"FinalKillSignal=9", "FinalKillSignal=15"}, {"SendSIGHUP=no", "SendSIGHUP=yes"},
				{"RemainAfterExit=no", "RemainAfterExit=yes"}, {"Group=61002", "Group=0"},
				{"RestartForceExitStatus=", "RestartForceExitStatus=77"},
			} {
				reject(mutation[0], strings.Replace(raw, mutation[0], mutation[1], 1))
			}
			if name == helperUnitName {
				for _, mutation := range [][2]string{{"OOMPolicy=continue", "OOMPolicy=stop"}, {"Type=notify", "Type=simple"}, {"User=root", "User=61002"}, {"Delegate=yes", "Delegate=no"}, {"TimeoutStopUSec=40s", "TimeoutStopUSec=30s"}} {
					reject(mutation[0], strings.Replace(raw, mutation[0], mutation[1], 1))
				}
			} else {
				for _, mutation := range [][2]string{{"Type=simple", "Type=notify"}, {"User=61002", "User=root"}, {"Delegate=no", "Delegate=yes"}, {"TimeoutStopUSec=30s", "TimeoutStopUSec=40s"}, {"SuccessExitStatus=77", "SuccessExitStatus="}, {"RestartPreventExitStatus=77", "RestartPreventExitStatus="}} {
					reject(mutation[0], strings.Replace(raw, mutation[0], mutation[1], 1))
				}
			}
			for _, input := range []string{"", strings.TrimSuffix(raw, "\n"), raw + "Unknown=0\n", strings.Repeat("x", 4097) + "\n"} {
				reject("malformed properties", input)
			}
			p.Forwarding = &ForwardingPlan{}
			reject("forwarding installation", raw)
		})
	}
}
