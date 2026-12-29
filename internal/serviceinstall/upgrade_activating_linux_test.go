package serviceinstall

import (
	"strings"
	"testing"
)

func TestUpgradeActivatingHelper(t *testing.T) {
	const invocation = "0123456789abcdef0123456789abcdef"
	good := "Id=" + helperUnitName + "\nLoadState=loaded\nActiveState=activating\nSubState=start\n" +
		"FragmentPath=" + unitPath(helperUnitName) + "\nDropInPaths=\nMainPID=123\nUnitFileState=enabled\n" +
		"ControlPID=0\nJob=87\nTriggeredBy=\nControlGroup=" + helperMemoryCgroup + "\nStateChangeTimestampMonotonic=100\n" +
		"Result=success\nNRestarts=0\nInvocationID=" + invocation + "\nExecMainStartTimestampMonotonic=90\n" +
		helperPolicyFixture
	before, err := parseActivatingHelper([]byte(good), 123)
	if err != nil || before.job != "87" || before.unit.invocation != invocation || before.unit.MainPID != 123 {
		t.Fatal("valid activation refused", err)
	}
	for _, change := range [][2]string{
		{"Job=87", "Job=88"}, {invocation, strings.Repeat("a", 32)}, {"=90\n", "=91\n"},
		{"=100\n", "=101\n"}, {"enabled", "disabled"},
	} {
		after, err := parseActivatingHelper([]byte(strings.Replace(good, change[0], change[1], 1)), 123)
		if err != nil || before == after {
			t.Errorf("lost observation change %q", change)
		}
	}
	for _, change := range [][2]string{
		{"Job=87", "Job="}, {"Job=87", "Job=0"}, {"Job=87", "Job=087"}, {"Job=87", "Job=4294967296"},
		{"Job=87", "Job=87\nJob=87"}, {"Job=87\n", ""}, {"Job=87", "Job=--all"},
		{"SuccessExitStatus=", "SuccessExitStatus=77"}, {"RestartPreventExitStatus=", "RestartPreventExitStatus=77"},
		{"RestartForceExitStatus=", "RestartForceExitStatus=77"}, {"RestartForceExitStatus=\n", ""},
		{"StartLimitIntervalUSec=5min\n", ""},
		{"StartLimitIntervalUSec=5min", "StartLimitIntervalUSec=0"},
		{"StartLimitIntervalUSec=5min", "StartLimitIntervalUSec=10min"},
		{"StartLimitIntervalUSec=5min", "StartLimitIntervalUSec=5min\nStartLimitIntervalUSec=5min"},
		{"StartLimitBurst=5\n", ""},
		{"StartLimitBurst=5", "StartLimitBurst=0"},
		{"StartLimitBurst=5", "StartLimitBurst=1"},
		{"StartLimitBurst=5", "StartLimitBurst=5\nStartLimitBurst=5"},
		{"Restart=on-failure", "Restart=always"}, {"RestartUSec=10s", "RestartUSec=1s"},
		{"OOMPolicy=continue", "OOMPolicy=kill"}, {"OOMPolicy=continue", "OOMPolicy=stop"},
		{"OOMPolicy=continue\n", ""}, {"OOMPolicy=continue", "OOMPolicy=continue\nOOMPolicy=continue"},
		{"KillSignal=15", "KillSignal=9"},
		{"RestartKillSignal=15", "RestartKillSignal=9"},
		{"FinalKillSignal=9", "FinalKillSignal=15"},
		{"SendSIGHUP=no", "SendSIGHUP=yes"},
		{"FinalKillSignal=9\n", ""},
		{"SendSIGKILL=yes", "SendSIGKILL=no"}, {"SendSIGKILL=yes\n", ""},
		{"RemainAfterExit=no", "RemainAfterExit=yes"}, {"TimeoutStopUSec=40s", "TimeoutStopUSec=30s"},
		{"KillMode=control-group", "KillMode=process"}, {"RestartUSec=10s\n", ""},
		{"User=root", "User=61002"}, {"Group=61002", "Group=0"}, {"Delegate=yes", "Delegate=no"},
		{"Type=notify", "Type=simple"}, {"NotifyAccess=main", "NotifyAccess=all"}, {"User=root\n", ""},
		{"User=root", "User=root\nUser=root"}, {"ControlPID=0", "ControlPID=33"}, {"TriggeredBy=", "TriggeredBy=other.socket"},
		{"DropInPaths=", "DropInPaths=override.conf"}, {"activating", "active"}, {"SubState=start", "SubState=start-pre"},
		{"MainPID=123", "MainPID=124"}, {"loaded", "masked"}, {"enabled", "static"},
		{"ControlGroup=" + helperMemoryCgroup, "ControlGroup=" + helperMemoryCgroup + "/supervisor"},
		{"FragmentPath=", "FragmentPath=/tmp"}, {"NRestarts=0", "NRestarts=1"}, {"success", "failed"},
		{invocation, strings.Repeat("0", 32)}, {"=90\n", "=0\n"}, {"Delegate=yes\n", "Delegate=yes"},
		{"Delegate=yes", "Delegate=yes\nOther=yes"},
	} {
		raw := strings.Replace(good, change[0], change[1], 1)
		if got, err := parseActivatingHelper([]byte(raw), 123); err == nil || got != (activatingHelper{}) {
			t.Errorf("accepted %q", change)
		}
	}
}

func TestUpgradeActivatingStartJob(t *testing.T) {
	good := "State=running\nId=87\nJobType=start\nUnit=" + helperUnitName + "\n"
	if !activatingStartJob([]byte(good), "87") {
		t.Fatal("valid job refused")
	}
	for _, raw := range []string{
		"", strings.TrimSpace(good), good + "Id=87\n", good + "Other=1\n",
		strings.Replace(good, "87", "88", 1), strings.Replace(good, helperUnitName, nodeUnitName, 1),
		strings.Replace(good, "JobType=", "Type=", 1), strings.Replace(good, "running", "waiting", 1), strings.Replace(good, "start", "restart", 1),
		strings.Replace(good, "start", "stop", 1), strings.Replace(good, "JobType=start\n", "", 1),
	} {
		if activatingStartJob([]byte(raw), "87") {
			t.Errorf("accepted %q", raw)
		}
	}
}
