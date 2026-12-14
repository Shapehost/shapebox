package m1review

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

const runningShow = `MainPID=201
Result=success
NRestarts=0
ExecMainPID=201
Id=shapebox-node.service
LoadState=loaded
ActiveState=active
SubState=running
DropInPaths=
FragmentPath=/etc/systemd/system/shapebox-node.service
NeedDaemonReload=no
InvocationID=0123456789abcdef0123456789abcdef
`

func TestRunningUnit(t *testing.T) {
	var properties []string
	for line := range strings.SplitSeq(strings.TrimSuffix(runningShow, "\n"), "\n") {
		key, _, _ := strings.Cut(line, "=")
		properties = append(properties, key)
	}
	selected := strings.Split(RunningProperties, ",")
	slices.Sort(properties)
	slices.Sort(selected)
	if !slices.Equal(properties, selected) {
		t.Fatalf("fixture properties %v differ from selection %v", properties, selected)
	}
	for unit, pid := range map[string]int{
		"shapebox-control-plane.service": 2,
		"shapebox-node.service":          201,
		"shapebox-helper.service":        (1 << 22) - 1,
	} {
		raw := strings.NewReplacer("shapebox-node.service", unit, "PID=201", "PID="+strconv.Itoa(pid)).Replace(runningShow)
		got, err := ParseRunningUnit(raw, 0, unit)
		want := RunningUnit{PID: pid, InvocationID: "0123456789abcdef0123456789abcdef"}
		if err != nil || got != want {
			t.Fatalf("%s: got %+v, %v, want %+v", unit, got, err, want)
		}
	}
}

func TestRunningUnitReject(t *testing.T) {
	const node = "shapebox-node.service"
	reject := func(raw string, rc int, expected string) {
		t.Helper()
		got, err := ParseRunningUnit(raw, rc, expected)
		if err != errShow || got != (RunningUnit{}) {
			t.Fatalf("invalid observation returned %+v, %v for %q, rc %d, expected %q", got, err, raw, rc, expected)
		}
	}
	reject(runningShow, 1, node)
	reject(runningShow, -1, node)
	reject(runningShow, 0, "shapebox-helper.service")
	for _, id := range []string{"", "shapebox-network.service", "other.service", "shapebox-node", node + " "} {
		reject(strings.ReplaceAll(runningShow, node, id), 0, id)
	}
	for _, raw := range []string{"", runningShow[:len(runningShow)-1], runningShow + "\n",
		runningShow + "Other=value\n", runningShow + runningShow, strings.Repeat("x", 1024) + "\n",
		strings.ReplaceAll(runningShow, "\n", "\r\n"), strings.Replace(runningShow, "DropInPaths=", "DropInPaths", 1)} {
		reject(raw, 0, node)
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(runningShow, "\n"), "\n") {
		reject(strings.Replace(runningShow, line+"\n", "", 1), 0, node)
		reject(strings.Replace(runningShow, line, "Other=", 1), 0, node)
		reject(runningShow+line+"\n", 0, node)
	}
	for key, bad := range map[string][]string{
		"Id":               {"shapebox-helper.service", node + "\x00"},
		"FragmentPath":     {"", "/usr/lib/systemd/system/" + node, "/etc/systemd/system/shapebox-helper.service", "/etc/systemd/system/./" + node},
		"NeedDaemonReload": {"", "yes", "false", "0", "no "},
		"DropInPaths":      {" ", "/etc/systemd/system/shapebox-node.service.d/example.conf", "="},
		"LoadState":        {"", "not-found", "error", "masked"},
		"ActiveState":      {"", "inactive", "activating", "failed"},
		"SubState":         {"", "dead", "exited", "auto-restart"},
		"Result":           {"", "signal", "exit-code", "timeout"},
		"NRestarts":        {"", "1", "00", "+0", "-1", "0 "},
		"InvocationID":     {"", strings.Repeat("0", 32), strings.Repeat("A", 32), strings.Repeat("x", 32), strings.Repeat("1", 31), strings.Repeat("2", 33)},
		"ExecMainPID":      {"", "0", "202", "0201"},
	} {
		_, tail, _ := strings.Cut(runningShow, "\n"+key+"=")
		value, _, _ := strings.Cut(tail, "\n")
		for _, replacement := range bad {
			reject(strings.Replace(runningShow, key+"="+value+"\n", key+"="+replacement+"\n", 1), 0, node)
		}
	}
	for _, pid := range []string{"", "0", "1", "4194304", "-5", "0201", "+201", "201 ", " 201", "18446744073709551616"} {
		reject(strings.ReplaceAll(runningShow, "PID=201", "PID="+pid), 0, node)
	}
}
