package m1review

import (
	"strconv"
	"strings"
)

// RunningProperties selects one R2 systemctl show --all observation.
// --all keeps the empty DropInPaths property in the output.
const RunningProperties = "Id,LoadState,ActiveState,SubState,Result,MainPID,ExecMainPID,NRestarts,InvocationID,DropInPaths,FragmentPath,NeedDaemonReload"

// ParseRunningUnit checks one command's unmodified stdout and return code
// against the independently expected service. Unit file digests and continuity
// across observations are checked separately by ReviewRestartContinuity.
func ParseRunningUnit(raw string, rc int, expectedUnit string) (RunningUnit, error) {
	switch expectedUnit {
	case "shapebox-control-plane.service", "shapebox-node.service", "shapebox-helper.service":
	default:
		return RunningUnit{}, errShow
	}
	if rc != 0 || len(raw) > 1024 || !strings.HasSuffix(raw, "\n") {
		return RunningUnit{}, errShow
	}
	fields := make(map[string]string)
	for line := range strings.SplitSeq(raw[:len(raw)-1], "\n") {
		key, value, ok := strings.Cut(line, "=")
		if _, seen := fields[key]; !ok || seen {
			return RunningUnit{}, errShow
		}
		fields[key] = value
	}
	// All required values except DropInPaths are nonempty. Check its
	// presence explicitly so an unknown property cannot replace it.
	dropIns, present := fields["DropInPaths"]
	if len(fields) != strings.Count(RunningProperties, ",")+1 || !present || dropIns != "" ||
		fields["FragmentPath"] != "/etc/systemd/system/"+expectedUnit || fields["NeedDaemonReload"] != "no" ||
		fields["Id"] != expectedUnit || fields["LoadState"] != "loaded" ||
		fields["ActiveState"] != "active" || fields["SubState"] != "running" ||
		fields["Result"] != "success" || fields["NRestarts"] != "0" {
		return RunningUnit{}, errShow
	}
	pid, err := strconv.Atoi(fields["MainPID"])
	invocation := fields["InvocationID"]
	if err != nil || pid <= 1 || pid >= 1<<22 || strconv.Itoa(pid) != fields["MainPID"] ||
		fields["ExecMainPID"] != fields["MainPID"] || !id32(invocation) || invocation == strings.Repeat("0", 32) {
		return RunningUnit{}, errShow
	}
	return RunningUnit{PID: pid, InvocationID: invocation}, nil
}
