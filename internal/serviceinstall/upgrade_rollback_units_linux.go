package serviceinstall

import (
	"context"
	"strconv"
	"strings"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

// Compare the entire observation on each side of the rollback review.
// A stopped unit may already have lost its cgroup, but a missing transition
// time cannot establish that the same stop was observed twice.
type rollbackUnits struct {
	bootID, nodeControl, helperControl, forwardingControl string
	nodeChanged, helperChanged, forwardingChanged         uint64
}

const upgradeUnitProperties = "Id,LoadState,ActiveState,SubState,FragmentPath,DropInPaths,MainPID,UnitFileState,ControlPID,Job,TriggeredBy,ControlGroup,StateChangeTimestampMonotonic"

func observeRollbackUnits(ctx context.Context, installed Plan) (rollbackUnits, error) {
	if upgradeReviewExpired(ctx) {
		return rollbackUnits{}, ErrRecoveryRequired
	}
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return rollbackUnits{}, ErrRecoveryRequired
	}
	return readRollbackUnits(ctx, installed, boot, showUpgradeUnit)
}

func showUpgradeUnit(ctx context.Context, unit string) ([]byte, error) {
	// --all preserves the empty Job, DropInPaths and ControlGroup values.
	return command(ctx, "/usr/bin/systemctl", "show", unit, "--all", "--no-pager", "--property="+upgradeUnitProperties)
}

func readRollbackUnits(ctx context.Context, installed Plan, boot string, show func(context.Context, string) ([]byte, error)) (rollbackUnits, error) {
	if upgradeReviewExpired(ctx) || show == nil || !bootPattern.MatchString(boot) {
		return rollbackUnits{}, ErrRecoveryRequired
	}
	node, helper, forwarding := expectedStoppedUnits(installed)
	helper.ActiveState, helper.SubState = "inactive", "dead"
	out := rollbackUnits{bootID: boot}
	for _, unit := range []struct {
		name    string
		want    ServiceState
		control *string
		changed *uint64
	}{
		{nodeUnitName, node, &out.nodeControl, &out.nodeChanged},
		{helperUnitName, helper, &out.helperControl, &out.helperChanged},
		{networkUnitName, forwarding, &out.forwardingControl, &out.forwardingChanged},
	} {
		if unit.name == networkUnitName && installed.Forwarding == nil {
			continue
		}
		raw, err := show(ctx, unit.name)
		if err != nil || upgradeReviewExpired(ctx) {
			return rollbackUnits{}, ErrRecoveryRequired
		}
		*unit.control, *unit.changed, err = parseRollbackUnit(raw, unit.name, unit.want)
		if err != nil {
			return rollbackUnits{}, ErrRecoveryRequired
		}
	}
	return out, nil
}

func parseRollbackUnit(raw []byte, name string, want ServiceState) (string, uint64, error) {
	unit, err := parseUpgradeUnit(raw, name)
	if err != nil || unit.MainPID != 0 || unit.ServiceState != want {
		return "", 0, ErrRecoveryRequired
	}
	return unit.control, unit.changed, nil
}

// Preserve the control group and state transition alongside each service.
// Only the forward helper may have a live main process.
type upgradeUnitObservation struct {
	ServiceState
	control    string
	changed    uint64
	invocation string
	started    uint64
}

func parseUpgradeUnit(raw []byte, name string) (upgradeUnitObservation, error) {
	return parseUpgradeUnitState(raw, name, false)
}

// Check the effective systemd launch policy at activation and again while
// running. A matching unit file and process alone cannot attest delegation.
func activeUnitPolicy(name string, values map[string]string) bool {
	// Only the node treats verified revocation as a successful exit
	// that must not restart. Neither service forces any exit to restart.
	expected := ""
	if name == nodeUnitName {
		expected = strconv.Itoa(nodeclient.RevokedExitStatus)
	}
	success, hasSuccess := values["SuccessExitStatus"]
	prevent, hasPrevent := values["RestartPreventExitStatus"]
	force, hasForce := values["RestartForceExitStatus"]
	if !hasSuccess || !hasPrevent || !hasForce || success != expected || prevent != expected || force != "" {
		return false
	}
	// NRestarts describes the past. Check what the manager would do
	// after the next exit and which processes would survive a stop.
	if values["Group"] != "61002" || values["Restart"] != "on-failure" ||
		values["StartLimitIntervalUSec"] != "5min" || values["StartLimitBurst"] != "5" ||
		values["RestartUSec"] != "10s" || values["KillMode"] != "control-group" ||
		values["KillSignal"] != "15" || values["RestartKillSignal"] != "15" ||
		values["FinalKillSignal"] != "9" || values["SendSIGHUP"] != "no" ||
		values["SendSIGKILL"] != "yes" || values["RemainAfterExit"] != "no" {
		return false
	}
	switch name {
	case helperUnitName:
		return values["OOMPolicy"] == "continue" && values["TimeoutStopUSec"] == "40s" && values["Type"] == "notify" && values["NotifyAccess"] == "main" && values["User"] == "root" && values["Delegate"] == "yes"
	case nodeUnitName:
		return values["TimeoutStopUSec"] == "30s" && values["Type"] == "simple" && values["NotifyAccess"] == "none" && values["User"] == "61002" && values["Delegate"] == "no"
	}
	return false
}

func parseUpgradeUnitState(raw []byte, name string, activeService bool) (upgradeUnitObservation, error) {
	properties := upgradeUnitProperties
	if activeService {
		if name != nodeUnitName && name != helperUnitName {
			return upgradeUnitObservation{}, ErrRecoveryRequired
		}
		properties = runningServiceProperties(name)
	}
	if len(raw) == 0 || len(raw) > 4096 || raw[len(raw)-1] != '\n' {
		return upgradeUnitObservation{}, ErrRecoveryRequired
	}
	values := make(map[string]string)
	for line := range strings.SplitSeq(string(raw[:len(raw)-1]), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if _, duplicate := values[k]; !ok || duplicate {
			return upgradeUnitObservation{}, ErrRecoveryRequired
		}
		values[k] = v
	}
	for key := range strings.SplitSeq(properties, ",") {
		if _, ok := values[key]; !ok {
			return upgradeUnitObservation{}, ErrRecoveryRequired
		}
	}
	group := values["ControlGroup"]
	stamp := values["StateChangeTimestampMonotonic"]
	changed, err := strconv.ParseUint(stamp, 10, 64)
	pid, pidErr := strconv.ParseUint(values["MainPID"], 10, 31)
	if len(values) != strings.Count(properties, ",")+1 ||
		values["Id"] != name || values["DropInPaths"] != "" ||
		values["ControlPID"] != "0" || values["Job"] != "" || values["TriggeredBy"] != "" ||
		group != "" && group != "/system.slice/"+name ||
		pidErr != nil || strconv.FormatUint(pid, 10) != values["MainPID"] ||
		err != nil || changed == 0 || changed == ^uint64(0) || strconv.FormatUint(changed, 10) != stamp {
		return upgradeUnitObservation{}, ErrRecoveryRequired
	}
	unit := upgradeUnitObservation{
		ServiceState: ServiceState{
			LoadState: values["LoadState"], ActiveState: values["ActiveState"], SubState: values["SubState"],
			FragmentPath: values["FragmentPath"], MainPID: int(pid), UnitFileState: values["UnitFileState"],
		},
		control: group, changed: changed,
	}
	if activeService {
		unit.invocation = values["InvocationID"]
		rawStart := values["ExecMainStartTimestampMonotonic"]
		unit.started, err = strconv.ParseUint(rawStart, 10, 64)
		if !activeUnitPolicy(name, values) || values["Result"] != "success" || values["NRestarts"] != "0" || err != nil || strconv.FormatUint(unit.started, 10) != rawStart || !unit.validInvocation() {
			return upgradeUnitObservation{}, ErrRecoveryRequired
		}
	}
	return unit, nil
}
