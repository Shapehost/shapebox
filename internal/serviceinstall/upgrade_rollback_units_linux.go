package serviceinstall

import (
	"context"
	"strconv"
	"strings"
)

// Compare the entire observation on each side of the rollback review.
// A stopped unit may already have lost its cgroup, but a missing transition
// time cannot establish that the same stop was observed twice.
type rollbackUnits struct {
	bootID, nodeControl, helperControl, forwardingControl string
	nodeChanged, helperChanged, forwardingChanged         uint64
}

const rollbackUnitProperties = "Id,LoadState,ActiveState,SubState,FragmentPath,DropInPaths,MainPID,UnitFileState,ControlPID,Job,TriggeredBy,ControlGroup,StateChangeTimestampMonotonic"

func observeRollbackUnits(ctx context.Context, installed Plan) (rollbackUnits, error) {
	if upgradeReviewExpired(ctx) {
		return rollbackUnits{}, ErrRecoveryRequired
	}
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return rollbackUnits{}, ErrRecoveryRequired
	}
	return readRollbackUnits(ctx, installed, boot, showRollbackUnit)
}

func showRollbackUnit(ctx context.Context, unit string) ([]byte, error) {
	// --all preserves the empty Job, DropInPaths and ControlGroup values.
	return command(ctx, "/usr/bin/systemctl", "show", unit, "--all", "--no-pager", "--property="+rollbackUnitProperties)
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
	if len(raw) == 0 || len(raw) > 4096 || raw[len(raw)-1] != '\n' {
		return "", 0, ErrRecoveryRequired
	}
	values := make(map[string]string)
	for line := range strings.SplitSeq(string(raw[:len(raw)-1]), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if _, duplicate := values[k]; !ok || duplicate {
			return "", 0, ErrRecoveryRequired
		}
		values[k] = v
	}
	for key := range strings.SplitSeq(rollbackUnitProperties, ",") {
		if _, ok := values[key]; !ok {
			return "", 0, ErrRecoveryRequired
		}
	}
	group := values["ControlGroup"]
	stamp := values["StateChangeTimestampMonotonic"]
	changed, err := strconv.ParseUint(stamp, 10, 64)
	if len(values) != strings.Count(rollbackUnitProperties, ",")+1 ||
		values["Id"] != name || values["LoadState"] != want.LoadState ||
		values["ActiveState"] != want.ActiveState || values["SubState"] != want.SubState ||
		values["FragmentPath"] != want.FragmentPath || values["UnitFileState"] != want.UnitFileState ||
		values["DropInPaths"] != "" || values["MainPID"] != "0" || values["ControlPID"] != "0" || values["Job"] != "" || values["TriggeredBy"] != "" ||
		group != "" && group != "/system.slice/"+name ||
		err != nil || changed == 0 || changed == ^uint64(0) || strconv.FormatUint(changed, 10) != stamp {
		return "", 0, ErrRecoveryRequired
	}
	return group, changed, nil
}
