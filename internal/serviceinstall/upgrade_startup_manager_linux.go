//go:build linux

package serviceinstall

import (
	"context"
	"maps"
	"strings"
)

const upgradeStartupProperties = "Id,Names,LoadState,UnitFileState,FragmentPath,DropInPaths,ControlPID,Job,TriggeredBy,RequiredBy,RequisiteOf,WantedBy,BoundBy,UpheldBy,PartOf,ConsistsOf,OnSuccessOf,OnFailureOf"

// Check the unit file inventory independently of the manager's loaded
// dependencies. A disabled unit can still be pulled in by another unit.
// The owner must separately exclude competing jobs throughout the attempt.
func checkUpgradeStartupManager(ctx context.Context) error {
	return readUpgradeStartupManager(ctx, runBoundedServiceCommand)
}

func readUpgradeStartupManager(ctx context.Context, run func(context.Context, string, ...string) ([]byte, error)) error {
	if upgradeReviewExpired(ctx) || run == nil {
		return ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, upgradeBusTimeout)
	defer cancel()
	const ctl = "/usr/bin/systemctl"
	files, err := run(step, ctl, "list-unit-files", "--all", "--no-pager", "--no-legend", "--plain", nodeUnitName, helperUnitName)
	if err != nil || !disabledUpgradeFiles(files) || upgradeReviewExpired(step) {
		return ErrRecoveryRequired
	}
	// A pending daemon-reload is expected between the first rename and the
	// verified reload. The swap checks freshness at the reload boundary.
	units, err := run(step, ctl, "show", nodeUnitName, helperUnitName, "--all", "--no-pager", "--property="+upgradeStartupProperties)
	if err != nil || !isolatedUpgradeUnits(units) || upgradeReviewExpired(step) {
		return ErrRecoveryRequired
	}
	return nil
}

func disabledUpgradeFiles(raw []byte) bool {
	if len(raw) == 0 || len(raw) > 1024 || raw[len(raw)-1] != '\n' {
		return false
	}
	remaining := map[string]bool{nodeUnitName: true, helperUnitName: true}
	for line := range strings.SplitSeq(string(raw[:len(raw)-1]), "\n") {
		for _, c := range line {
			if c < ' ' || c > '~' {
				return false
			}
		}
		// The third column is the distribution preset. It can say enabled
		// even when the actual unit file state in the second column is disabled.
		fields := strings.Fields(line)
		if len(fields) != 3 || !remaining[fields[0]] || fields[1] != "disabled" {
			return false
		}
		switch fields[2] {
		case "enabled", "disabled", "ignored", "-":
		default:
			return false
		}
		delete(remaining, fields[0])
	}
	return len(remaining) == 0
}

func isolatedUpgradeUnits(raw []byte) bool {
	if len(raw) == 0 || len(raw) > 8192 || raw[len(raw)-1] != '\n' {
		return false
	}
	remaining := map[string]bool{nodeUnitName: true, helperUnitName: true}
	for group := range strings.SplitSeq(string(raw[:len(raw)-1]), "\n\n") {
		got := make(map[string]string)
		for line := range strings.SplitSeq(group, "\n") {
			key, value, ok := strings.Cut(line, "=")
			if _, duplicate := got[key]; !ok || duplicate {
				return false
			}
			got[key] = value
		}
		name := got["Id"]
		if !remaining[name] {
			return false
		}
		delete(remaining, name)
		want := map[string]string{
			"Id": name, "Names": name, "LoadState": "loaded", "UnitFileState": "disabled",
			"FragmentPath": unitPath(nodeUnitName), "DropInPaths": "", "ControlPID": "0", "Job": "",
			"TriggeredBy": "", "RequiredBy": "", "RequisiteOf": "", "WantedBy": "", "BoundBy": "",
			"UpheldBy": "", "PartOf": "", "ConsistsOf": "", "OnSuccessOf": "", "OnFailureOf": "",
		}
		if name == helperUnitName {
			want["FragmentPath"] = unitPath(helperUnitName)
			want["RequiredBy"] = nodeUnitName
		}
		if !maps.Equal(got, want) {
			return false
		}
	}
	return len(remaining) == 0
}
