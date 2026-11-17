package d03teardown

import (
	"errors"
	"sort"
	"strconv"
	"strings"
)

var unitProps = []string{"LoadState", "ActiveState", "SubState", "MainPID", "FragmentPath", "DropInPaths", "Restart", "ExecStop", "NeedDaemonReload"}

// couplingProps are the reverse dependencies through which `systemctl stop`
// of a unit propagates to (or re-activates) other units: Requires=,
// Requisite=, BindsTo=, PartOf= and PropagatesStopTo= stop dependents,
// OnSuccess=/OnFailure= start units and Upholds=/triggers can restart it.
// systemctl omits empty lists (and properties unknown to older systemd), so
// an absent property is the empty list.
var couplingProps = []string{"RequiredBy", "RequisiteOf", "BoundBy", "ConsistsOf", "PropagatesStopTo", "OnSuccess", "OnFailure", "UpheldBy", "TriggeredBy"}

// parseUnitShow parses bounded `systemctl show --property=...` output.
func parseUnitShow(b []byte, props []string) (UnitState, error) {
	var s UnitState
	m := map[string]string{}
	coupling := map[string]bool{}
	for _, p := range couplingProps {
		coupling[p] = true
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return s, errors.New("invalid unit state")
		}
		if k == "ExecStop" && v != "" {
			v = "present"
		}
		if _, dup := m[k]; dup {
			return s, errors.New("duplicate unit state")
		}
		m[k] = v
	}
	for _, p := range props {
		// systemctl omits empty exec-command arrays even when requested; an
		// absent ExecStop means none (the network unit bytes are also pinned).
		if _, ok := m[p]; !ok && p != "ExecStop" && !coupling[p] {
			return s, errors.New("incomplete unit state")
		}
	}
	pid, err := strconv.Atoi(m["MainPID"])
	if err != nil || pid < 0 {
		return s, errors.New("invalid unit pid")
	}
	set := map[string]bool{}
	for _, p := range couplingProps {
		for _, u := range strings.Fields(m[p]) {
			set[p+":"+u] = true
		}
	}
	var coupled []string
	for k := range set {
		coupled = append(coupled, k)
	}
	sort.Strings(coupled)
	return UnitState{m["LoadState"], m["ActiveState"], m["SubState"], pid, m["FragmentPath"], m["DropInPaths"], m["Restart"], m["ExecStop"], m["NeedDaemonReload"], coupled}, nil
}
