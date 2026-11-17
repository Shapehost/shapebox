package d03teardown

import (
	"errors"
	"strconv"
	"strings"
)

var unitProps = []string{"LoadState", "ActiveState", "SubState", "MainPID", "FragmentPath", "DropInPaths", "Restart", "ExecStop", "NeedDaemonReload"}

// parseUnitShow parses bounded `systemctl show --property=...` output.
func parseUnitShow(b []byte, props []string) (UnitState, error) {
	var s UnitState
	m := map[string]string{}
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
		if _, ok := m[p]; !ok && p != "ExecStop" {
			return s, errors.New("incomplete unit state")
		}
	}
	pid, err := strconv.Atoi(m["MainPID"])
	if err != nil || pid < 0 {
		return s, errors.New("invalid unit pid")
	}
	return UnitState{m["LoadState"], m["ActiveState"], m["SubState"], pid, m["FragmentPath"], m["DropInPaths"], m["Restart"], m["ExecStop"], m["NeedDaemonReload"]}, nil
}
