package soak

import "strings"

const helperPIDs = "shapebox_node_helper_cgroup_pids"

// Node agents report pids.current even when idle. Use the build identity
// or cgroup telemetry to identify a node, never an operator's target name.
// Check every runner's samples before relying on the joint endpoints.
func helperPIDCheck(target string, t *targetSamples) *Check {
	var node, incomplete bool
	for i := range t.all {
		s := &t.all[i]
		if s.InvalidHelperPIDs {
			node, incomplete = true, true
		}
		if !s.OK {
			continue
		}
		for k := range s.Values {
			if strings.HasPrefix(k, "shapebox_node_helper_cgroup_") || (strings.HasPrefix(k, "shapebox_build_info{") && parseKey(k).labels["component"] == "node-agent") {
				node = true
			}
			if strings.HasPrefix(k, helperPIDs+"{") {
				incomplete = true
			}
		}
		if v, ok := s.Values[helperPIDs]; !ok || !validMachineCount(v) {
			incomplete = true
		}
	}
	if !node {
		return nil
	}
	return &Check{Name: "helper_pid_evidence", Target: target, Status: statusOf(!incomplete), Limit: "one unlabelled nonnegative integer helper PID count per successful node scrape"}
}
