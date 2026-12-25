package serviceinstall

import "testing"

func TestUpgradeStartHelper(t *testing.T) {
	for _, name := range []string{
		"stable", "forwarding", "boot", "invalid_boot", "pid", "start", "digest",
		"executable", "unpinned", "helper_pid", "helper_transition", "helper_group",
		"forwarding_transition", "forwarding_missing", "forwarding_added",
	} {
		t.Run(name, func(t *testing.T) {
			node, helper, forwarding := expectedStoppedUnits(Plan{Forwarding: &ForwardingPlan{}})
			helper.MainPID = 101
			s := stoppedUpgradeUnits{
				bootID:     "12345678-1234-1234-1234-123456789abc",
				node:       upgradeUnitObservation{ServiceState: node, changed: 100},
				helper:     upgradeUnitObservation{ServiceState: helper, control: helperMemoryCgroup, changed: 110},
				forwarding: upgradeUnitObservation{ServiceState: forwarding, changed: 90},
				process: upgradeHelperProcess{
					pid: helper.MainPID, start: 5, digest: hash([]byte("agent")),
					executable: upgradeJournalStamp{Dev: 1, Ino: 2, Size: 1024},
				},
			}
			node.ActiveState, node.SubState, node.MainPID = "active", "running", 102
			r := runningUpgradeUnits{
				node:   upgradeUnitObservation{ServiceState: node, control: nodeMemoryCgroup, changed: 120},
				bootID: s.bootID, process: s.process, helper: s.helper, forwarding: s.forwarding,
			}
			switch name {
			case "stable":
				s.forwarding, r.forwarding = upgradeUnitObservation{}, upgradeUnitObservation{}
			case "forwarding":
			case "boot":
				r.bootID = "12345678-1234-1234-1234-123456789abd"
			case "invalid_boot":
				s.bootID, r.bootID = "", ""
			case "pid":
				r.process.pid++
			case "start":
				r.process.start++
			case "digest":
				r.process.digest = hash([]byte("other"))
			case "executable":
				r.process.executable.Ino++
			case "unpinned":
				s.process.start, r.process.start = 0, 0
			case "helper_pid":
				s.helper.MainPID, r.helper.MainPID = 103, 103
			case "helper_transition":
				r.helper.changed++
			case "helper_group":
				r.helper.control = ""
			case "forwarding_transition":
				r.forwarding.changed++
			case "forwarding_missing":
				r.forwarding = upgradeUnitObservation{}
			case "forwarding_added":
				s.forwarding = upgradeUnitObservation{}
			}
			if got, want := s.sameStartHelper(r), name == "stable" || name == "forwarding"; got != want {
				t.Fatalf("helper continuity = %t, want %t", got, want)
			}
		})
	}
}
