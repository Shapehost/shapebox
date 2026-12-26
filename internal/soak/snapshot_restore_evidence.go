package soak

// snapshotRestore holds the source from capture through verification. The
// fork receives a fresh label, and its first recorded event is the restore.
// Records identify the sequence within a worker, not the snapshot contents.
func runSnapshotRestoreCheck(info RunInfo, events []Event) Check {
	type sequence struct {
		capture, fork *Event
	}
	pending := make(map[int]sequence)
	last := make(map[string]*Event)
	operations := make(map[string]bool)
	n := 0
	for i := range events {
		e := &events[i]
		p := pending[e.Worker]
		delete(pending, e.Worker)
		previous := last[e.Machine]
		last[e.Machine] = e
		if e.Worker < 1 || e.Worker > info.Workers || !info.duringSteady(e.Phase, e.Time) ||
			e.Outcome != "success" || e.Error != "" || !validMachineLabel(e.Machine) {
			continue
		}
		if e.Action == "snapshot_create" || e.Action == "snapshot_restore" {
			if e.Step != "" || !publicationHexID.MatchString(e.Operation) || operations[e.Operation] {
				continue
			}
			operations[e.Operation] = true
		}
		if e.Action == "snapshot_create" {
			pending[e.Worker] = sequence{capture: e}
			continue
		}
		// Another worker can act on its own machines between steps.
		if p.capture == nil || last[p.capture.Machine] != p.capture || e.ClientWindow != nil {
			continue
		}
		if p.fork == nil {
			if e.Action != "snapshot_restore" || previous != nil || e.Time.Before(p.capture.Time) {
				continue
			}
			if info.StateCanary {
				pending[e.Worker] = sequence{capture: p.capture, fork: e}
				continue
			}
			n++
		} else if e.Action == ActionCanaryVerify && e.Step == "snapshot_restore" &&
			e.Operation == "" && previous == p.fork && !e.Time.Before(p.fork.Time) {
			n++
		}
	}
	return Check{Name: "run_snapshot_restores", Target: info.RunID, Status: statusOf(n > 0),
		Final: float64(n), Limit: "> 0 successful steady snapshot restores with verification when canaries enabled"}
}
