package soak

// The worker owns the machine for the entire suspend/resume and optional
// verification. Other workers may interleave events on different machines.
// Keep only unfinished sequences, in recorder order within this run.
func runCheckpointCheck(info RunInfo, events []Event) Check {
	pending := make(map[int]Event)
	owner := make(map[string]int)
	n := 0
	for _, e := range events {
		last, ok := pending[e.Worker]
		if ok {
			delete(pending, e.Worker)
			delete(owner, last.Machine)
		}
		if w, busy := owner[e.Machine]; busy {
			delete(pending, w)
			delete(owner, e.Machine)
		}
		if e.Worker < 1 || e.Worker > info.Workers || !info.duringSteady(e.Phase, e.Time) ||
			e.Outcome != "success" || e.Error != "" || !validMachineLabel(e.Machine) {
			continue
		}
		follows := ok && last.Machine == e.Machine && !e.Time.Before(last.Time)
		switch {
		case e.Action == "suspend" && e.Step == "" && e.Operation != "":
		case follows && last.Action == "suspend" && e.Action == "resume" && e.Step == "" &&
			e.Operation != "" && e.Operation != last.Operation:
			if !info.StateCanary {
				n++
				continue
			}
		case follows && last.Action == "resume" && e.Action == ActionCanaryVerify && e.Step == "checkpoint_cycle" && e.Operation == "":
			n++
			continue
		default:
			continue
		}
		pending[e.Worker], owner[e.Machine] = e, e.Worker
	}
	return Check{Name: "run_checkpoint_cycles", Target: info.RunID, Status: statusOf(n > 0),
		Final: float64(n), Limit: "> 0 successful steady suspend/resume cycles with verification when canaries enabled"}
}
