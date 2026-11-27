package createkill

import "time"

// Kill is one row of the runbook's §C table.
type Kill struct {
	ID     string
	Target string // HelperUnit or NodeUnit
	// Step is the step-map row the records must prove while frozen. For K11
	// it is the lowest of the in-flight range [Step, MaxStep].
	Step, MaxStep int
	// After is a delay after the marker before the freeze (K9: step 11).
	After time.Duration
	// Inbox rows watch the node command inbox instead of helper records.
	Inbox bool
}

// Kills is the closed table. Step 8 (W1) is never a kill point.
var Kills = map[string]Kill{
	"K1":  {ID: "K1", Target: NodeUnit, Step: 1, MaxStep: 1, Inbox: true},
	"K2":  {ID: "K2", Target: HelperUnit, Step: 3, MaxStep: 3},
	"K3":  {ID: "K3", Target: HelperUnit, Step: 4, MaxStep: 4},
	"K4":  {ID: "K4", Target: HelperUnit, Step: 5, MaxStep: 5},
	"K5":  {ID: "K5", Target: HelperUnit, Step: 6, MaxStep: 6},
	"K6":  {ID: "K6", Target: HelperUnit, Step: 7, MaxStep: 7},
	"K7":  {ID: "K7", Target: HelperUnit, Step: 9, MaxStep: 9},
	"K8":  {ID: "K8", Target: HelperUnit, Step: 10, MaxStep: 10},
	"K9":  {ID: "K9", Target: HelperUnit, Step: 10, MaxStep: 10, After: time.Second},
	"K10": {ID: "K10", Target: HelperUnit, Step: 12, MaxStep: 12},
	"K11": {ID: "K11", Target: NodeUnit, Step: 3, MaxStep: 10},
	"K12": {ID: "K12", Target: NodeUnit, Step: 12, MaxStep: 12},
}

// marker reports whether o is exactly at k's kill point, with the extra row
// conditions of §C: K4 needs an empty journal directory, K6 a non-empty disks
// directory and no network namespace.
func (k Kill) marker(o Observation) bool {
	r := o.Reached()
	if r < k.Step || r > k.MaxStep {
		return false
	}
	switch k.ID {
	case "K4":
		return len(o.JournalDir.Names) == 0
	case "K6":
		return len(o.DisksDir.Names) > 0 && !o.Netns
	}
	return true
}
