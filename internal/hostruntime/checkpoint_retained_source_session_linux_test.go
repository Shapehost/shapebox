//go:build linux

package hostruntime

import (
	"testing"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// The real backend reports an exit proof only after CheckpointExit recorded
// the identity it proved gone, and only while it is stopped and reaped.
func TestPersistentSessionCheckpointSourceExitRequiresCheckpointExit(t *testing.T) {
	id := checkpointRuntimeFixture("a", "b", "c")
	var _ exitedCheckpointSource = (*persistentSession)(nil)
	for name, s := range map[string]*persistentSession{
		"fresh":                  {},
		"stopped without proof":  {stopped: true, processExited: true},
		"proof but not stopped":  {processExited: true, checkpointExit: &id},
		"proof but not reaped":   {stopped: true, checkpointExit: &id},
		"checkpoint exit proved": {stopped: true, processExited: true, checkpointExit: &id},
	} {
		got, ok := s.checkpointSourceExit()
		want := name == "checkpoint exit proved"
		if ok != want || ok && got != id || !ok && got != (checkpoint.RuntimeIdentity{}) {
			t.Fatalf("%s: %v %+v", name, ok, got)
		}
	}
}
