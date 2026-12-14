//go:build linux

package hostruntime

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

const teardownStopIntent = ".checkpoint-stop-intent.json"
const teardownStopped = ".checkpoint-stopped.json"

func (s *recoveryInventorySnapshot) teardownStopPhase(leaf string) bool {
	return s.teardown && (inventoryPhaseID(leaf, teardownStopIntent) || inventoryPhaseID(leaf, teardownStopped))
}

// Only a completed checkpoint delete can close a stopped warm resume for
// teardown. Consume precisely the stop of the deleted head. Any additional
// stop files remain unconsumed and invalidate the inventory.
func (s *recoveryInventorySnapshot) teardownWarmStop(owner RecoveryOwnerProfile, d *inventoryCheckpointDeletion, resumed map[string]ResumeResult, exited map[string]checkpoint.ExitProof) (*PersistentStatus, error) {
	if !s.teardown || d == nil {
		return nil, nil
	}
	id := d.command.StartOperationID
	base := "fleet/" + owner.OwnerOperationID + "/persistent-checkpoints/" + id
	intentPath, stoppedPath := base+teardownStopIntent, base+teardownStopped
	if s.files[intentPath] == nil && s.files[stoppedPath] == nil {
		return nil, nil
	}
	read := func(name, kind string, v any) bool {
		if s.consume(name, kind, owner.OwnerOperationID, v) != nil {
			return false
		}
		raw, e := json.Marshal(v)
		return e == nil && bytes.Equal(s.files[name].raw, raw)
	}
	var intent checkpointStopIntent
	var st PersistentStatus
	r, found := resumed[id]
	exit, gone := exited[id]
	if !found || !gone || !read(intentPath, "intent", &intent) || !read(stoppedPath, "result", &st) ||
		intent.Version != 1 || intent.Runtime != r.Runtime || intent.StopOperationID == id || intent.StopOperationID == d.command.OperationID ||
		!checkpointStoppedMatches(st, r) || st.Shutdown.StopOperationID != intent.StopOperationID ||
		st.CommandSHA256 != d.command.StartCommandSHA256 || !st.StoppedAt.Equal(exit.ExitedAt) ||
		exit.ExitedAt.After(d.result.Deleted.DeletedAt) || exit.Runtime != r.Runtime {
		return nil, inventoryFailure("checkpoint stop does not bind deleted head")
	}
	// Same exit receipt as stopCheckpointAuthorizedLocked. The retired store
	// record and its collection must independently bind that exact exit.
	digest := snapshotHash(struct {
		Manifest string
		Runtime  checkpoint.RuntimeIdentity
		ExitedAt time.Time
	}{r.Command.ManifestSHA256, r.Runtime, exit.ExitedAt})
	if exit.ReceiptSHA256 != digest {
		return nil, inventoryFailure("checkpoint stop exit receipt")
	}
	s.edge("command_parent", intentPath, base+".resumed.json")
	s.edge("command_parent", stoppedPath, intentPath)
	s.edge("command_parent", stoppedPath, base+".resume-exited.json")
	s.edge("command_parent", d.completed, stoppedPath)
	return &st, nil
}
