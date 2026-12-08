package nodeclient

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

const ordinaryCleanupWireLimit = 1 << 20

func checkpointStateWireLimit(phase string) int {
	if phase == "ordinary-resume-cleanup" {
		return ordinaryCleanupWireLimit
	}
	return checkpointWireLimit
}

// Reserve the complete terminal journal before the helper can delete anything.
// Previous preparations share one immutable command instead of repeating it.
func (c *Client) ordinaryCleanupJournalCapacity(s checkpointState, e hostruntime.OrdinaryResumeCleanupExecution) error {
	copy := *s.OrdinaryResumeCleanup
	s.OrdinaryResumeCleanup = &copy
	s.Intent = true
	s.Completed = true
	copy.ExecutionIntent = true
	copy.Result = &hostruntime.OrdinaryResumeCleanupResult{Version: 1, Command: e.Command, Preparation: e.Preparation, ExecutionSHA256: e.SHA256(), PlanSHA256: e.Preparation.PlanSHA256, ChainSHA256: e.Command.ChainSHA256, CheckpointArtifactsRemoved: true, SourceCopiesRemoved: true, OriginalOwnerRemoved: true, Removed: e.Preparation.Amounts, CompletedAt: time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)}
	body, err := json.Marshal(s)
	if err != nil || len(body) > ordinaryCleanupWireLimit {
		return errors.New("cleanup terminal journal exceeds bound before execution")
	}
	records, err := c.readCheckpointInventoryMode(false, false)
	if err != nil {
		return err
	}
	total := len(body)
	for _, r := range records {
		if r.key() == s.key() || r.Phase == "cleanup" {
			continue
		}
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		total += len(b)
	}
	if total > 8<<20 {
		return errors.New("cleanup terminal exceeds aggregate journal bound before execution")
	}
	return nil
}
