package upgradegrant

import (
	"slices"
	"time"
)

// RollbackReceipt records the generation observed after restoring the
// source services. ToManifestSHA256 still identifies the staged release.
// ToGenerationSHA256 identifies the restored source generation.
type RollbackReceipt struct {
	UnverifiedReceipt
	RestoredCgroupInode uint64    `json:"restored_cgroup_inode"`
	VerifiedAt          time.Time `json:"verified_at"`
}

// Valid checks the form of a successful rollback. The caller must bind
// the inode to the source generation and independently verify the files,
// journal, authority and service health.
func (r RollbackReceipt) Valid() bool {
	n := len(r.Stages)
	return (n == 7 || n == 9) && r.matchesRollbackForm()
}

// MatchesSwappedHistory checks only the form of a historical receipt through
// swapped followed by rollback_intent. Verify the journal links separately.
// This cannot establish startup. Publication and retirement require Valid.
func (r RollbackReceipt) MatchesSwappedHistory() bool {
	return len(r.Stages) == 8 && r.matchesRollbackForm()
}

func (r RollbackReceipt) matchesRollbackForm() bool {
	n := len(r.Stages)
	at := r.VerifiedAt
	stages := CompletedStages()
	return r.Outcome == "rolled_back" && n >= 7 && n <= 9 &&
		r.Stages[n-1] == "rollback_intent" && slices.Equal(r.Stages[:n-1], stages[:n-1]) &&
		r.Evidence.validEvidence(r.Binding, r.LastStageSHA256, n) &&
		r.RestoredCgroupInode != 0 && !at.IsZero() && at.Location() == time.UTC &&
		at.Year() >= 1 && at.Year() <= 9999 && !at.Before(r.Evidence.StageTimes[n-1])
}
