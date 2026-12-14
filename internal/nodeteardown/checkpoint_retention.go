package nodeteardown

import (
	"bytes"
	"encoding/json"
	"regexp"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// operationName is the shape of an owner or operation directory name.
var operationName = regexp.MustCompile(`^[a-f0-9]{32}$`)

// Match terminal records to a separately verified collected history. Only a
// plain warm chain ending in an exited resume qualifies. This local evidence
// permits retention, never removal or control-plane reservation release.
func retainedWarmCheckpoint(node, owner string, intent, completion, binding []byte, h hostruntime.CheckpointDrainHistory, limits hostruntime.FleetLimits, route func(string) []byte) bool {
	var result hostruntime.CheckpointCleanupResult
	if json.Unmarshal(completion, &result) != nil || !result.ValidFor(result.Command) {
		return false
	}
	c := result.Command
	if c.Version != 1 || c.Abort != nil || c.NodeID != node || c.DiskOwnerOperationID != owner || c.StartOperationID == owner ||
		h.DiskOwnerOperationID != owner || h.ProfileSHA256 != c.ProfileSHA256 || len(h.Unlaunched) != 0 || len(h.RecoveredLaunched) != 0 ||
		len(h.Operations) != len(c.Checkpoints)+1 || len(h.CheckpointResumed) != len(c.Checkpoints) || h.CheckpointResumed[owner] {
		return false
	}
	canonical, err := json.Marshal(result)
	if err != nil || !bytes.Equal(completion, canonical) {
		return false
	}
	command, err := json.Marshal(c)
	if err != nil || !bytes.Equal(intent, command) {
		return false
	}
	head, ok := h.Operations[c.StartOperationID]
	if !ok || head.CommandSHA256 != c.StartCommandSHA256 {
		return false
	}

	// A warm alias preserves the original fleet route except for operation
	// and command. Imported, networked or retired routes need other evidence.
	var r hostruntime.RecoveryFleetRoute
	if json.Unmarshal(route(owner), &r) != nil || r.Version != 1 || r.Owner != owner || r.OperationID != owner ||
		r.RestoreManifestSHA256 != "" || r.NetworkMode != "isolated_no_nic" || !hexDigest.MatchString(r.ProfileSHA256) ||
		!limits.Valid() || r.RuntimeUID < limits.UIDBase || r.RuntimeUID >= limits.UIDBase+1024 || r.RuntimeGID != limits.GIDBase+(r.RuntimeUID-limits.UIDBase) ||
		r.RuntimeProfile == nil || !r.RuntimeProfile.Valid() || r.RuntimeProfile.SHA256() != r.RuntimeProfileSHA256 {
		return false
	}
	base, err := json.Marshal(struct {
		Version       int    `json:"version"`
		ProfileSHA256 string `json:"profile_sha256"`
	}{1, r.ProfileSHA256})
	if err != nil || !bytes.Equal(binding, base) {
		return false
	}
	for id, op := range h.Operations {
		if !operationName.MatchString(id) || id == c.OperationID || id != owner && !h.CheckpointResumed[id] || op.ProfileSHA256 != c.ProfileSHA256 ||
			!hexDigest.MatchString(op.CommandSHA256) || op.StartedAt.IsZero() || op.ExitedAt.Before(op.StartedAt) || op.ExitedAt.After(result.Deleted.DeletedAt) {
			return false
		}
		r.OperationID, r.CommandSHA256 = id, op.CommandSHA256
		encoded, err := json.Marshal(r)
		if err != nil || !bytes.Equal(route(id), encoded) {
			return false
		}
	}
	return true
}
