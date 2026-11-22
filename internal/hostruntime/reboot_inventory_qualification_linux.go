//go:build linux

package hostruntime

import (
	"path"
	"strings"
)

// validateQualification reads only the held inventory snapshot. In particular it
// never invokes laneWorkspace, scanJournal, generation observation, or fencing.
// A terminal failed smoke is evidence of cleanup, not evidence of readiness.
func (s *recoveryInventorySnapshot) validateQualification(q RecoveryInventoryRequest, graph *RecoveryGraph) error {
	if _, ok := s.dirs["qualification"]; !ok {
		return nil
	}
	for _, name := range qualificationDirectoryNames {
		directory, ok := s.dirs[name]
		if !ok || !directory.valid() || directory.Mode != 0700 {
			return inventoryFailure("qualification directory")
		}
		graph.QualificationDirectories = append(graph.QualificationDirectories, directory)
	}
	for name := range s.dirs {
		if strings.HasPrefix(name, "qualification/") && name != "qualification/operations" && name != "qualification/runs" {
			return inventoryFailure("qualification active or unknown directory")
		}
	}
	lane := qualificationLaneProfile(q.FleetProfile)
	expected := q.OldGeneration
	if !q.qualifiedLane() {
		expected.ProfileSHA256 = profileHash(lane)
		expected.WorkspaceDevice = graph.QualificationDirectories[0].Identity.Device
		expected.WorkspaceInode = graph.QualificationDirectories[0].Identity.Inode
	} else if !qualifiedLaneBinding(q.FleetProfile, expected, graph.QualificationDirectories[0]) {
		return inventoryFailure("qualified lane identity")
	}
	count := 0
	ids := map[string]bool{}
	for name, file := range s.files {
		if !strings.HasPrefix(name, "qualification/") {
			continue
		}
		count++
		if count > 2048 || file.node.Size > 65536 || !qualificationRecordPath(name) {
			return inventoryFailure("qualification record boundary")
		}
		id := strings.TrimSuffix(strings.TrimSuffix(path.Base(name), ".intent.json"), ".receipt.json")
		ids[id] = true
	}
	// Production operations directories have at least one durable record. Empty
	// operations is an ambiguous interrupted first publication, not a clean lane.
	if count == 0 {
		return inventoryFailure("qualification empty operations")
	}
	s.qualificationReceipts = map[string]Receipt{}
	s.qualificationRetiring = map[string]bool{}
	for id := range ids {
		var in intent
		var receipt Receipt
		prefix := "qualification/operations/" + id
		// A lone receipt is a history prune's committed midpoint: the prune
		// removes the intent first and the receipt last. The receipt carries
		// every field the intent does, so the same bindings hold.
		retiring := s.files[prefix+".intent.json"] == nil && s.files[prefix+".receipt.json"] != nil
		if !retiring {
			if e := s.consume(prefix+".intent.json", "qualification", "", &in); e != nil {
				return e
			}
		}
		if e := s.consume(prefix+".receipt.json", "qualification", "", &receipt); e != nil {
			return e
		}
		if retiring {
			in = intent{GenerationSHA256: receipt.GenerationSHA256, OperationID: receipt.OperationID, ProfileSHA256: receipt.ProfileSHA256, StartedAt: receipt.StartedAt}
		}
		if in.OperationID != id || in.ProfileSHA256 != expected.ProfileSHA256 || in.GenerationSHA256 != expected.hash() || in.StartedAt.IsZero() ||
			receipt.Version != 2 || receipt.OperationID != id || receipt.Scope != "linux_smoke_only" || receipt.Ready || !receipt.Evidence.CleanupVerified ||
			receipt.ProfileSHA256 != in.ProfileSHA256 || receipt.GenerationSHA256 != in.GenerationSHA256 || !receipt.StartedAt.Equal(in.StartedAt) || !receipt.CompletedAt.After(receipt.StartedAt) ||
			receipt.HostGeneration == nil || !receipt.HostGeneration.valid() || receipt.HostGeneration.hash() != expected.hash() ||
			(receipt.Success && receipt.ErrorCode != "") || (!receipt.Success && receipt.ErrorCode != "smoke_failed") {
			return inventoryFailure("qualification terminal binding")
		}
		s.qualificationReceipts[id] = receipt
		if retiring {
			s.qualificationRetiring[id] = true
			continue
		}
		s.edge("command_parent", prefix+".receipt.json", prefix+".intent.json")
	}
	return nil
}
