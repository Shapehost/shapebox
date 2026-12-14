//go:build linux

package hostruntime

import (
	"encoding/json"
	"sort"
	"strings"
)

// rebootInventoryTransitionPhases are the transition records the executors
// write into the persistent-checkpoints family.
var rebootInventoryTransitionPhases = []string{
	".transition-ambiguous-disposed.json", ".transition-ambiguous-intent.json", ".transition-ambiguous.json",
	".transition-disposed.json", ".transition-execution.json", ".transition-predecessor-disposed.json",
	".transition-resume-intent.json", ".transition-resumed.json", ".transition-terminal-intent.json", ".transition-terminal.json",
}

func inventoryTransitionFamily(name string) bool {
	return strings.HasPrefix(name, "checkpoint-transition-")
}

func inventoryTransitionPhase(leaf string) bool {
	for _, suffix := range rebootInventoryTransitionPhases {
		if id := strings.TrimSuffix(leaf, suffix); id != leaf && operationPattern.MatchString(id) {
			return true
		}
	}
	return false
}

// inventoryTransitionMetadata reports the checkpoint store's version 3
// transition ownership and transition collection metadata. Only transition
// claims and collections use schema version 3 under these exact names.
func inventoryTransitionMetadata(leaf string, raw []byte) bool {
	for _, suffix := range []string{".ownership.json", ".collection-intent.json", ".collected.json"} {
		if id := strings.TrimSuffix(leaf, suffix); id != leaf && operationPattern.MatchString(id) {
			var header struct {
				Version int `json:"version"`
			}
			return json.Unmarshal(raw, &header) == nil && header.Version == 3
		}
	}
	return false
}

// refuseTransitionHistory names the first (lexicographic) transition record of
// any owner. It runs before any owner record is bound, so the typed reason
// does not depend on which unrelated validator would have failed first.
func (s *recoveryInventorySnapshot) refuseTransitionHistory() error {
	names := make([]string, 0, len(s.files))
	for name := range s.files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		parts := strings.Split(name, "/")
		if len(parts) != 4 || parts[0] != "fleet" {
			continue
		}
		if (parts[2] == "persistent-checkpoints" && inventoryTransitionPhase(parts[3])) || (parts[2] == "checkpoint-artifacts" && inventoryTransitionMetadata(parts[3], s.files[name].raw)) {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalTransitionHistory, Path: name}
		}
	}
	return nil
}

// A relinquished source may have no export hold left. Even then its owner
// cannot be reboot-retired. Check after the existing version 3 transition
// gate and report the lexicographically first affected checkpoint.
func (s *recoveryInventorySnapshot) refuseRelinquishedHistory() error {
	var first string
	for name, file := range s.files {
		if !strings.HasSuffix(name, ".ownership.json") || first != "" && name >= first {
			continue
		}
		parts := strings.Split(name, "/")
		if len(parts) != 4 || parts[0] != "fleet" || !operationPattern.MatchString(parts[1]) ||
			parts[2] != "checkpoint-artifacts" || !inventoryPhaseID(parts[3], ".ownership.json") {
			continue
		}
		var header struct {
			Phase string `json:"phase"`
		}
		if json.Unmarshal(file.raw, &header) == nil && header.Phase == "relinquished" {
			first = name
		}
	}
	if first != "" {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointExportHistory, Path: first}
	}
	return nil
}
