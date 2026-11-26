//go:build linux

package hostruntime

import (
	"strings"
)

// execRetirementFamily is the owner's guest exec retention fence
// (guest_exec_retirement.go). Its only writer, writeExecRetirementWithSync,
// keeps one committed file, state.json, and one transient successor,
// state.pending.json, which it renames over state.json.
const execRetirementFamily = "exec-retirement"

// inspectExecRetirement accepts the exec retention fence only as the closed
// state RetireExec leaves after a completed batch: a committed state.json
// whose command carries its receipt. That state is terminal for its batch:
// every entry of the command was removed from guest-exec before the receipt
// was written, and the next batch can start only from it. The inventory
// checks, from the captured bytes only:
//
//   - the directory is the writer's root-owned 0700 directory and holds only
//     state.json, as a root-owned 0600 record;
//   - the state is a valid execRetirementState (version 1, a valid command
//     and a receipt valid for that command), exactly as readExecRetirement
//     validates it;
//   - the command names this owner, the registering node and the old
//     generation (a single-generation registration binds exactly one);
//   - no record of a retired entry remains in guest-exec.
//
// An unfinished batch (a committed command without its receipt, a pending
// successor, or an empty directory) refuses with
// RecoveryRefusalUnfinishedExecRetirement: only a live RetireExec replay on
// the old boot finishes it. The fence is never removed or reinterpreted: the
// graph records it as observed, and RejectThroughUnix keeps refusing every
// windowed exec at or below it.
func (s *recoveryInventorySnapshot) inspectExecRetirement(q RecoveryInventoryRequest, owner RecoveryOwnerProfile) error {
	base := "fleet/" + owner.OwnerOperationID + "/" + execRetirementFamily
	directory, exists := s.dirs[base]
	if !exists {
		return nil
	}
	if directory.UID != 0 || directory.Mode != 0700 {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalExecRetirementRecord, Path: base}
	}
	state := base + "/state.json"
	for name := range s.files {
		if !strings.HasPrefix(name, base+"/") || name == state {
			continue
		}
		if name == base+"/state.pending.json" {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnfinishedExecRetirement, Path: name}
		}
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalExecRetirementRecord, Path: name}
	}
	for name := range s.dirs {
		if strings.HasPrefix(name, base+"/") {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalExecRetirementRecord, Path: name}
		}
	}
	if s.files[state] == nil {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnfinishedExecRetirement, Path: base}
	}
	var value execRetirementState
	if s.consume(state, "result", owner.OwnerOperationID, &value) != nil || !value.valid() {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalExecRetirementRecord, Path: state}
	}
	if value.Receipt == nil {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnfinishedExecRetirement, Path: state}
	}
	c := value.Command
	if c.OwnerOperationID != owner.OwnerOperationID || c.NodeID != q.NodeID || c.NodeGenerationSHA256 != q.OldGeneration.hash() {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalExecRetirementBinding, Path: state}
	}
	exec := "fleet/" + owner.OwnerOperationID + "/guest-exec/"
	for _, entry := range c.Entries {
		for _, kind := range []string{"intent", "result", "expired", "terminal"} {
			if s.files[exec+entry.ExecID+"."+kind+".json"] != nil {
				return &RecoveryInventoryRefusal{Reason: RecoveryRefusalExecRetirementBinding, Path: exec + entry.ExecID + "." + kind + ".json"}
			}
		}
	}
	s.edge("command_parent", state, s.routePath(owner.OwnerOperationID))
	return nil
}
