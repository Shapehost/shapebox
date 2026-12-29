package machines

import "github.com/shapehost/shapebox/internal/hostruntime"

// The outer shape is a preimage only. It must not be accepted by generic
// start, resume or abort-based cold recovery. The signed digest belongs
// to Recovery and binds the entire preimage through MachineCommandSHA256.
type damageRecoveryEnvelope struct {
	Machine  Command                                     `json:"machine"`
	Recovery hostruntime.CheckpointDamageRecoveryCommand `json:"recovery"`
}

func damageRecoveryFor(old Command, c hostruntime.CheckpointDamageCandidate) (damageRecoveryEnvelope, error) {
	var zero damageRecoveryEnvelope
	if old.Version != 5 || !old.Valid() || old.ColdOrigin != nil || !c.Valid() || !sameCheckpointJSON(old.CheckpointResume, c.Fence.Command.Resume()) {
		return zero, ErrConflict
	}
	next := old
	next.Version, next.Action = 8, "machine.checkpoint.damage-recover"
	next.CheckpointResume = nil
	next.PreviousOperationID, next.PreviousCommandSHA256 = old.OperationID, old.SHA256()
	next.OperationID, next.DiskOwnerOperationID = c.Identity.OperationID, c.Identity.OperationID
	next.AssignmentID, next.Epoch = c.Identity.AssignmentID, c.Identity.AssignmentEpoch
	next.Generation, next.NodeGeneration = c.Identity.MachineGeneration, c.Identity.NodeGenerationSHA256
	recovery := hostruntime.CheckpointDamageRecoveryCommand{Version: 1, MachineCommandSHA256: next.MachineCommandPreimageSHA256(), Candidate: c}
	if next.Valid() || !recovery.Valid() {
		return zero, ErrConflict
	}
	return damageRecoveryEnvelope{Machine: next, Recovery: recovery}, nil
}

// Reconstruct the expected successor from the stored resume and compare
// the complete outer command, including fields omitted by the preimage
// helper. Rehashing a changed template or injecting a nested command must
// not produce an acceptable envelope.
func (e damageRecoveryEnvelope) validFor(old Command) bool {
	want, err := damageRecoveryFor(old, e.Recovery.Candidate)
	return err == nil && e.Recovery.Valid() && e.Recovery.MachineCommandSHA256 == want.Recovery.MachineCommandSHA256 &&
		e.Machine.canonicalSHA256() == want.Recovery.MachineCommandSHA256
}
