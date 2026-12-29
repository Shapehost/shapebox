package hostruntime

import "encoding/json"

// FitsDamageJournal applies to new work only. Retain the original command
// identity and continue to recognize historical receipts. Allow for the
// compatibility copy in the result (only fixed-width fingerprints change)
// and reserve 8 KiB for the status, runtime identity and JSON envelope.
// The claim uses a smaller route envelope. Both writes still check their
// exact sizes, including any unexpected evidence fields.
func (c CheckpointDamageRecoveryCommand) FitsDamageJournal() bool {
	if !c.Valid() {
		return false
	}
	command, err := json.Marshal(c)
	if err != nil {
		return false
	}
	compatibility, err := json.Marshal(c.Candidate.Fence.Command.Resume().Manifest.Compatibility)
	return err == nil && damageJournalRoom(len(command), len(compatibility))
}

func damageJournalRoom(command, compatibility int) bool {
	const available = CheckpointPrelaunchMaxBytes - (8 << 10)
	return command > 0 && compatibility > 0 && command <= available-compatibility
}
