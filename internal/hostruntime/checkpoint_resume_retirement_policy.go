package hostruntime

import "path/filepath"

// This is trusted administrator configuration, never a tenant-provided profile.
// ProvenanceSHA binds a scoped administrative attestation of historical execution
// evidence; the binary digest alone does not prove which inode was executed.
type CheckpointResumeRetirementPolicy struct {
	Version                    int    `json:"version"`
	HistoricalHelperSHA256     string `json:"historical_helper_sha256"`
	HistoricalProvenanceSHA256 string `json:"historical_provenance_sha256"`
	HistoricalHelperPath       string `json:"historical_helper_path"`
	Contract                   string `json:"contract"`
}

func (p CheckpointResumeRetirementPolicy) Valid() bool {
	return p.Version == 1 && digestPattern.MatchString(p.HistoricalHelperSHA256) && digestPattern.MatchString(p.HistoricalProvenanceSHA256) && filepath.IsAbs(p.HistoricalHelperPath) && filepath.Clean(p.HistoricalHelperPath) == p.HistoricalHelperPath && p.Contract == "prepare-ownership-before-start-v1"
}
func (f *PersistentFleet) ConfigureCheckpointResumeRetirementPolicy(p CheckpointResumeRetirementPolicy) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !p.Valid() || f.closed || f.resumeRetirementPolicy != nil {
		return ErrInvalid
	}
	f.resumeRetirementPolicy = &p
	return nil
}
