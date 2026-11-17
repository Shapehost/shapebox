package hostruntime

import "path/filepath"

// This is trusted administrator configuration, never a tenant-provided profile.
// ProvenanceSHA binds a scoped administrative attestation of historical execution
// evidence; the binary digest alone does not prove which inode was executed.
// Version 2 instead resolves the command provenance digest to a signed protected
// current capture. It requires an empty configured historical attestation and
// proves the executing binary inode, source generation and exact writer intent.
type CheckpointResumeRetirementPolicy struct {
	Version                    int    `json:"version"`
	HistoricalHelperSHA256     string `json:"historical_helper_sha256"`
	HistoricalProvenanceSHA256 string `json:"historical_provenance_sha256"`
	HistoricalHelperPath       string `json:"historical_helper_path"`
	Contract                   string `json:"contract"`
}

func (p CheckpointResumeRetirementPolicy) Valid() bool {
	if !digestPattern.MatchString(p.HistoricalHelperSHA256) || !filepath.IsAbs(p.HistoricalHelperPath) || filepath.Clean(p.HistoricalHelperPath) != p.HistoricalHelperPath {
		return false
	}
	if p.Version == 2 {
		return p.Contract == "current-qualified-helper-before-start-v1" && p.HistoricalProvenanceSHA256 == ""
	}
	return p.Version == 1 && digestPattern.MatchString(p.HistoricalProvenanceSHA256) && p.Contract == "prepare-ownership-before-start-v1"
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
