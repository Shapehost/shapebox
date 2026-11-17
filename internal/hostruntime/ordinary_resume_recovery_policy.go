package hostruntime

import "path/filepath"

// Root configuration selects an audited writer and one recovery executor. The
// provenance digest must resolve to signed protected source qualification; this
// policy does not itself prove source execution or process absence.
type OrdinaryResumeRecoveryPolicy struct {
	Version                    int    `json:"version"`
	Contract                   string `json:"contract"`
	HistoricalHelperPath       string `json:"historical_helper_path"`
	HistoricalHelperSHA256     string `json:"historical_helper_sha256"`
	HistoricalProvenanceSHA256 string `json:"historical_provenance_sha256"`
	RecoveryHelperSHA256       string `json:"recovery_helper_sha256"`
}

func (p OrdinaryResumeRecoveryPolicy) Valid() bool {
	return p.Version == 1 && p.Contract == "ordinary-launched-resume-owner-loss-v1" && filepath.IsAbs(p.HistoricalHelperPath) && filepath.Clean(p.HistoricalHelperPath) == p.HistoricalHelperPath && digestPattern.MatchString(p.HistoricalHelperSHA256) && digestPattern.MatchString(p.HistoricalProvenanceSHA256) && digestPattern.MatchString(p.RecoveryHelperSHA256)
}
func (p OrdinaryResumeRecoveryPolicy) Matches(c OrdinaryResumeRecoveryCommand) bool {
	return p.Valid() && c.Valid() && p.HistoricalHelperSHA256 == c.HistoricalHelperSHA256 && p.HistoricalProvenanceSHA256 == c.HistoricalProvenanceSHA256 && p.RecoveryHelperSHA256 == c.RecoveryHelperSHA256
}
func (f *PersistentFleet) ConfigureOrdinaryResumeRecoveryPolicy(p OrdinaryResumeRecoveryPolicy) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !p.Valid() || f.closed || f.ordinaryRecoveryPolicy != nil {
		return ErrInvalid
	}
	f.ordinaryRecoveryPolicy = &p
	return nil
}
