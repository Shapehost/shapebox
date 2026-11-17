package hostruntime

// OrdinaryResumeCleanupChainEntry commits to validated typed historical values.
// Collection is only the receipt present at admission; later cleanup progress
// never rewrites the chain commitment.
type OrdinaryResumeCleanupChainEntry struct {
	CheckpointID         string `json:"checkpoint_id"`
	ManifestSHA256       string `json:"manifest_sha256"`
	SuspendSHA256        string `json:"suspend_sha256"`
	ResumeSHA256         string `json:"resume_sha256"`
	AcceptedResumeSHA256 string `json:"accepted_resume_sha256,omitempty"`
	CollectSHA256        string `json:"collect_sha256,omitempty"`
}

func OrdinaryResumeCleanupChainEntryFor(s SuspendResult, r ResumeCommand, accepted *ResumeResult, collected *CheckpointCollectResult) (OrdinaryResumeCleanupChainEntry, error) {
	var e OrdinaryResumeCleanupChainEntry
	if !s.ValidFor(s.Command) || !r.Valid() || r.Version != 1 || r.RetryOwnership != nil || r.ManifestSHA256 != s.Manifest.SHA256() {
		return e, ErrInvalid
	}
	e = OrdinaryResumeCleanupChainEntry{CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256(), SuspendSHA256: ordinaryCleanupHash("agents-cloud/ordinary-cleanup-suspend/v1", s), ResumeSHA256: r.SHA256()}
	if accepted != nil {
		if !accepted.ValidFor(r) || accepted.Command.SHA256() != r.SHA256() {
			return OrdinaryResumeCleanupChainEntry{}, ErrInvalid
		}
		e.AcceptedResumeSHA256 = ordinaryCleanupHash("agents-cloud/ordinary-cleanup-accepted-resume/v1", *accepted)
	}
	if collected != nil {
		if accepted == nil || !collected.ValidFor(collected.Command) || collected.Command.Target.Manifest.SHA256() != s.Manifest.SHA256() || ordinaryCleanupHash("agents-cloud/ordinary-cleanup-suspend/v1", collected.Command.Target) != e.SuspendSHA256 || ordinaryCleanupHash("agents-cloud/ordinary-cleanup-accepted-resume/v1", collected.Command.Resume) != e.AcceptedResumeSHA256 {
			return OrdinaryResumeCleanupChainEntry{}, ErrInvalid
		}
		e.CollectSHA256 = ordinaryCleanupHash("agents-cloud/ordinary-cleanup-collect/v1", *collected)
	}
	if !e.Valid() {
		return OrdinaryResumeCleanupChainEntry{}, ErrInvalid
	}
	return e, nil
}
func (e OrdinaryResumeCleanupChainEntry) Valid() bool {
	return operationPattern.MatchString(e.CheckpointID) && digestPattern.MatchString(e.ManifestSHA256) && digestPattern.MatchString(e.SuspendSHA256) && digestPattern.MatchString(e.ResumeSHA256) && (e.AcceptedResumeSHA256 == "" || digestPattern.MatchString(e.AcceptedResumeSHA256)) && (e.CollectSHA256 == "" || (e.AcceptedResumeSHA256 != "" && digestPattern.MatchString(e.CollectSHA256)))
}
func OrdinaryResumeCleanupChainSHA256(entries []OrdinaryResumeCleanupChainEntry) string {
	if len(entries) < 1 || len(entries) > 1024 {
		return ""
	}
	for i, e := range entries {
		if !e.Valid() || (i > 0 && entries[i-1].CheckpointID >= e.CheckpointID) {
			return ""
		}
	}
	return ordinaryCleanupHash("agents-cloud/ordinary-cleanup-source-chain/v1", entries)
}
