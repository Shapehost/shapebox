package hostruntime

import "time"

// TransitionResumePreparationRequest authorizes expensive verification only.
// It carries no permission to claim the checkpoint or start a process.
type TransitionResumePreparationRequest struct {
	Version   int                     `json:"version"`
	Command   TransitionResumeCommand `json:"command"`
	IssuedAt  time.Time               `json:"issued_at"`
	ExpiresAt time.Time               `json:"expires_at"`
}

func (q TransitionResumePreparationRequest) Valid() bool {
	return q.Version == 1 && q.Command.Valid() && digestPattern.MatchString(q.Command.MachineCommandSHA256) && checkpointTime(q.IssuedAt) && checkpointTime(q.ExpiresAt) && !q.IssuedAt.Before(q.Command.IssuedAt) && q.ExpiresAt.After(q.IssuedAt) && q.ExpiresAt.Sub(q.IssuedAt) <= 10*time.Minute && checkpointPrelaunchBounded(q)
}
func (q TransitionResumePreparationRequest) ValidAt(now time.Time) bool {
	return q.Valid() && !now.Before(q.IssuedAt) && now.Before(q.ExpiresAt)
}
func (q TransitionResumePreparationRequest) SHA256() string {
	if !q.Valid() {
		return ""
	}
	return q.digest()
}

// digest is SHA256 for an already validated request.
func (q TransitionResumePreparationRequest) digest() string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-resume-preparation-request/v1", q)
}

// The session retains lifecycle locks and verified artifact descriptors. Hashes
// here are attestations of that live helper session, not reusable launch tokens.
type TransitionResumePreparation struct {
	Version                int       `json:"version"`
	CommandSHA256          string    `json:"command_sha256"`
	RequestSHA256          string    `json:"request_sha256"`
	SessionID              string    `json:"session_id"`
	SourceProvenanceSHA256 string    `json:"source_provenance_sha256"`
	TargetProvenanceSHA256 string    `json:"target_provenance_sha256"`
	CurrentRootSHA256      string    `json:"current_root_sha256"`
	CurrentLaneSHA256      string    `json:"current_lane_sha256"`
	PayloadInventorySHA256 string    `json:"payload_inventory_sha256"`
	PreparedAt             time.Time `json:"prepared_at"`
	ExpiresAt              time.Time `json:"expires_at"`
}

func (p TransitionResumePreparation) ValidFor(q TransitionResumePreparationRequest) bool {
	e := q.Command.Evidence
	// q.Valid() covers q.Command, so the digests below need no re-validation.
	return q.Valid() && p.Version == 1 && p.CommandSHA256 == q.Command.digest() && p.RequestSHA256 == q.digest() && operationPattern.MatchString(p.SessionID) && p.SourceProvenanceSHA256 == e.Source.ProvenanceSHA256 && p.TargetProvenanceSHA256 == e.Target.ProvenanceSHA256 && p.CurrentRootSHA256 == e.Target.Root.hash() && p.CurrentLaneSHA256 == e.Target.Qualification.hash() && digestPattern.MatchString(p.PayloadInventorySHA256) && checkpointTime(p.PreparedAt) && checkpointTime(p.ExpiresAt) && !p.PreparedAt.Before(q.IssuedAt) && p.PreparedAt.Before(q.ExpiresAt) && p.ExpiresAt.Equal(q.ExpiresAt) && checkpointPrelaunchBounded(p)
}
func (p TransitionResumePreparation) SHA256() string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-resume-preparation/v1", p)
}

type TransitionResumeExecution struct {
	Version     int                                `json:"version"`
	Request     TransitionResumePreparationRequest `json:"request"`
	Preparation TransitionResumePreparation        `json:"preparation"`
}

func (e TransitionResumeExecution) Valid() bool {
	return e.Version == 1 && e.Preparation.ValidFor(e.Request) && checkpointPrelaunchBounded(e)
}
func (e TransitionResumeExecution) ValidAt(now time.Time) bool {
	return e.Valid() && !now.Before(e.Preparation.PreparedAt) && now.Before(e.Preparation.ExpiresAt)
}
func (e TransitionResumeExecution) SHA256() string {
	if !e.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-resume-execution/v1", e)
}
