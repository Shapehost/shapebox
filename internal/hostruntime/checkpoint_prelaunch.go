package hostruntime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

const CheckpointResumeRefusalClassification = "incompatible_preclaim"
const CheckpointIntegrityRefusalClassification = "execution_artifact_corrupt_preclaim"
const CheckpointPrelaunchMaxBytes = 64 << 10

// CheckpointResumeRefusalProbe requests diagnosis only. Absence of a claim at
// observation time cannot fence an already authorized concurrent Resume.
type CheckpointResumeRefusalProbe struct {
	Version     int           `json:"version"`
	ChallengeID string        `json:"challenge_id"`
	Resume      ResumeCommand `json:"resume"`
	IssuedAt    time.Time     `json:"issued_at"`
	ExpiresAt   time.Time     `json:"expires_at"`
}

func checkpointPrelaunchBounded(v any) bool {
	b, e := json.Marshal(v)
	return e == nil && len(b) <= CheckpointPrelaunchMaxBytes
}
func checkpointPrelaunchHash(domain string, v any) string {
	b, e := json.Marshal(v)
	if e != nil || len(b) > CheckpointPrelaunchMaxBytes {
		return ""
	}
	h := sha256.Sum256(append([]byte(domain+"\x00"), b...))
	return hex.EncodeToString(h[:])
}
func (q CheckpointResumeRefusalProbe) Valid() bool {
	return q.Version == 1 && operationPattern.MatchString(q.ChallengeID) && q.Resume.Valid() && digestPattern.MatchString(q.Resume.MachineCommandSHA256) && checkpointTime(q.IssuedAt) && checkpointTime(q.ExpiresAt) && !q.IssuedAt.Before(q.Resume.IssuedAt) && q.ExpiresAt.After(q.IssuedAt) && q.ExpiresAt.Sub(q.IssuedAt) <= 30*time.Second && checkpointPrelaunchBounded(q)
}
func (q CheckpointResumeRefusalProbe) ValidAt(now time.Time) bool {
	return q.Valid() && !now.Before(q.IssuedAt) && now.Before(q.ExpiresAt)
}
func (q CheckpointResumeRefusalProbe) SHA256() string {
	if !q.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-resume-refusal-probe/v1", q)
}

type CheckpointResumeRefusalResult struct {
	Integrity            *checkpoint.DiskRecoveryEvidence `json:"integrity,omitempty"`
	Version              int                              `json:"version"`
	Probe                CheckpointResumeRefusalProbe     `json:"probe"`
	RequestSHA256        string                           `json:"request_sha256"`
	CurrentCompatibility checkpoint.Compatibility         `json:"current_compatibility"`
	SourceExit           checkpoint.ExitProof             `json:"source_exit"`
	OwnershipRevision    int                              `json:"ownership_revision"`
	ObservedAt           time.Time                        `json:"observed_at"`
	Classification       string                           `json:"classification"`
}

func checkpointPrelaunchExitValid(e checkpoint.ExitProof, c ResumeCommand) bool {
	m := c.Manifest
	return checkpointRuntimeMatches(e.Runtime, m.Source.StartOperationID, m.Source.StartCommandSHA256, m.Compatibility.HostBootID) && digestPattern.MatchString(e.ReceiptSHA256) && checkpointTime(e.ExitedAt) && !e.ExitedAt.Before(m.CreatedAt)
}
func (r CheckpointResumeRefusalResult) ValidFor(q CheckpointResumeRefusalProbe) bool {
	current, expected := r.CurrentCompatibility, q.Resume.CurrentCompatibility
	classificationValid := false
	switch r.Classification {
	case CheckpointResumeRefusalClassification:
		classificationValid = r.Integrity == nil && current != expected
	case CheckpointIntegrityRefusalClassification:
		source := q.Resume.Manifest.Compatibility
		classificationValid = r.Integrity != nil && r.Integrity.ValidFor(q.Resume.Manifest) && current.HostID == source.HostID && current.HostBootID == source.HostBootID && current.Architecture == source.Architecture
	}
	return classificationValid && q.Valid() && r.Version == 1 && r.Probe.SHA256() == q.SHA256() && r.RequestSHA256 == q.SHA256() && current.Valid() && current.HostID == expected.HostID && current.HostBootID == expected.HostBootID && current.Architecture == expected.Architecture && r.OwnershipRevision == 1 && checkpointPrelaunchExitValid(r.SourceExit, q.Resume) && checkpointTime(r.ObservedAt) && q.ValidAt(r.ObservedAt) && !r.ObservedAt.Before(r.SourceExit.ExitedAt) && checkpointPrelaunchBounded(r)
}

// CheckpointAbortCommand is separate mutation authority. The historical refusal
// may have expired; the executor must freshly prove no claim and durably fence
// this exact attempt under the same lifecycle lock used by Resume.
type CheckpointAbortCommand struct {
	Version     int                           `json:"version"`
	OperationID string                        `json:"operation_id"`
	Resume      ResumeCommand                 `json:"resume"`
	Refusal     CheckpointResumeRefusalResult `json:"refusal"`
	IssuedAt    time.Time                     `json:"issued_at"`
}

func (c CheckpointAbortCommand) Valid() bool {
	s := c.Resume.Manifest.Source
	return c.Version == 1 && operationPattern.MatchString(c.OperationID) && c.OperationID != c.Resume.Identity.OperationID && c.OperationID != s.StartOperationID && c.OperationID != s.SuspendOperationID && c.OperationID != s.DiskOwnerOperationID && c.Resume.Valid() && c.Refusal.ValidFor(c.Refusal.Probe) && c.Refusal.Probe.Resume.SHA256() == c.Resume.SHA256() && checkpointTime(c.IssuedAt) && !c.IssuedAt.Before(c.Refusal.ObservedAt) && checkpointPrelaunchBounded(c)
}
func (c CheckpointAbortCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-abort-command/v1", c)
}
func (c CheckpointAbortCommand) FenceSHA256() string {
	if !c.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-abort-fence/v1", c)
}

type CheckpointAbortResult struct {
	Version           int                    `json:"version"`
	Command           CheckpointAbortCommand `json:"command"`
	FenceSHA256       string                 `json:"fence_sha256"`
	SourceExit        checkpoint.ExitProof   `json:"source_exit"`
	OwnershipRevision int                    `json:"ownership_revision"`
	CompletedAt       time.Time              `json:"completed_at"`
}

func (r CheckpointAbortResult) ValidFor(c CheckpointAbortCommand) bool {
	return c.Valid() && r.Version == 1 && r.Command.SHA256() == c.SHA256() && r.FenceSHA256 == c.FenceSHA256() && r.SourceExit == c.Refusal.SourceExit && r.OwnershipRevision == c.Refusal.OwnershipRevision && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(c.IssuedAt) && checkpointPrelaunchBounded(r)
}
