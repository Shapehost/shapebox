package hostruntime

import (
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// Serialize only the selected identities. The control plane independently
// reconstructs both commands from the retained pending operation.
type cleanupRequestPins struct {
	CheckpointID      string `json:"checkpoint_id"`
	CommandSHA256     string `json:"command_sha256"`
	Challenge         string `json:"challenge"`
	PreviousChallenge string `json:"previous_challenge,omitempty"`
}

func cleanupPins(t CleanupDamageTarget, challenge, previous string) cleanupRequestPins {
	return cleanupRequestPins{t.Suspended.Manifest.CheckpointID, t.Cleanup.SHA256(), challenge, previous}
}

func cleanupGrantRequest(t CleanupDamageTarget, challenge, first, previous string) ([]byte, error) {
	if !t.Valid() || !operationPattern.MatchString(challenge) || !operationPattern.MatchString(first) {
		return nil, ErrInvalid
	}
	if previous == "" {
		if first != challenge {
			return nil, ErrInvalid
		}
		first = ""
	} else if !operationPattern.MatchString(previous) || challenge == first || challenge == previous {
		return nil, ErrInvalid
	}
	return json.Marshal(struct {
		cleanupRequestPins
		FirstChallenge string `json:"first_challenge,omitempty"`
	}{cleanupPins(t, challenge, previous), first})
}

// DiagnosisBytes validates the same observation on both sides of the
// exchange. It confers no authority to read or mutate the workspace.
func (q CleanupInspection) DiagnosisBytes(d checkpoint.DamageDiagnosis) ([]byte, error) {
	_, offset := d.ObservedAt.Zone()
	m := q.Target.Suspended.Manifest
	if offset != 0 || q.SHA256() == "" || !d.Valid() || d.Class == checkpoint.DamageIntact || d.Trigger != checkpoint.DamageTriggerCleanup ||
		d.CheckpointID != m.CheckpointID || d.ManifestSHA256 != m.SHA256() || d.ObservedAt.Before(q.IssuedAt) || !d.ObservedAt.Before(q.ExpiresAt) ||
		(!checkpoint.DamageJournalHold(d) && !checkpoint.CleanupDamageSourceExitMatches(d, m, q.Target.Suspended.SourceExit)) {
		return nil, ErrInvalid
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	if _, err = checkpoint.DecodeDamageDiagnosis(raw); err != nil {
		return nil, ErrInvalid
	}
	return raw, nil
}

func cleanupReportMessage(q CleanupInspection, d checkpoint.DamageDiagnosis) ([]byte, error) {
	raw, err := q.DiagnosisBytes(d)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		cleanupRequestPins
		InspectionSHA256 string          `json:"inspection_sha256"`
		IssuedAt         time.Time       `json:"issued_at"`
		ExpiresAt        time.Time       `json:"expires_at"`
		Diagnosis        json.RawMessage `json:"diagnosis"`
	}{cleanupPins(q.Target, q.Challenge, q.PreviousChallenge), q.SHA256(), q.IssuedAt, q.ExpiresAt, raw})
}
