package hostruntime

import (
	"bytes"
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
	return json.Marshal(cleanupReportWire{cleanupPins(q.Target, q.Challenge, q.PreviousChallenge), q.SHA256(), q.IssuedAt, q.ExpiresAt, raw})
}

type cleanupReportWire struct {
	cleanupRequestPins
	InspectionSHA256 string          `json:"inspection_sha256"`
	IssuedAt         time.Time       `json:"issued_at"`
	ExpiresAt        time.Time       `json:"expires_at"`
	Diagnosis        json.RawMessage `json:"diagnosis"`
}

// A report is historical evidence. Reconstruct the original inspection
// without interpreting its time window as permission for another read.
func decodeCleanupReport(raw []byte, target CleanupDamageTarget, challenge string) (cleanupSample, error) {
	var zero cleanupSample
	var msg cleanupReportWire
	if len(raw) > checkpoint.MaxDamageDiagnosisBytes+1024 || json.Unmarshal(raw, &msg) != nil || msg.Challenge != challenge {
		return zero, ErrInvalid
	}
	q := CleanupInspection{target, challenge, msg.IssuedAt, msg.ExpiresAt, msg.PreviousChallenge}
	d, err := checkpoint.DecodeDamageDiagnosis(msg.Diagnosis)
	if err != nil {
		return zero, ErrInvalid
	}
	canonical, err := cleanupReportMessage(q, d)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, ErrInvalid
	}
	return cleanupSample{q, d.Class == checkpoint.DamageD5, d.ObservedAt}, nil
}

const cleanupReportLimit = 64

// Walk from the immutable marker, independently of directory order.
// Reject forks, gaps, cycles and disconnected records.
func cleanupReportTip(first string, next map[string]string) (string, error) {
	if len(next) == 0 {
		return "", nil
	}
	if len(next) > cleanupReportLimit || next[""] != first || !operationPattern.MatchString(first) {
		return "", ErrRecoveryRequired
	}
	var tip string
	for range len(next) {
		tip = next[tip]
		if !operationPattern.MatchString(tip) {
			return "", ErrRecoveryRequired
		}
	}
	if _, more := next[tip]; more {
		return "", ErrRecoveryRequired
	}
	return tip, nil
}

type cleanupSample struct {
	CleanupInspection
	retryable bool
	observed  time.Time
}

func (prior cleanupSample) allows(issued time.Time) bool {
	return prior.retryable && issued.Sub(prior.observed) >= checkpoint.DefaultDamagePolicy().D5Spacing()
}

type retainedCleanupReport struct {
	Report json.RawMessage `json:"report"`
	SHA256 string          `json:"sha256"`
}

func retainCleanupReport(raw json.RawMessage) retainedCleanupReport {
	return retainedCleanupReport{raw, snapshotHash(raw)}
}

func openCleanupReport(raw []byte) ([]byte, error) {
	var stored retainedCleanupReport
	if len(raw) > checkpoint.MaxDamageDiagnosisBytes+2048 || json.Unmarshal(raw, &stored) != nil {
		return nil, ErrRecoveryRequired
	}
	canonical, err := json.Marshal(retainCleanupReport(stored.Report))
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, ErrRecoveryRequired
	}
	return stored.Report, nil
}
