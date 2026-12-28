package machines

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Private wire adapters. No public node route is registered. The transport
// must bound each body before buffering and supply its verified peer leaf.
const cleanupRequestLimit = 1024
const cleanupReportLimit = cleanupRequestLimit + checkpoint.MaxDamageDiagnosisBytes

type cleanupInspectionRequest struct {
	CheckpointID      string `json:"checkpoint_id"`
	CommandSHA256     string `json:"command_sha256"`
	Challenge         string `json:"challenge"`
	PreviousChallenge string `json:"previous_challenge,omitempty"`
}

type cleanupInspectionReport struct {
	cleanupInspectionRequest
	InspectionSHA256 string          `json:"inspection_sha256"`
	IssuedAt         time.Time       `json:"issued_at"`
	ExpiresAt        time.Time       `json:"expires_at"`
	Diagnosis        json.RawMessage `json:"diagnosis"`
}

func canonicalCleanupMessage(raw []byte, limit int, out any) bool {
	if len(raw) == 0 || len(raw) > limit || json.Unmarshal(raw, out) != nil {
		return false
	}
	encoded, err := json.Marshal(out)
	return err == nil && bytes.Equal(raw, encoded)
}

func (s *Store) cleanupInspectionReply(ctx context.Context, leaf *x509.Certificate, raw []byte) ([]byte, error) {
	var request cleanupInspectionRequest
	if !canonicalCleanupMessage(raw, cleanupRequestLimit, &request) {
		return nil, ErrInvalid
	}
	_, grant, err := s.authorizeCleanupInspection(ctx, leaf, request.CheckpointID, request.CommandSHA256, request.Challenge, request.PreviousChallenge)
	if err != nil {
		return nil, err
	}
	return json.Marshal(grant)
}

// Never deserialize a proposed cleanup command or suspension from the node.
// recordCleanupDiagnosis rechecks the target and the challenge under lock
// before it accepts a first report or acknowledges an exact replay.
func (s *Store) acceptCleanupReport(ctx context.Context, leaf *x509.Certificate, raw []byte) error {
	var report cleanupInspectionReport
	if !canonicalCleanupMessage(raw, cleanupReportLimit, &report) || !commandHash.MatchString(report.InspectionSHA256) || !commandID.MatchString(report.Challenge) {
		return ErrInvalid
	}
	d, err := checkpoint.DecodeDamageDiagnosis(report.Diagnosis)
	if err != nil || d.CheckpointID != report.CheckpointID {
		return ErrInvalid
	}
	target, err := s.cleanupDamageTarget(ctx, leaf, report.CheckpointID, report.CommandSHA256)
	if err != nil {
		return err
	}
	q := hostruntime.CleanupInspection{Target: target, Challenge: report.Challenge, PreviousChallenge: report.PreviousChallenge, IssuedAt: report.IssuedAt, ExpiresAt: report.ExpiresAt}
	if q.SHA256() != report.InspectionSHA256 {
		return ErrConflict
	}
	return s.recordCleanupDiagnosis(ctx, leaf, q, d)
}
