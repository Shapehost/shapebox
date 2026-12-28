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
	var request struct {
		cleanupInspectionRequest
		FirstChallenge string `json:"first_challenge,omitempty"`
	}
	if !canonicalCleanupMessage(raw, cleanupRequestLimit, &request) {
		return nil, ErrInvalid
	}
	_, grant, err := s.authorizeCleanupInspection(ctx, leaf, request.CheckpointID, request.CommandSHA256, request.Challenge, request.FirstChallenge, request.PreviousChallenge)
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

type cleanupLookup struct {
	CheckpointID   string `json:"checkpoint_id"`
	CommandSHA256  string `json:"command_sha256"`
	FirstChallenge string `json:"first_challenge"`
}

type cleanupProgress struct {
	FirstChallenge  string `json:"first_challenge"`
	LatestChallenge string `json:"latest_challenge"`
	State           string `json:"state"`
	D5Due           bool   `json:"d5_due"`
}

// A transport failure can hide a committed grant or report. Return only
// the authenticated chain position. An expired unanswered grant is still
// a hold, since the node may already have observed journal damage.
func (s *Store) cleanupProgressReply(ctx context.Context, leaf *x509.Certificate, raw []byte) ([]byte, error) {
	var request cleanupLookup
	if !canonicalCleanupMessage(raw, cleanupRequestLimit, &request) || !commandID.MatchString(request.CheckpointID) || !commandHash.MatchString(request.CommandSHA256) || !commandID.MatchString(request.FirstChallenge) {
		return nil, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	target, err := lockedCleanupDamageTarget(ctx, tx, leaf, request.CheckpointID, request.CommandSHA256)
	if err != nil {
		return nil, err
	}
	h, err := cleanupInspectionHistory(ctx, tx, target)
	if err != nil {
		return nil, err
	}
	if h.count == 0 || h.first != request.FirstChallenge {
		return nil, ErrConflict
	}
	progress := cleanupProgress{FirstChallenge: h.first, LatestChallenge: h.latest.Challenge, State: "pending"}
	if h.recorded != nil {
		progress.State = "recorded"
		if checkpoint.DamageJournalHold(h.diagnoses[h.count-1]) {
			progress.State = "journal_hold"
		}
		progress.D5Due = h.canIssue(h.latest.Challenge, h.now, s.checkpointDamagePolicy())
	} else if !h.now.Before(h.latest.ExpiresAt) {
		progress.State = "expired"
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return json.Marshal(progress)
}
