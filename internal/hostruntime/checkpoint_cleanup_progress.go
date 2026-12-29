package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"io"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

type cleanupProgress struct {
	FirstChallenge  string `json:"first_challenge"`
	LatestChallenge string `json:"latest_challenge"`
	State           string `json:"state"`
	D5Due           bool   `json:"d5_due"`
}

// Only the authenticated status transport may supply this hint. The
// issuer rechecks eligibility and the helper still requires a signed grant.
func receiveCleanupProgress(ctx context.Context, t CleanupDamageTarget, first string, fetch func(context.Context, []byte) (io.ReadCloser, error)) (cleanupProgress, error) {
	var zero cleanupProgress
	if ctx == nil || fetch == nil || !t.Valid() || !operationPattern.MatchString(first) {
		return zero, ErrInvalid
	}
	query, err := json.Marshal(struct {
		CheckpointID   string `json:"checkpoint_id"`
		CommandSHA256  string `json:"command_sha256"`
		FirstChallenge string `json:"first_challenge"`
	}{t.Suspended.Manifest.CheckpointID, t.Cleanup.SHA256(), first})
	if err != nil {
		return zero, err
	}
	call, cancel := context.WithTimeout(ctx, executiongrant.CheckpointMaxLifetime)
	defer cancel()
	raw, err := readInspectionResponse(call, first, func(c context.Context, _ string) (io.ReadCloser, error) { return fetch(c, query) }, 1024)
	if err != nil {
		return zero, err
	}
	var p cleanupProgress
	if json.Unmarshal(raw, &p) != nil || p.FirstChallenge != first || !operationPattern.MatchString(p.LatestChallenge) {
		return zero, ErrInvalid
	}
	switch p.State {
	case "recorded":
	case "pending", "expired", "journal_hold":
		if p.D5Due {
			return zero, ErrInvalid
		}
	default:
		return zero, ErrInvalid
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, ErrInvalid
	}
	if err = call.Err(); err != nil {
		return zero, err
	}
	return p, nil
}
