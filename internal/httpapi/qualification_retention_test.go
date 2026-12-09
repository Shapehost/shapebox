package httpapi

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
)

// TestQualificationRetentionRefusalsAreTyped (docs/cp-qualification-row-
// retention.md §6 A.1): the 1,024 backstop and the daily challenge rate each
// have their own 409 body, never the shared "unavailable" one. Both are
// non-retryable 4xx, so the node agent defers on them.
func TestQualificationRetentionRefusalsAreTyped(t *testing.T) {
	for _, c := range []struct {
		err  error
		body string
	}{
		{enrollment.ErrQualificationHistoryFull, `{"error":"qualification_history_full"}`},
		{enrollment.ErrQualificationRateLimited, `{"error":"qualification_rate_limited"}`},
		{fmt.Errorf("wrapped: %w", enrollment.ErrQualificationHistoryFull), `{"error":"qualification_history_full"}`},
		{enrollment.ErrUnavailable, `{"error":"unavailable"}`},
	} {
		w := httptest.NewRecorder()
		nodeError(w, c.err)
		if w.Code != 409 || w.Body.String() != c.body+"\n" {
			t.Fatalf("%v: got %d %q, want 409 %s", c.err, w.Code, w.Body.String(), c.body)
		}
	}
}

// TestQualificationStatusPrunedShape: a pruned key's status reply is
// found:false with the tombstone under "pruned" and nothing else set, so a
// node agent that does not know the field reads it as a plain absence.
func TestQualificationStatusPrunedShape(t *testing.T) {
	at := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	later := at.Add(16 * time.Second)
	until := later.Add(15 * time.Minute)
	w := httptest.NewRecorder()
	writeJSON(w, 200, enrollment.QualificationStatus{Pruned: &enrollment.QualificationTombstone{ChallengeID: strings.Repeat("a", 32), Epoch: 3, GenerationSHA256: strings.Repeat("b", 64), ReceiptSHA256: strings.Repeat("c", 64), IssuedAt: at, ExpiresAt: at.Add(5 * time.Minute), AcceptedAt: &later, ValidUntil: &until, RemovedAt: at.Add(48 * time.Hour)}})
	want := `{"found":false,"pruned":{"challenge_id":"` + strings.Repeat("a", 32) + `","epoch":3,"generation_sha256":"` + strings.Repeat("b", 64) + `","receipt_sha256":"` + strings.Repeat("c", 64) + `","issued_at":"2026-11-24T10:00:00Z","expires_at":"2026-11-24T10:05:00Z","accepted_at":"2026-11-24T10:00:16Z","valid_until":"2026-11-24T10:15:16Z","removed_at":"2026-11-26T10:00:00Z"}}` + "\n"
	if w.Body.String() != want {
		t.Fatalf("got %s", w.Body.String())
	}
	w = httptest.NewRecorder()
	writeJSON(w, 200, enrollment.QualificationStatus{})
	if w.Body.String() != `{"found":false}`+"\n" {
		t.Fatalf("unknown key: %s", w.Body.String())
	}
}
