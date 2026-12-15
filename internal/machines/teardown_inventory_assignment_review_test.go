package machines

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
	"time"
)

// Refuse at the connection boundary. A valid request reaches the reader,
// but these tests never touch an installation or need an audit history.
type reviewConnectionProbe struct{ attempts int }

func (p *reviewConnectionProbe) Driver() driver.Driver { return nil }
func (p *reviewConnectionProbe) Connect(context.Context) (driver.Conn, error) {
	p.attempts++
	return nil, errors.New("review connection probe")
}

func TestTeardownInventoryScopeBeforeAssignmentRead(t *testing.T) {
	key, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	witness, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := teardownReviewScope{
		Schema: "fixture", Actor: "reviewer", NodeID: "node-a",
		GenerationSHA256: strings.Repeat("a", 64), InstallPlanSHA256: strings.Repeat("b", 64),
		Challenge: strings.Repeat("c", 64), QualificationChallengeID: strings.Repeat("d", 32),
		Snapshot: 1, Key: [32]byte(key),
	}
	pin := teardownAssignmentAnchor{NodeID: scope.NodeID, GenerationSHA256: scope.GenerationSHA256, InstallPlanSHA256: scope.InstallPlanSHA256, Seq: 1, Hash: [32]byte{1}}
	for _, variant := range []string{"valid scope", "missing challenge", "malformed challenge", "missing qualification", "malformed qualification", "zero revision", "zero retained hash", "zero retained sequence", "excess retained sequence", "shared key"} {
		t.Run(variant, func(t *testing.T) {
			request, retained := scope, pin
			switch variant {
			case "missing challenge":
				request.Challenge = ""
			case "malformed challenge":
				request.Challenge = strings.Repeat("X", 64)
			case "missing qualification":
				request.QualificationChallengeID = ""
			case "malformed qualification":
				request.QualificationChallengeID = request.Challenge
			case "zero revision":
				request.Snapshot = 0
			case "zero retained hash":
				retained.Hash = [32]byte{}
			case "zero retained sequence":
				retained.Seq = 0
			case "excess retained sequence":
				retained.Seq = 16385
			case "shared key":
				request.Key = [32]byte(witness)
			}
			inventory, audit := new(reviewConnectionProbe), new(reviewConnectionProbe)
			store, reader := NewStore(sql.OpenDB(inventory)), NewStore(sql.OpenDB(audit))
			defer store.db.Close()
			defer reader.db.Close()
			authority := teardownAssignmentAuthority{Retained: retained, Witness: witness,
				Fetch: func(context.Context, string, [32]byte) (teardownAssignmentAnchor, []byte, error) {
					t.Fatal("unexpected witness call")
					return teardownAssignmentAnchor{}, nil, ErrConflict
				}}
			source := func(context.Context) (teardownReviewScope, error) { return request, nil }
			sign := func(context.Context, []byte) ([]byte, error) {
				t.Fatal("unexpected signature")
				return nil, ErrConflict
			}
			result, err := store.reviewTeardownWithAssignments(t.Context(), reader, authority, source, sign, time.Now)
			if result != nil || !errors.Is(err, ErrConflict) || inventory.attempts != 0 || (audit.attempts > 0) != (variant == "valid scope") {
				t.Fatalf("review=%v error=%v inventory attempts=%d audit attempts=%d", result, err, inventory.attempts, audit.attempts)
			}
		})
	}
}
