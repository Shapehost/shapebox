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

	"github.com/shapehost/shapebox/internal/audit"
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

func TestTeardownAssignmentReaderBeforeSQL(t *testing.T) {
	witness, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		seq      int64
		wantRead bool
	}{
		{"first", 1, true},
		{"last", 16384, true},
		{"negative", -1, false},
		{"zero", 0, false},
		{"over limit", 16385, false},
		{"zero hash", 1, false},
		{"zero witness key", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := new(reviewConnectionProbe)
			reader := NewStore(sql.OpenDB(probe))
			defer reader.db.Close()
			authority := teardownAssignmentAuthority{
				Retained: teardownAssignmentAnchor{
					NodeID: "node-a", InstallPlanSHA256: strings.Repeat("a", 64), GenerationSHA256: strings.Repeat("b", 64),
					Seq: tc.seq, Hash: [32]byte{1},
				},
				Witness: witness,
				Fetch: func(context.Context, string, [32]byte) (teardownAssignmentAnchor, []byte, error) {
					t.Fatal("unexpected witness call")
					return teardownAssignmentAnchor{}, nil, ErrConflict
				},
			}
			switch tc.name {
			case "zero hash":
				authority.Retained.Hash = [32]byte{}
			case "zero witness key":
				authority.Witness = make(ed25519.PublicKey, ed25519.PublicKeySize)
			}
			result, err := reader.readTeardownAssignments(t.Context(), "reviewer", "fixture", authority)
			if result != (verifiedAssignmentHead{}) || err == nil || (!tc.wantRead && !errors.Is(err, ErrConflict)) || (probe.attempts > 0) != tc.wantRead {
				t.Fatalf("head=%v err=%v audit attempts=%d", result, err, probe.attempts)
			}
		})
	}
}

func TestTeardownInventoryRequesterBeforeSQL(t *testing.T) {
	witness, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	authority := teardownAssignmentAuthority{
		Retained: teardownAssignmentAnchor{NodeID: "node-a", InstallPlanSHA256: strings.Repeat("a", 64), GenerationSHA256: strings.Repeat("b", 64), Seq: 1, Hash: [32]byte{1}},
		Witness:  witness,
		Fetch: func(context.Context, string, [32]byte) (teardownAssignmentAnchor, []byte, error) {
			t.Fatal("unexpected witness call")
			return teardownAssignmentAnchor{}, nil, ErrConflict
		},
	}
	probe := new(reviewConnectionProbe)
	reader := NewStore(sql.OpenDB(probe))
	defer reader.db.Close()
	ctx := audit.WithRequest(t.Context(), audit.Request{UserID: "other", AuthnMethod: audit.AuthnSession, AuthSessionID: strings.Repeat("a", 32)})
	if head, err := reader.readTeardownAssignments(ctx, "reviewer", "fixture", authority); head != (verifiedAssignmentHead{}) || !errors.Is(err, ErrUnauthorized) {
		t.Fatal("assignment reader", err)
	}
	if evidence, err := reader.teardownEvidenceSnapshot(ctx, teardownReviewScope{Actor: "reviewer"}, verifiedAssignmentHead{}, nil); evidence != nil || !errors.Is(err, ErrUnauthorized) {
		t.Fatal("inventory reader", err)
	}
	if probe.attempts != 0 {
		t.Fatal("opened database for a different requester")
	}
}
