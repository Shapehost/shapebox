//go:build unix

package machines

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func restartAssignmentFixture(t *testing.T) (assignmentCustodyRestart, assignmentIssuerAnchor) {
	t.Helper()
	a := assignmentAnchorFixture(t)
	a.Expected.IssuedAt = time.Now().Unix()
	a.Expected.ExpiresAt = a.Expected.IssuedAt + 300
	raw, pin, err := a.encode()
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(priv) })
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(dir, "custody")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "anchor")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return assignmentCustodyRestart{
		AnchorPath: path, Installation: a.Pins.Scope.Installation, Challenge: a.Pins.Scope.Challenge, PlanSHA256: a.PlanSHA256, Key: [32]byte(pub),
		Current: func(context.Context) ([32]byte, error) { return pin, nil },
		Scope:   func(context.Context) (teardownReviewScope, error) { return a.Pins.Scope, nil },
		Sign:    func(_ context.Context, msg []byte) ([]byte, error) { return ed25519.Sign(priv, msg), nil },
	}, a
}

func TestAssignmentCustodyReopen(t *testing.T) {
	for _, name := range []string{"stable", "missing", "unavailable", "installation", "challenge", "plan", "shared key", "wrong signature", "late scope", "late pin", "replacement", "canceled"} {
		t.Run(name, func(t *testing.T) {
			r, a := restartAssignmentFixture(t)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			current, scope, sign := r.Current, r.Scope, r.Sign
			reads, scopes, signs := 0, 0, 0
			r.Current = func(ctx context.Context) ([32]byte, error) {
				reads++
				pin, err := current(ctx)
				if name == "unavailable" {
					return pin, ErrConflict
				}
				if name == "late pin" && reads == 5 {
					pin[0] ^= 1
				}
				return pin, err
			}
			r.Scope = func(ctx context.Context) (teardownReviewScope, error) {
				scopes++
				s, err := scope(ctx)
				if name == "late scope" && scopes == 2 {
					s.Key[0] ^= 1
				}
				return s, err
			}
			r.Sign = func(ctx context.Context, msg []byte) ([]byte, error) {
				signs++
				sig, err := sign(ctx, msg)
				switch name {
				case "wrong signature":
					sig[0] ^= 1
				case "canceled":
					cancel()
				case "replacement":
					raw, e := os.ReadFile(r.AnchorPath)
					if e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(r.AnchorPath+".new", raw, 0600); e != nil {
						t.Fatal(e)
					}
					if e = os.Rename(r.AnchorPath+".new", r.AnchorPath); e != nil {
						t.Fatal(e)
					}
				}
				return sig, err
			}
			wantSigns := 0
			switch name {
			case "missing":
				if err := os.Remove(r.AnchorPath); err != nil {
					t.Fatal(err)
				}
			case "installation":
				r.Installation.DataIdentity[0] ^= 1
			case "challenge":
				r.Challenge = strings.Repeat("9", 64)
			case "plan":
				r.PlanSHA256[0] ^= 1
			case "shared key":
				r.Key = a.Witness
			case "stable", "wrong signature", "late scope", "late pin", "replacement", "canceled":
				wantSigns = 1
			}
			nonce := [32]byte{33}
			p, sig, err := r.reply(ctx, nonce)
			if signs != wantSigns {
				t.Fatalf("signs=%d, want %d", signs, wantSigns)
			}
			if name == "stable" {
				msg, e := p.message(nonce, r.Key)
				if err != nil || e != nil || !p.matches(a, r.Key) || !ed25519.Verify(r.Key[:], msg, sig) || reads != 5 || scopes != 2 {
					t.Fatal("invalid custody reply", err, reads, scopes)
				}
			} else if err != ErrConflict || p != (assignmentCustodyProof{}) || sig != nil {
				t.Fatal("refusal exposed custody material", err)
			}
		})
	}
}
