//go:build unix

package machines

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func restartCustodyFixture(t *testing.T) (qualifiedCustodyRestart, pairedIssuerAnchor) {
	t.Helper()
	selector, anchor := qualifiedSelectorFixture(t)
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(private) })
	anchor.Expected.IssuedAt = time.Now().Unix()
	anchor.Expected.ExpiresAt = anchor.Expected.IssuedAt + 300
	_, inventory, approvals := pairedRecordFixture([]byte("export"))
	_, anchor.RecordPin, err = encodePairedRecord(anchor.Expected, inventory, approvals)
	if err != nil {
		t.Fatal(err)
	}
	raw, digest, err := anchor.encode()
	if err != nil {
		t.Fatal(err)
	}
	selector.Key, selector.Anchor = [32]byte(public), digest
	body, current, err := selector.encode()
	if err != nil {
		t.Fatal(err)
	}
	// Replacing one file must leave the other file's parent stamp intact.
	root := t.TempDir()
	selectorDir := filepath.Join(root, "selectors")
	anchorDir := filepath.Join(root, "anchors")
	for _, dir := range []string{selectorDir, anchorDir} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	r := qualifiedCustodyRestart{
		SelectorPath: filepath.Join(selectorDir, "selector"), AnchorPath: filepath.Join(anchorDir, "anchor"),
		Installation: selector.Installation, Challenge: selector.Challenge, Key: selector.Key,
		Current: func(context.Context) ([32]byte, error) { return current, nil },
		Scope:   func(context.Context) (teardownReviewScope, error) { return anchor.Pins.Scope, nil },
		Sign:    func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(private, b), nil },
	}
	if err := os.WriteFile(r.AnchorPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.SelectorPath, body, 0600); err != nil {
		t.Fatal(err)
	}
	return r, anchor
}

func TestQualifiedCustodyReopen(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	r, anchor := restartCustodyFixture(t)
	for _, nonce := range [][32]byte{{1}, {2}} {
		proof, sig, err := r.reply(ctx, nonce)
		if err != nil || !proof.matches(anchor, r.Key) {
			t.Fatal("wrong reopened custody proof", err)
		}
		message, err := proof.message(nonce, r.Key)
		if err != nil || !ed25519.Verify(r.Key[:], message, sig) {
			t.Fatal("missing fresh custody signature", err)
		}
	}

	for _, name := range []string{
		"wrong key", "wrong digest", "wrong installation", "wrong challenge",
		"missing current", "missing scope", "missing signer", "unavailable current",
		"stale selector", "different anchor",
	} {
		t.Run(name, func(t *testing.T) {
			r, a := restartCustodyFixture(t)
			r.Scope = func(context.Context) (teardownReviewScope, error) {
				t.Fatal("invalid authority reached scope lookup")
				return teardownReviewScope{}, ErrConflict
			}
			r.Sign = func(context.Context, []byte) ([]byte, error) {
				t.Fatal("invalid authority reached signer")
				return nil, ErrConflict
			}
			pin, err := r.Current(ctx)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "wrong key":
				r.Key[0] ^= 1
			case "wrong digest":
				pin[0] ^= 1
				r.Current = func(context.Context) ([32]byte, error) { return pin, nil }
			case "wrong installation":
				r.Installation.DataIdentity[0] ^= 1
			case "wrong challenge":
				r.Challenge = a.Expected.GenerationSHA256
			case "missing current":
				r.Current = nil
			case "missing scope":
				r.Scope = nil
			case "missing signer":
				r.Sign = nil
			case "unavailable current":
				r.Current = func(context.Context) ([32]byte, error) { return pin, ErrConflict }
			case "stale selector", "different anchor":
				a.LockedReview[0] ^= 1
				raw, digest, err := a.encode()
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(r.AnchorPath, raw, 0600); err != nil {
					t.Fatal(err)
				}
				if name == "stale selector" {
					// Restore a matching pair for another locked review while
					// leaving the independently retained digest unchanged.
					old, _ := qualifiedSelectorFixture(t)
					old.Key, old.Anchor = r.Key, digest
					body, previous, err := old.encode()
					if err != nil || previous == pin || !old.matches(a) {
						t.Fatal("invalid previous pair", err)
					}
					if err := os.WriteFile(r.SelectorPath, body, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			proof, sig, err := r.reply(ctx, [32]byte{3})
			if err != ErrConflict || proof != (pairedCustodyProof{}) || sig != nil {
				t.Fatal("invalid authority returned custody material", err)
			}
		})
	}
}
