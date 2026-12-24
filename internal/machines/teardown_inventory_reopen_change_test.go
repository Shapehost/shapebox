//go:build unix

package machines

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestQualifiedCustodyChanges(t *testing.T) {
	for _, name := range []string{
		"wrong pin", "pin changed while signing", "pin changed after second scope",
		"stale scope", "scope changed while signing", "final scope error", "final digest error",
		"selector replaced during scope", "anchor replaced during scope",
		"selector replaced during signing", "anchor replaced during signing",
		"selector replaced during final digest", "anchor replaced during final digest",
		"signer failed", "cancelled before reply", "cancelled during signing",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			r, anchor := restartCustodyFixture(t)
			current, scope, sign := r.Current, r.Scope, r.Sign
			var signed, changed bool
			var reads, scopes, signatures int

			// Swap only the inode. The file contents, owner and mode stay valid.
			replace := func(path string) {
				t.Helper()
				if changed {
					return
				}
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path+".new", raw, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(path+".new", path); err != nil {
					t.Fatal(err)
				}
				changed = true
			}
			r.Current = func(ctx context.Context) ([32]byte, error) {
				reads++
				pin, err := current(ctx)
				if reads == 5 && (name == "selector replaced during final digest" || name == "anchor replaced during final digest") {
					if scopes != 2 || signatures != 1 || err != nil || pin == [32]byte{} {
						t.Fatal("expected valid final digest after signing and second scope", scopes, signatures, err)
					}
					if name == "selector replaced during final digest" {
						replace(r.SelectorPath)
					} else {
						replace(r.AnchorPath)
					}
					return pin, err
				}
				if name == "final digest error" && scopes == 2 {
					if err != nil {
						t.Fatal(err)
					}
					return pin, errors.New("final selector lookup failed")
				}
				if name == "wrong pin" || name == "pin changed while signing" && signed ||
					name == "pin changed after second scope" && scopes == 2 {
					pin[0] ^= 1
					changed = true
				}
				return pin, err
			}
			r.Scope = func(ctx context.Context) (teardownReviewScope, error) {
				got, err := scope(ctx)
				scopes++
				if err != nil || got != anchor.Pins.Scope {
					t.Fatal("unexpected fixture scope", err)
				}
				switch name {
				case "selector replaced during scope":
					replace(r.SelectorPath)
				case "anchor replaced during scope":
					replace(r.AnchorPath)
				}
				if name == "stale scope" || name == "scope changed while signing" && signed {
					got.Snapshot++
					changed = true
				}
				if name == "final scope error" && scopes == 2 {
					return got, errors.New("final scope lookup failed")
				}
				return got, nil
			}
			r.Sign = func(ctx context.Context, message []byte) ([]byte, error) {
				sig, err := sign(ctx, message)
				if err != nil {
					t.Fatal("fixture signature", err)
				}
				signed = true
				signatures++
				switch name {
				case "selector replaced during signing":
					replace(r.SelectorPath)
				case "anchor replaced during signing":
					replace(r.AnchorPath)
				case "signer failed":
					// Even a valid signature must be discarded on signer error.
					return sig, errors.New("custodian signing failed")
				case "cancelled during signing":
					cancel()
				}
				return sig, nil
			}
			if name == "cancelled before reply" {
				cancel()
			}
			proof, sig, err := r.reply(ctx, [32]byte{1})
			if err != ErrConflict || proof != (pairedCustodyProof{}) || sig != nil {
				t.Fatal("custody change exposed signed material", err)
			}
			switch name {
			case "final scope error", "final digest error":
				want := 4
				if name == "final digest error" {
					want = 5
				}
				if changed || reads != want || scopes != 2 || signatures != 1 {
					t.Fatal("expected lookup error with unchanged evidence after signing", changed, reads, scopes, signatures)
				}
			case "pin changed after second scope", "selector replaced during final digest", "anchor replaced during final digest":
				if ctx.Err() != nil || !changed || reads != 5 || scopes != 2 || signatures != 1 {
					t.Fatal("expected refusal after final digest read", changed, reads, scopes, signatures)
				}
			case "cancelled before reply":
				if signed {
					t.Fatal("cancelled request reached signer")
				}
			case "wrong pin", "stale scope", "selector replaced during scope", "anchor replaced during scope":
				if !changed || signed {
					t.Fatal("expected refusal before signing", changed, signed)
				}
			case "signer failed", "cancelled during signing":
				if !signed {
					t.Fatal("did not reach signing")
				}
			default:
				if !signed || !changed {
					t.Fatal("expected refusal after signing", signed, changed)
				}
			}
		})
	}
}
