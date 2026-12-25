//go:build unix

package machines

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestQualifiedIssuerInput(t *testing.T) {
	for _, name := range []string{
		"fresh scope", "cancelled after refresh", "stale selector", "closed selector", "missing authority",
		"authority error", "selector replaced during fetch", "closed anchor",
		"signed refresh timeout", "replayed refresh signature",
		"selector lost during refresh", "anchor lost during refresh", "cancelled before refresh", "cancelled during refresh",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			r, expected := restartCustodyFixture(t)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			// Separate the parent directories so a change to one record
			// does not also invalidate the other record's directory pin.
			dir := filepath.Join(t.TempDir(), "issuer")
			must(os.Mkdir(dir, 0700))
			path := filepath.Join(dir, "selector")
			must(os.Rename(r.SelectorPath, path))
			r.SelectorPath = path
			pin, err := r.Current(ctx)
			must(err)
			selector, err := openQualifiedSelector(ctx, path, pin)
			must(err)
			defer selector.close()
			replace := func() {
				t.Helper()
				raw, err := os.ReadFile(path)
				must(err)
				must(os.WriteFile(path+".new", raw, 0600))
				must(os.Rename(path+".new", path))
			}
			var first [32]byte
			var firstProof pairedCustodyProof
			var firstSignature []byte
			calls := 0
			fetch := func(step context.Context, nonce [32]byte) (pairedCustodyProof, []byte, error) {
				calls++
				if nonce == [32]byte{} || nonce == first {
					t.Fatal("expected a fresh custody challenge")
				}
				if calls == 1 {
					first = nonce
				}
				proof, sig, err := r.reply(step, nonce)
				must(err)
				if calls == 1 {
					firstProof, firstSignature = proof, bytes.Clone(sig)
					switch name {
					case "authority error":
						return proof, sig, context.DeadlineExceeded
					case "selector replaced during fetch":
						replace()
					}
				} else {
					switch name {
					case "signed refresh timeout":
						return proof, sig, context.DeadlineExceeded
					case "replayed refresh signature":
						if proof != firstProof || len(firstSignature) == 0 || bytes.Equal(sig, firstSignature) {
							t.Fatal("expected unchanged custody and a new signature")
						}
						return proof, firstSignature, nil
					case "cancelled during refresh":
						cancel()
					case "selector lost during refresh":
						must(os.Remove(path))
					case "anchor lost during refresh":
						must(os.Remove(r.AnchorPath))
					}
				}
				return proof, sig, nil
			}
			switch name {
			case "stale selector":
				replace()
			case "closed selector":
				selector.close()
			case "missing authority":
				fetch = nil
			}
			anchor, source, err := selector.openIssuerAnchor(ctx, r.AnchorPath, fetch)
			if anchor != nil {
				defer anchor.close()
			}
			switch name {
			case "stale selector", "closed selector", "missing authority":
				if err != ErrConflict || anchor != nil || source != nil || calls != 0 {
					t.Fatal("expected refusal before custody request", err, calls)
				}
				return
			case "authority error", "selector replaced during fetch":
				if err != ErrConflict || anchor != nil || source != nil || calls != 1 {
					t.Fatal("expected refusal after custody request", err, calls)
				}
				return
			}
			if err != nil || calls != 1 || anchor == nil || anchor.pins != expected || source == nil {
				t.Fatal("expected original issuer anchor and scope reader", err, calls)
			}
			if name == "closed anchor" {
				anchor.close()
			}
			if name == "cancelled before refresh" {
				cancel()
			}
			step, stop := context.WithTimeout(t.Context(), time.Minute)
			defer stop()
			scope, err := source(step)
			if name == "fresh scope" || name == "cancelled after refresh" {
				if err != nil || calls != 2 || scope != expected.Pins.Scope {
					t.Fatal("missing fresh scope", err, calls)
				}
				if name == "cancelled after refresh" {
					files := pairedChallengeFiles{
						selector: selector, anchor: anchor,
						record: &pairedRecordFile{pin: expected.RecordPin, expected: expected.Expected},
						source: pairedCustodyFiles{Pin: expected.ReferencePin, Observation: expected.Expected},
					}
					if !files.bound() {
						t.Fatal("fresh challenge lost its binding")
					}
					reopened, err := openQualifiedSelector(step, path, pin)
					must(err)
					defer reopened.close()
					for label, replacement := range map[string]*qualifiedSelectorFile{"missing": nil, "reopened": reopened} {
						other := files
						other.selector = replacement
						if other.bound() {
							t.Errorf("%s selector retained qualified custody", label)
						}
					}
					cancel()
					if !pairedCustodyLive(step) || files.bound() {
						t.Fatal("live request retained cancelled issuer authority")
					}
				}
				return
			}
			if err != ErrConflict || scope != (teardownReviewScope{}) {
				t.Fatal("lost custody exposed a scope", err)
			}
			if name == "signed refresh timeout" || name == "replayed refresh signature" {
				if !pairedCustodyLive(ctx) || !pairedCustodyLive(step) || !anchor.intact() || !selector.intact() || !expected.exportLive(step) {
					t.Fatal("refresh refusal coincided with lost authority")
				}
			}
			want := 2
			if name == "closed anchor" || name == "cancelled before refresh" {
				want = 1
			}
			if calls != want {
				t.Fatal("did not lose custody during scope refresh", calls)
			}
		})
	}
}
