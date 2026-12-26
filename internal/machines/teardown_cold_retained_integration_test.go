//go:build integration && unix

package machines

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

func TestTeardownColdRetainedHandoff(t *testing.T) {
	for _, name := range []string{"restart", "replaced_during_sign", "missing_at_recovery", "changed_at_recovery"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "successor")
			requests, signatures := 0, 0
			retain := func(p teardownExportPins, saved teardownproof.PairedRevalidation, key, witness [32]byte, sign teardownReviewSigner) coldRetentionReply {
				raw, err := encodeColdSuccessorRecord(p, saved, key, witness)
				if err != nil {
					t.Fatal(err)
				}
				pin := sha256.Sum256(raw)
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
				signer := func(ctx context.Context, message []byte) ([]byte, error) {
					signatures++
					if name == "replaced_during_sign" && requests == 2 {
						// Even an identical replacement must fail this held
						// challenge. A later fresh read can verify the bytes.
						body, err := os.ReadFile(path)
						if err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(path+".new", body, 0600); err != nil {
							t.Fatal(err)
						}
						if err := os.Rename(path+".new", path); err != nil {
							t.Fatal(err)
						}
					}
					return sign(ctx, message)
				}
				return func(ctx context.Context, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
					requests++
					if requests == 3 {
						switch name {
						case "missing_at_recovery":
							if err := os.Remove(path); err != nil {
								t.Fatal(err)
							}
						case "changed_at_recovery":
							body, err := os.ReadFile(path)
							if err != nil {
								t.Fatal(err)
							}
							body[len(body)/2] ^= 1
							if err := os.WriteFile(path, body, 0600); err != nil {
								t.Fatal(err)
							}
						}
					}
					// Construct a fresh reader on every challenge. This
					// reader has no SQL connection or in-memory observation.
					source := retainedColdSuccessor{path: path, pin: pin, key: key, witness: witness, sign: signer}
					return source.reply(ctx, nonce)
				}
			}
			checkColdInstallation(t, name, "", &coldRetentionFixture{retain: retain})
			want := 4
			if name == "missing_at_recovery" || name == "changed_at_recovery" {
				want = 2
			}
			if signatures != want {
				t.Fatal("unexpected custody signing count", signatures, want)
			}
		})
	}
}
