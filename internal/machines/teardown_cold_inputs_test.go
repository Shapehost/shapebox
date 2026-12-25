//go:build unix

package machines

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestColdSuccessorInputs(t *testing.T) {
	a := challengeAnchorFixture(t)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)
	key := [32]byte(pub)
	raw, err := encodeColdSuccessorRecord(a.Pins, a.Expected, key, a.Witness)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(raw)
	for _, input := range []string{"digest", "witness"} {
		for _, fault := range []string{"stable", "alias", "missing", "short", "long", "closed", "cancel", "exchange", "rewrite", "mode", "parent_exchange"} {
			t.Run(input+"/"+fault, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				check := func(err error) {
					t.Helper()
					if err != nil {
						t.Fatal(err)
					}
				}
				// Changing an input must be detected even when it cannot
				// affect the successor's own directory metadata.
				write := func(name string, body []byte) string {
					t.Helper()
					dir := filepath.Join(t.TempDir(), name)
					check(os.Mkdir(dir, 0700))
					path := filepath.Join(dir, "record")
					check(os.WriteFile(path, body, 0600))
					return path
				}
				successor := write("successor", raw)
				digest := write("digest", pin[:])
				witness := write("witness", a.Witness[:])
				path, value := digest, pin
				if input == "witness" {
					path, value = witness, a.Witness
				}
				rejectOpen := true
				switch fault {
				case "alias":
					digest, witness = path, path
				case "missing":
					check(os.Remove(path))
				case "short":
					check(os.Truncate(path, 31))
				case "long":
					check(os.Truncate(path, 33))
				default:
					rejectOpen = false
				}
				calls := 0
				sign := func(_ context.Context, message []byte) ([]byte, error) {
					calls++
					sig := ed25519.Sign(priv, message)
					switch fault {
					case "cancel":
						cancel()
					case "exchange":
						check(os.WriteFile(path+".new", value[:], 0600))
						check(os.Rename(path+".new", path))
					case "rewrite":
						value[0] ^= 1
						check(os.WriteFile(path, value[:], 0600))
					case "mode":
						check(os.Chmod(path, 0644))
					case "parent_exchange":
						dir := filepath.Dir(path)
						check(os.Rename(dir, dir+".old"))
						check(os.Mkdir(dir, 0700))
						check(os.WriteFile(path, value[:], 0600))
					}
					return sig, nil
				}
				s, closeInputs, err := openColdSuccessorInputs(ctx, successor, digest, witness, key, sign)
				if rejectOpen {
					if err != ErrConflict || closeInputs != nil || !reflect.DeepEqual(s, retainedColdSuccessor{}) || calls != 0 {
						t.Fatal("invalid custody inputs were accepted", err)
					}
					return
				}
				check(err)
				if closeInputs == nil {
					t.Fatal("missing input cleanup")
				}
				if fault == "closed" {
					closeInputs()
				} else {
					defer closeInputs()
				}
				nonce := [32]byte{1}
				head, sig, err := s.reply(ctx, nonce)
				want := 1
				if fault == "closed" {
					want = 0
				}
				if calls != want {
					t.Fatalf("signer called %d times, want %d", calls, want)
				}
				if fault == "stable" {
					check(err)
					message, err := coldSuccessorMessage(a.Pins, a.Expected, key, a.Witness, nonce)
					check(err)
					if head != a.Expected.Successor || !ed25519.Verify(pub, message, sig) {
						t.Fatal("wrong successor or signature")
					}
				} else if err != ErrConflict || head != (teardownAssignmentAnchor{}) || sig != nil {
					t.Fatal("released a reply after losing custody", err)
				}
			})
		}
	}
}
