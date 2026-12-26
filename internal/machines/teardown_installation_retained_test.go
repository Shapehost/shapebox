//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRetainedColdSuccessor(t *testing.T) {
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
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for _, name := range []string{
		"reopen", "missing", "no_pin", "pin", "key", "witness", "file_mode", "parent_mode", "hard_link", "symlink",
		"oversize", "trailing", "duplicate", "domain", "gap", "exchange", "rewrite", "parent_exchange", "cancel",
	} {
		t.Run(name, func(t *testing.T) {
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			step, stop := context.WithCancel(ctx)
			defer stop()
			dir := filepath.Join(t.TempDir(), "custody")
			path := filepath.Join(dir, "record")
			check(os.Mkdir(dir, 0700))
			s := retainedColdSuccessor{path: path, key: key, witness: a.Witness, pin: sha256.Sum256(raw)}
			check(os.WriteFile(path, raw, 0600))
			repin := func(body []byte) {
				check(os.WriteFile(path, body, 0600))
				s.pin = sha256.Sum256(body)
			}
			switch name {
			case "missing":
				check(os.Remove(path))
			case "no_pin":
				s.pin = [32]byte{}
			case "pin":
				s.pin[0] ^= 1
			case "key":
				s.key[0] ^= 1
			case "witness":
				s.witness[0] ^= 1
			case "file_mode":
				check(os.Chmod(path, 0644))
			case "parent_mode":
				check(os.Chmod(dir, 0755))
			case "hard_link":
				check(os.Link(path, path+".link"))
			case "symlink":
				check(os.Rename(path, path+".real"))
				check(os.Symlink(path+".real", path))
			case "oversize":
				repin(make([]byte, maxColdRecordBytes+1))
			case "trailing":
				repin(append(bytes.Clone(raw), '\n'))
			case "duplicate":
				repin(bytes.Replace(raw, []byte(`"Pins":`), []byte(`"Pins":{},"Pins":`), 1))
			case "domain":
				other := bytes.Clone(raw)
				other[0] ^= 1
				repin(other)
			case "gap":
				bad := a.Expected
				bad.Successor.Seq++
				if body, err := encodeColdSuccessorRecord(a.Pins, bad, key, a.Witness); err != ErrConflict || body != nil {
					t.Fatal("encoded an unrelated successor")
				}
				return
			}
			calls := 0
			s.sign = func(_ context.Context, body []byte) ([]byte, error) {
				calls++
				switch name {
				case "exchange":
					check(os.WriteFile(path+".new", raw, 0600))
					check(os.Rename(path+".new", path))
				case "rewrite":
					other := bytes.Clone(raw)
					other[len(other)-1] ^= 1
					check(os.WriteFile(path, other, 0600))
				case "parent_exchange":
					check(os.Rename(dir, dir+".old"))
					check(os.Mkdir(dir, 0700))
					check(os.WriteFile(path, raw, 0600))
				case "cancel":
					stop()
				}
				return ed25519.Sign(priv, body), nil
			}
			if name == "reopen" {
				for _, nonce := range [][32]byte{{1}, {2}} {
					head, sig, err := s.reply(step, nonce)
					check(err)
					message, err := coldSuccessorMessage(a.Pins, a.Expected, key, a.Witness, nonce)
					check(err)
					if head != a.Expected.Successor || !ed25519.Verify(pub, message, sig) {
						t.Fatal("incorrect retained successor")
					}
				}
				if calls != 2 {
					t.Fatal("missing fresh signature")
				}
				return
			}
			if head, sig, err := s.reply(step, [32]byte{1}); err != ErrConflict || head != (teardownAssignmentAnchor{}) || sig != nil {
				t.Fatal("released invalid retention evidence", err)
			}
			want := 0
			switch name {
			case "exchange", "rewrite", "parent_exchange", "cancel":
				want = 1
			}
			if calls != want {
				t.Fatalf("signer called %d times, want %d", calls, want)
			}
		})
	}
}
