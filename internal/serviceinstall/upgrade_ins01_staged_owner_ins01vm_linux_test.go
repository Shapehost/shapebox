//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"testing"
)

func TestINS01StagedOwnerReply(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	defer clear(key)
	owner := [32]byte(pub)
	digest, changed := hash([]byte("retained")), hash([]byte("reread"))
	open := writerPrefixChallenge{nonce: [32]byte{1}}
	close := writerPrefixChallenge{previous: open.nonce, nonce: [32]byte{2}}
	for _, name := range []string{"exact", "zero", "closing first", "wrong previous", "replayed", "out of order", "lost", "cancel"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var roles string
			fetch := ins01StagedReply(owner, key, digest, func(step context.Context, role byte, nonce [32]byte) bool {
				roles += string(role)
				if name == "cancel" && role == 'q' {
					cancel()
				}
				return step == ctx && (roles == "p" && nonce == open.nonce ||
					roles == "pq" && nonce == close.nonce && name != "lost")
			})
			if fetch == nil {
				t.Fatal("missing staged responder")
			}
			first, second := open, close
			switch name {
			case "zero":
				first = writerPrefixChallenge{}
			case "closing first":
				first = close
			case "wrong previous":
				second.previous[0]++
			case "replayed":
				second.nonce = first.nonce
			case "out of order":
				second.nonce[0]++
			}
			expect := func(q writerPrefixChallenge, valid bool) {
				t.Helper()
				sig, err := fetch(ctx, q)
				if !valid {
					if err != ErrRecoveryRequired || sig != nil {
						t.Fatal("accepted invalid or repeated challenge")
					}
					return
				}
				if err != nil || !ed25519.Verify(pub, q.message(digest), sig) ||
					ed25519.Verify(pub, q.message(changed), sig) || ed25519.Verify(pub, []byte(digest), sig) {
					t.Fatal("response was not bound to the retained observation")
				}
			}
			expect(first, first == open)
			expect(second, name == "exact")
			before := roles
			expect(open, false)
			expect(close, false)
			if roles != before || name == "exact" && roles != "pq" {
				t.Fatal("reentered owner after final decision")
			}
		})
	}
	wrong := owner
	wrong[0] ^= 1
	check := func(context.Context, byte, [32]byte) bool { return true }
	if ins01StagedReply(wrong, key, digest, check) != nil || ins01StagedReply(owner, nil, digest, check) != nil ||
		ins01StagedReply(owner, key, hash(nil), check) != nil || ins01StagedReply(owner, key, digest, nil) != nil {
		t.Fatal("unbound signer or observation")
	}
}
