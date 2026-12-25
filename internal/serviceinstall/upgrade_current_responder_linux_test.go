package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"maps"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func lockedCurrentResponder(t *testing.T, c lockedCatalogFixture) (upgradeCurrentSource, upgradeCurrentResponder, string) {
	t.Helper()
	source := c.s
	head, _, err := source.current(t.Context())
	journalOK(t, err)
	var envelope signedUpgradeSnapshot
	if !canonicalUpgradeRecord(head.Envelope, &envelope) {
		t.Fatal("missing snapshot")
	}
	pub, key, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	source.Witness = pub
	head.Envelope = string(signUpgradeSnapshot(t, key, envelope.Snapshot))
	head.Signature = nil
	r := fixtureCurrentResponder(source, key, &head, nil)
	r.issuer = c.w.Key
	return source, r, head.Envelope
}

func replaceCurrentCompletion(t *testing.T, data *os.File) {
	t.Helper()
	path := data.Name() + "/service-install/complete.json"
	b, err := os.ReadFile(path)
	journalOK(t, err)
	journalOK(t, os.WriteFile(path+".new", b, 0600))
	journalOK(t, os.Rename(path+".new", path))
}

func TestUpgradeCurrentResponderLocked(t *testing.T) {
	for _, name := range []string{"initial", "after rollback", "unlocked", "shared", "other DATA", "custom scanner", "first replacement", "last replacement", "sign replacement", "sign pending", "sign rename", "first unlock", "sign unlock", "last unlock"} {
		t.Run(name, func(t *testing.T) {
			c := newLockedCatalogFixture(t, name)
			data := c.j.data
			node := c.s.NodeID
			nonce := [32]byte{3}
			source, r, envelope := lockedCurrentResponder(t, c)
			reads, signs := 0, 0
			unlock := func() { journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN)) }
			switch name {
			case "unlocked":
				unlock()
			case "shared":
				journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_SH))
			case "other DATA":
				data = newUpgradeJournal(t, 0).data
			case "custom scanner":
				r.scan = upgradeJournalScanner(data)
			}
			observe, sign := r.observe, r.sign
			r.observe = func(ctx context.Context) (upgradeCurrentReply, error) {
				reads++
				switch {
				case name == "first replacement" && reads == 1, name == "last replacement" && reads == 2:
					replaceCurrentCompletion(t, data)
				case name == "first unlock" && reads == 1, name == "last unlock" && reads == 2:
					unlock()
				}
				return observe(ctx)
			}
			r.sign = func(ctx context.Context, msg []byte) ([]byte, error) {
				signs++
				switch name {
				case "sign replacement":
					replaceCurrentCompletion(t, data)
				case "sign pending":
					journalOK(t, os.WriteFile(c.j.pending, nil, 0600))
				case "sign rename":
					moved := data.Name() + ".moved"
					journalOK(t, os.Rename(data.Name(), moved))
					t.Cleanup(func() { journalOK(t, os.Rename(moved, data.Name())) })
				case "sign unlock":
					unlock()
				}
				return sign(ctx, msg)
			}
			if name == "initial" || name == "after rollback" {
				source.Fetch = func(ctx context.Context, id string, n [32]byte) (upgradeCurrentReply, error) {
					return r.replyLocked(ctx, data, id, n)
				}
				got, digest, err := source.current(t.Context())
				if err != nil || digest != r.latest || got.Envelope != envelope || reads != 2 || signs != 1 {
					t.Fatalf("reads=%d signs=%d err=%v", reads, signs, err)
				}
				_, err = lockedUpgradeDataStamp(data)
				journalOK(t, err)
				return
			}
			got, err := r.replyLocked(t.Context(), data, node, nonce)
			if err != ErrRecoveryRequired || got.Envelope != "" || got.Proofs != nil || got.Signature != nil {
				t.Fatal("unexpected response", err)
			}
			wantReads, wantSigns := 1, 1
			switch name {
			case "unlocked", "shared", "other DATA", "custom scanner":
				wantReads, wantSigns = 0, 0
			case "first replacement", "first unlock":
				wantSigns = 0
			case "last replacement", "last unlock":
				wantReads = 2
			}
			if reads != wantReads || signs != wantSigns {
				t.Fatalf("reads=%d signs=%d", reads, signs)
			}
			if name == "unlocked" || name == "shared" || name == "first unlock" || name == "sign unlock" || name == "last unlock" {
				if _, err := lockedUpgradeDataStamp(data); err == nil {
					t.Fatal("responder acquired exclusive lock")
				}
			}
		})
	}
}

func TestUpgradeCurrentResponderJournal(t *testing.T) {
	for _, name := range []string{"initial", "after rollback", "between challenges", "second challenge drift"} {
		t.Run(name, func(t *testing.T) {
			c := newLockedCatalogFixture(t, name)
			source, r, _ := lockedCurrentResponder(t, c)
			data := c.j.data
			reads, signs, calls, replies := 0, 0, 0, 0
			observe, sign := r.observe, r.sign
			r.observe = func(ctx context.Context) (upgradeCurrentReply, error) {
				reads++
				head, err := observe(ctx)
				if name == "second challenge drift" && reads == 4 {
					// The signer already ran. Withhold its reply if the
					// final observation no longer matches the pinned proof.
					head.Proofs = []string{head.Proofs[0] + " "}
				}
				return head, err
			}
			r.sign = func(ctx context.Context, msg []byte) ([]byte, error) {
				signs++
				return sign(ctx, msg)
			}
			var first [32]byte
			source.Fetch = func(ctx context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
				calls++
				if nonce == [32]byte{} || nonce == first || calls > 2 {
					t.Fatal("expected two distinct fresh challenges")
				}
				if calls == 1 {
					first = nonce
				} else if name == "between challenges" {
					// Each response sees a stable journal. Only the caller
					// spans the replacement with byte-identical content.
					replaceCurrentCompletion(t, data)
				}
				reply, err := r.replyLocked(ctx, data, node, nonce)
				if name == "second challenge drift" && calls == 2 {
					if err != ErrRecoveryRequired || reply.Envelope != "" || reply.Proofs != nil || reply.Signature != nil {
						t.Fatal("expected empty refusal after drift", err)
					}
				} else {
					journalOK(t, err)
					replies++
				}
				return reply, err
			}
			used, err := source.readJournal(t.Context(), data)
			wantReplies := 2
			if name == "second challenge drift" {
				wantReplies = 1
			}
			if calls != 2 || reads != 4 || signs != 2 || replies != wantReplies {
				t.Fatalf("calls=%d reads=%d signs=%d replies=%d", calls, reads, signs, replies)
			}
			if name == "initial" || name == "after rollback" {
				journalOK(t, err)
				if used == nil || !maps.Equal(used, c.f.e.Consumed) {
					t.Fatal("unexpected journal consumption")
				}
			} else if err != ErrRecoveryRequired || used != nil {
				t.Fatal("expected refusal without consumption", err)
			}
			_, err = lockedUpgradeDataStamp(data)
			journalOK(t, err)
		})
	}
}
