package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUpgradeCurrentResponderLocked(t *testing.T) {
	for _, name := range []string{"initial", "after rollback", "unlocked", "shared", "other DATA", "custom scanner", "first replacement", "last replacement", "sign replacement", "sign pending", "sign rename", "first unlock", "sign unlock", "last unlock"} {
		t.Run(name, func(t *testing.T) {
			c := newLockedCatalogFixture(t, name)
			data, source := c.j.data, c.s
			node := source.NodeID
			nonce := [32]byte{3}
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
			reads, signs := 0, 0
			unlock := func() { journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN)) }
			replace := func() {
				path := data.Name() + "/service-install/complete.json"
				b, err := os.ReadFile(path)
				journalOK(t, err)
				journalOK(t, os.WriteFile(path+".new", b, 0600))
				journalOK(t, os.Rename(path+".new", path))
			}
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
					replace()
				case name == "first unlock" && reads == 1, name == "last unlock" && reads == 2:
					unlock()
				}
				return observe(ctx)
			}
			r.sign = func(ctx context.Context, msg []byte) ([]byte, error) {
				signs++
				switch name {
				case "sign replacement":
					replace()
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
				if err != nil || digest != head.digest() || got.Envelope != head.Envelope || reads != 2 || signs != 1 {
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
