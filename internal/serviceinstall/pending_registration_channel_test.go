//go:build linux || darwin

package serviceinstall

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestPendingRegistrationChannelVector(t *testing.T) {
	// Public synthetic vector shared with test_release_n_ticket_channel.py.
	c := registrationChannel{pendingRegistration{plan: strings.Repeat("a", 64)}, strings.Repeat("b", 64), strings.Repeat("c", 64)}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	got, err := c.derive(key)
	if err != nil || hex.EncodeToString(got) != "cb6662780aad1a7057e4f5b5a8a03f2a4efed006b9eb8b7d405b2712f8d79db6" {
		t.Fatal("channel key derivation changed")
	}
}

func TestPendingRegistrationChannelApproval(t *testing.T) {
	for _, name := range []string{"valid", "other valid service plan", "different review", "swapped roles", "same peer", "malformed pin", "legacy frame", "invalid key"} {
		t.Run(name, func(t *testing.T) {
			a, p, config, dir := registrationFixture(t)
			c := registrationChannel{a, strings.Repeat("d", 64), strings.Repeat("e", 64)}
			key := bytes.Repeat([]byte{1}, 32)
			scoped, err := c.derive(key)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(scoped)
			ticket := bytes.Repeat([]byte("A"), 43)
			frame := registrationFrame(a, ticket, scoped)
			switch name {
			case "other valid service plan":
				p.ServerCA.SHA256 = hash(nil)
				p.Digest = planHash(p)
				if ValidatePlan(p) != nil {
					t.Fatal("invalid substitute plan")
				}
				c.registration.plan = p.Digest
			case "different review":
				c.registration.review = hash(nil)
			case "swapped roles":
				c.senderSHA256, c.receiverSHA256 = c.receiverSHA256, c.senderSHA256
			case "same peer":
				c.senderSHA256 = c.receiverSHA256
			case "malformed pin":
				c.receiverSHA256 = strings.ToUpper(c.receiverSHA256)
			case "legacy frame":
				frame = registrationFrame(a, ticket, key)
			case "invalid key":
				key = key[:31]
			}
			writes := 0
			err = c.consume(t.Context(), p, config, ticket, frame, key, registrationJournal(t, dir), func(inputFile) error { writes++; return nil })
			for _, buf := range [][]byte{ticket, frame, key} {
				if !bytes.Equal(buf, make([]byte, len(buf))) {
					t.Fatal("private buffer retained")
				}
			}
			if name == "valid" {
				if err != nil || writes != 1 {
					t.Fatal("valid handoff failed", err)
				}
				return
			}
			entries, readErr := os.ReadDir(dir)
			if !errors.Is(err, ErrRecoveryRequired) || writes != 0 || readErr != nil || len(entries) != 0 {
				t.Fatal("invalid handoff reached writer or journal", err)
			}
		})
	}
}
