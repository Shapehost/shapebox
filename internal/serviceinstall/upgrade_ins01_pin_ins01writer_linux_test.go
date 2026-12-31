//go:build linux && integration && ins01vm && ins01cycle && ins01writer

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestINS01WriterPin(t *testing.T) {
	const wait = 2 * time.Second
	node, plan := strings.Repeat("a", 32), hash([]byte("reviewed pin test"))
	digest := hash([]byte("owned reservation"))
	for _, mode := range []string{"complete", "swapped-client", "wrong-plan", "republish", "replace", "cancel", "partial"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			dir := openIntentFixtureDir(t, rootFixture(t))
			archive := openIntentFixtureDir(t, rootFixture(t))
			p, err := startINS01Pin(ctx, node, plan, dir, archive)
			if err != nil {
				t.Fatal("pin fixture refused")
			}
			defer func() {
				if !p.closed.Load() && p.close(false) != nil {
					t.Error("pin cleanup failed")
				}
			}()
			c, _, ok := p.channels.prepare([32]byte{1}, upgradeJournalStamp{}, upgradeJournalStamp{})
			if !ok || c.publisher.Address == c.recovery.Address || c.publisher.Roots.Equal(c.recovery.Roots) {
				t.Fatal("missing separate custody channels")
			}
			if mode == "cancel" {
				// Leave the recovery handshake incomplete, then lose the parent.
				conn, err := net.DialTimeout("tcp4", c.recovery.Address, wait)
				if err != nil {
					t.Fatal("missing recovery listener")
				}
				defer conn.Close()
				cancel()
				select {
				case <-p.done:
				case <-time.After(wait):
					t.Fatal("custody server survived cancellation")
				}
				if p.close(false) != nil || p.complete {
					t.Fatal("canceled pin fixture completed")
				}
				return
			}
			writer := IntentPinClient{Node: node, Plan: plan, Open: c.publisher.OpenCustody}
			if mode == "swapped-client" {
				c.recovery.Identity = c.publisher.Identity
			}
			reader := IntentPinClient{Node: node, Plan: plan, Open: c.recovery.OpenCustody}
			if reader.Publish(ctx, hash([]byte("forbidden"))) != ErrRecoveryRequired {
				t.Fatal("recovery publication admitted")
			}
			names, err := os.ReadDir(dir.Name())
			if err != nil || len(names) != 0 {
				t.Fatal("rejected publication touched custody")
			}
			if mode == "swapped-client" {
				if p.close(true) != ErrRecoveryRequired {
					t.Fatal("counted an unauthenticated refusal")
				}
				return
			}
			if mode == "wrong-plan" {
				writer.Plan = hash([]byte("other plan"))
				if writer.Publish(ctx, digest) != ErrRecoveryRequired || p.close(true) != ErrRecoveryRequired {
					t.Fatal("accepted a different plan")
				}
				return
			}
			if writer.Publish(ctx, digest) != nil {
				t.Fatal("publication failed")
			}
			if mode == "republish" {
				if writer.Publish(ctx, hash(nil)) != ErrRecoveryRequired || p.close(true) != ErrRecoveryRequired {
					t.Fatal("publisher reused its authority")
				}
				stored := operatorPinStore{dir: dir, node: node, plan: plan, role: intentPin, syncFile: (*os.File).Sync}
				if got, err := stored.current(ctx); err != nil || got != digest {
					t.Fatal("first pin changed")
				}
				return
			}
			for i := range 10 {
				client := reader
				if i < 2 {
					client = writer
				}
				if got, err := client.Current(ctx); err != nil || got != digest {
					t.Fatal("pinned challenge failed")
				}
				if mode == "partial" && i == 8 {
					if p.close(true) != ErrRecoveryRequired {
						t.Fatal("missed final recovery challenge")
					}
					return
				}
			}
			if mode == "replace" {
				<-p.done
				name := filepath.Join(dir.Name(), plan+".intent.pin")
				raw, err := os.ReadFile(name)
				if err != nil || os.WriteFile(name+".copy", raw, 0600) != nil || os.Rename(name+".copy", name) != nil {
					t.Fatal("failed to replace synthetic pin")
				}
				if p.close(true) != ErrRecoveryRequired {
					t.Fatal("accepted a replaced pin")
				}
				return
			}
			if p.close(true) != nil || p.close(true) != ErrRecoveryRequired {
				t.Fatal("pin completion was not one-use")
			}
			for _, key := range []any{c.publisher.Identity.PrivateKey, c.recovery.Identity.PrivateKey,
				p.publisher.Identity.PrivateKey, p.reader.Identity.PrivateKey} {
				if !bytes.Equal(key.(ed25519.PrivateKey), make([]byte, ed25519.PrivateKeySize)) {
					t.Fatal("fixture key remained live")
				}
			}
		})
	}
}

func TestINS01WriterPinRoot(t *testing.T) {
	node, plan := strings.Repeat("b", 32), hash([]byte("plan"))
	ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	store := openIntentFixtureDir(t, rootFixture(t))
	local := openIntentFixtureDir(t, rootFixture(t))
	refuse := func(dir *os.File) {
		t.Helper()
		p, err := startINS01Pin(ctx, node, plan, dir, local)
		if p != nil {
			p.close(false)
		}
		if err != ErrRecoveryRequired || p != nil {
			t.Fatal("unprotected or reused store accepted")
		}
	}
	refuse(local)
	if store.Chmod(0755) != nil {
		t.Fatal("fixture mode")
	}
	refuse(store)
	if store.Chmod(0700) != nil || os.WriteFile(filepath.Join(store.Name(), "occupied"), []byte("prior"), 0600) != nil {
		t.Fatal("fixture setup")
	}
	refuse(store)
}
