//go:build linux && naturalretention

package guestfilestream

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// This opt-in test takes one command lifetime plus the full retention interval.
// Only wall-clock observations are passed to Sweep.
func TestNaturalSpoolRetentionAfterReopen(t *testing.T) {
	for _, action := range []string{ActionPut, ActionGet} {
		t.Run(action, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			e, root := engineFixture(t)
			payload := bytes.Repeat([]byte("abcd"), 1<<18)
			c := engineCommand("1", payload)
			target := filepath.Join(root, "workspace", c.Name)
			if action == ActionGet {
				d := preparedPut(t, e, c, payload)
				if _, err := e.Commit(ctx, c, d); err != nil {
					t.Fatal(err)
				}
				c = getCommand("2", c.Name)
				if _, err := e.Prepare(ctx, c); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(target, []byte("updated"), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				preparedPut(t, e, c, payload)
			}
			path := filepath.Join(journalDir(root, c.TransferID), "payload")
			original, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if err = e.Close(ctx); err != nil {
				t.Fatal(err)
			}
			e = reopen(t, root, c.AgentEpoch)
			boundary := c.ExpiresAt.Add(Retention)
			held := func() {
				t.Helper()
				now := time.Now()
				if !now.Before(boundary) {
					t.Fatal("missed pre-expiry observation")
				}
				if err := e.Sweep(ctx, now); err != nil {
					t.Fatal(err)
				}
				got, err := os.Lstat(path)
				if err != nil || !os.SameFile(original, got) {
					t.Fatal("spool replaced", err)
				}
				b, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(b, payload) {
					t.Fatal("spool changed", err)
				}
				if _, err := e.Prepare(ctx, engineCommand("3", []byte("next"))); !errors.Is(err, ErrCapacity) {
					t.Fatal("capacity hold", err)
				}
				t.Logf("same spool held at %s from boundary", time.Since(boundary))
			}
			held()
			time.Sleep(time.Until(boundary.Add(-10 * time.Second)))
			held()
			time.Sleep(time.Until(boundary))
			for range 2 {
				if err := e.Sweep(ctx, time.Now()); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("payload remains", err)
				}
				s, err := e.Lookup(ctx, c)
				if err != nil || s.State != "released" || !s.ValidFor(c) {
					t.Fatal("release receipt missing", err)
				}
			}
			if b, err := os.ReadFile(target); action == ActionGet {
				if err != nil || string(b) != "updated" {
					t.Fatal("workspace changed", err)
				}
			} else if !os.IsNotExist(err) {
				t.Fatal("staged upload published", err)
			}
			next := engineCommand("4", []byte("next"))
			preparedPut(t, e, next, []byte("next"))
			if _, err := e.Release(ctx, next); err != nil {
				t.Fatal(err)
			}
			t.Logf("released and capacity reused at %s from boundary", time.Since(boundary))
		})
	}
}
