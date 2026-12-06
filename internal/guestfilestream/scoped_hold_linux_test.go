//go:build linux

package guestfilestream

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

// BRW-80 (owner decision 2026-12-05): an uncertain PUT holds only its own
// transfer once its payload has left staging. Before that, it keeps the
// machine's staging allowance. Either way every operation on the uncertain
// transfer itself stays refused.
func TestScopedHoldUncertainPutFreesAllowanceOnlyAfterPayloadLeft(t *testing.T) {
	for _, tc := range []struct {
		step   string
		keep   func(int) int
		staged bool
	}{
		{"commit:publish", nil, true},
		{"committed.json:create", nil, false},
		{"committed.json:write", func(n int) int { return n / 2 }, false},
		{"committed.json:sync", nil, false},
		{"committed.json:rename", nil, false},
	} {
		t.Run(tc.step, func(t *testing.T) {
			e, root := engineFixture(t)
			ctx := context.Background()
			data := bytes.Repeat([]byte("u"), 8192)
			c := engineCommand("1", data)
			d := preparedPut(t, e, c, data)
			hit := false
			setFault(t, func(s string, n int) (int, error) {
				if s != tc.step || hit {
					return -1, nil
				}
				hit = true
				if tc.keep != nil {
					return tc.keep(n), errStop
				}
				return -1, errStop
			})
			if _, err := e.Commit(ctx, c, d); !hit || err == nil {
				t.Fatal("crash not reached", err)
			}
			fault = nil
			after := reopen(t, root, epochB)
			dir := journalDir(root, c.TransferID)
			target := filepath.Join(root, "workspace", c.Name)
			if exists(filepath.Join(dir, "payload")) != tc.staged || exists(target) == tc.staged {
				t.Fatal("fixture: payload staged", exists(filepath.Join(dir, "payload")), "published", exists(target))
			}
			next := commandAt("2", "next.bin", epochB, []byte("next"))
			nd, err := after.Prepare(ctx, next)
			if tc.staged {
				if !errors.Is(err, ErrCapacity) {
					t.Fatal("staged uncertain commit released the allowance", err)
				}
				return
			}
			if err != nil {
				t.Fatal("unstaged uncertain commit still holds the machine", err)
			}
			// The new transfer holds the allowance as usual: a third waits.
			third := commandAt("3", "third.bin", epochB, []byte("third"))
			if _, err = after.Prepare(ctx, third); !errors.Is(err, ErrCapacity) {
				t.Fatal("live transfer lost its hold", err)
			}
			if _, err = after.Write(ctx, next, io.NopCloser(bytes.NewReader([]byte("next")))); err != nil {
				t.Fatal(err)
			}
			if _, err = after.Commit(ctx, next, nd); err != nil {
				t.Fatal(err)
			}
			if _, err = after.Prepare(ctx, third); err != nil {
				t.Fatal("machine refused a transfer after the live one committed", err)
			}
			// Every integrity refusal of the uncertain transfer itself stays.
			for name, op := range map[string]func() error{
				"prepare": func() error { _, err := after.Prepare(ctx, c); return err },
				"write":   func() error { _, err := after.Write(ctx, c, io.NopCloser(bytes.NewReader(data))); return err },
				"commit":  func() error { _, err := after.Commit(ctx, c, d); return err },
				"release": func() error { _, err := after.Release(ctx, c); return err },
				"sweep":   func() error { return after.Sweep(ctx, c.ExpiresAt.Add(Retention)) },
			} {
				if err := op(); !errors.Is(err, ErrUncertain) {
					t.Fatal(name, "of the uncertain transfer not refused", err)
				}
			}
			if exists(filepath.Join(dir, "committed.json")) || !exists(filepath.Join(dir, "commit.json")) {
				t.Fatal("uncertain transfer resolved itself", names(t, dir))
			}
			if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, data) {
				t.Fatal("published file changed", err)
			}
		})
	}
}

// A torn commit.json leaves the journal for the quarantine; with the payload
// gone the publish may have happened. That transfer is refused typed, and the
// machine is not.
func TestScopedHoldTornCommitAfterPublishHoldsOnlyItself(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	data := []byte("torn after publish")
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	setFault(t, func(s string, n int) (int, error) {
		if s == "committed.json:create" {
			return -1, errStop
		}
		return -1, nil
	})
	if _, err := e.Commit(ctx, c, d); err == nil {
		t.Fatal("commit completed")
	}
	fault = nil
	if err := os.WriteFile(filepath.Join(journalDir(root, c.TransferID), "commit.json"), []byte(`{"command":{"version"`), 0600); err != nil {
		t.Fatal(err)
	}
	// The capacity check of another Prepare quarantines the torn record and
	// then finds the transfer holds no staging bytes.
	next := engineCommand("2", []byte("n"))
	next.Name = "n.bin"
	if _, err := e.Prepare(ctx, next); err != nil {
		t.Fatal("torn commit after publish holds the machine", err)
	}
	var j *JournalError
	if _, err := e.Prepare(ctx, c); !errors.As(err, &j) || j.Kind != JournalInconsistent || j.Entry != "commit.json" {
		t.Fatal("uncertain transfer not refused typed", err)
	}
}

// Without commit.json the transfer never published: a missing payload there is
// an inconsistent journal, named, and it still refuses the machine.
func TestScopedHoldNeedsCommitIntent(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	data := []byte("lost payload")
	c := engineCommand("1", data)
	preparedPut(t, e, c, data)
	if err := os.Remove(filepath.Join(journalDir(root, c.TransferID), "payload")); err != nil {
		t.Fatal(err)
	}
	next := engineCommand("2", []byte("n"))
	next.Name = "n.bin"
	var j *JournalError
	if _, err := e.Prepare(ctx, next); !errors.As(err, &j) || j.Kind != JournalInconsistent || j.TransferID != c.TransferID || j.Entry != "" || !IsJournalRepair(err) {
		t.Fatal("payload-less prepared transfer not a named repair", err)
	}
}

// Concurrent Prepares beside an unstaged uncertain transfer: the engine
// serializes them, exactly one new transfer takes the allowance, and the
// uncertain transfer never changes. Run with -race.
func TestScopedHoldConcurrentPreparesRace(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	data := []byte("race")
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	setFault(t, func(s string, n int) (int, error) {
		if s == "committed.json:create" {
			return -1, errStop
		}
		return -1, nil
	})
	if _, err := e.Commit(ctx, c, d); err == nil {
		t.Fatal("commit completed")
	}
	fault = nil
	before := tree(t, journalDir(root, c.TransferID))
	const n = 8
	var wg sync.WaitGroup
	won := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			x := engineCommand(fmt.Sprintf("%x", i+2), []byte("x"))
			x.Name = fmt.Sprintf("x%d.bin", i)
			if _, err := e.Prepare(ctx, x); err == nil {
				won <- x.TransferID
			} else if !errors.Is(err, ErrCapacity) {
				t.Error("unexpected refusal", err)
			}
			if st, err := e.Lookup(ctx, c); err != nil || st.State != "uncertain" {
				t.Error("uncertain transfer read as", st.State, err)
			}
		}(i)
	}
	wg.Wait()
	close(won)
	if len(won) != 1 {
		t.Fatal("transfers that took the allowance:", len(won))
	}
	if !reflect.DeepEqual(before, tree(t, journalDir(root, c.TransferID))) {
		t.Fatal("uncertain transfer changed")
	}
}

// Only a commit attempt frees the allowance: a release stopped before its
// receipt (payload already unlinked, released.json still pending) has no
// commit.json in the journal or the quarantine, so it keeps the allowance
// until its Release or the sweep finishes it.
func TestScopedHoldNeedsCommitAttempt(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	data := []byte("released halfway")
	c := engineCommand("1", data)
	preparedPut(t, e, c, data)
	setFault(t, func(s string, n int) (int, error) {
		if s == "released.json:rename" {
			return -1, errStop
		}
		return -1, nil
	})
	if _, err := e.Release(ctx, c); err == nil {
		t.Fatal("release completed")
	}
	fault = nil
	dir := journalDir(root, c.TransferID)
	if exists(filepath.Join(dir, "payload")) || !exists(filepath.Join(dir, "released.json.pending")) {
		t.Fatal("fixture", names(t, dir))
	}
	next := engineCommand("2", []byte("n"))
	next.Name = "n.bin"
	if _, err := e.Prepare(ctx, next); !errors.Is(err, ErrCapacity) {
		t.Fatal("an unfinished release freed the allowance", err)
	}
	if _, err := e.Release(ctx, c); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Prepare(ctx, next); err != nil {
		t.Fatal("machine refused after the release finished", err)
	}
}
