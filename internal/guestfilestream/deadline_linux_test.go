//go:build linux

package guestfilestream

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The deadline under test is the command's ExpiresAt: an absolute wall-clock
// instant fixed when the command is built, before Prepare. Setup (Prepare and
// the stream call's own journal inspection and freshness check) has to finish
// before it, and a loaded host can exceed any fixed setup budget. So setup
// time is kept out of the verdict: each attempt gets a budget, an attempt whose
// setup overran it (the command expired before the engine's I/O ever blocked on
// the owned endpoint) is discarded and retried with twice the budget, and only
// an attempt in which the engine's I/O was blocked on the endpoint when the
// deadline closed it is judged. That attempt is judged strictly; no assertion
// depends on how fast the host runs.
const (
	deadlineFirstBudget = 250 * time.Millisecond
	deadlineMaxBudget   = 32 * time.Second
	// deadlineWatchdog bounds the wait past expiry. Only a broken engine (no
	// deadline, no close, no join) reaches it.
	deadlineWatchdog = 30 * time.Second
	// joinHold is how long the first Close of the endpoint is held open, so a
	// stream call that returns without joining that Close is caught.
	joinHold = 100 * time.Millisecond
	// clockSlack absorbs the difference between the monotonic timer behind the
	// context deadline and the wall-clock ExpiresAt it was derived from.
	clockSlack = 25 * time.Millisecond
)

// blockingEnd is an owned stream endpoint whose Read and Write block until it
// is closed. The first Close that finds I/O blocked is held until the test
// releases it, which makes the join observable.
type blockingEnd struct {
	entered, closed, hold chan struct{}
	mu                    sync.Mutex
	blocking              bool
	closeCalled           bool
	blockedAtClose        bool
	closedAt              time.Time
	closeReturned         atomic.Bool
	releaseOnce           sync.Once
}

func newBlockingEnd() *blockingEnd {
	return &blockingEnd{entered: make(chan struct{}), closed: make(chan struct{}), hold: make(chan struct{})}
}
func (b *blockingEnd) block() error {
	b.mu.Lock()
	if b.closeCalled {
		b.mu.Unlock()
		return io.ErrClosedPipe
	}
	if !b.blocking {
		b.blocking = true
		close(b.entered)
	}
	b.mu.Unlock()
	<-b.closed
	return io.ErrClosedPipe
}
func (b *blockingEnd) Read([]byte) (int, error)  { return 0, b.block() }
func (b *blockingEnd) Write([]byte) (int, error) { return 0, b.block() }
func (b *blockingEnd) Close() error {
	b.mu.Lock()
	if b.closeCalled {
		b.mu.Unlock()
		return nil
	}
	b.closeCalled = true
	b.closedAt = time.Now()
	b.blockedAtClose = b.blocking
	close(b.closed)
	b.mu.Unlock()
	if b.blockedAtClose {
		<-b.hold
	}
	b.closeReturned.Store(true)
	return nil
}

// release lets a held Close return; a failed test must not leave the engine's
// join waiting on it.
func (b *blockingEnd) release() { b.releaseOnce.Do(func() { close(b.hold) }) }

// expired reports whether at is at or past the command's deadline.
func expired(c Command, at time.Time) bool { return !at.Before(c.ExpiresAt.Add(-clockSlack)) }

// deadlineClosesBlockedEnd runs attempts with growing budgets until one blocks
// the engine's I/O on the endpoint before the command expires, then proves the
// deadline closed that blocked endpoint, the stream call joined the close
// before returning, and it returned want. attempt reports ok=false only for a
// setup that overran its budget; it fails the test for anything else.
func deadlineClosesBlockedEnd(t *testing.T, want error, attempt func(budget time.Duration) (c Command, op func(*blockingEnd) error, ok bool)) Command {
	t.Helper()
	for budget := deadlineFirstBudget; budget <= deadlineMaxBudget; budget *= 2 {
		c, op, ok := attempt(budget)
		if !ok {
			t.Logf("setup overran a %v budget; retrying", budget)
			continue
		}
		end := newBlockingEnd()
		type result struct {
			err    error
			joined bool
			at     time.Time
		}
		done := make(chan result, 1)
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			err := op(end)
			done <- result{err, end.closeReturned.Load(), time.Now()}
		}()
		// After a failure, unblock the endpoint and let the stream call return
		// its operation slot, so the engine fixture's Close does not hang on a
		// broken engine. Cleanups run last-in first-out: this runs before it.
		t.Cleanup(func() {
			end.release()
			end.Close()
			select {
			case <-finished:
			case <-time.After(deadlineWatchdog):
				t.Error("stream call still running at cleanup")
			}
		})
		watchdog := time.NewTimer(time.Until(c.ExpiresAt) + deadlineWatchdog)
		select {
		case r := <-done:
			watchdog.Stop()
			if r.err == nil {
				t.Fatal("blocking owned endpoint completed")
			}
			// Once the I/O has blocked, only the test's release lets a stream
			// call that joins the held Close return. Returning here means the
			// call did not join it; that is judged, never retried.
			select {
			case <-end.entered:
				t.Fatal("stream call returned while its blocked endpoint's close was held", r.err)
			default:
			}
			if !expired(c, r.at) {
				t.Fatal("owned stream failed before blocking and before its deadline", r.err)
			}
			t.Logf("command expired before the owned stream blocked under a %v budget; retrying", budget)
			continue
		case <-end.entered:
		case <-watchdog.C:
			t.Fatal("owned stream neither blocked nor returned")
		}
		select {
		case <-end.closed:
		case <-watchdog.C:
			t.Fatal("deadline did not close the blocked owned endpoint")
		}
		watchdog.Stop()
		end.mu.Lock()
		blocked, closedAt := end.blockedAtClose, end.closedAt
		end.mu.Unlock()
		if !blocked {
			t.Fatal("endpoint closed before its I/O blocked")
		}
		if !expired(c, closedAt) {
			t.Fatal("blocked owned endpoint closed before the deadline", c.ExpiresAt.Sub(closedAt))
		}
		hold := time.NewTimer(joinHold)
		select {
		case r := <-done:
			hold.Stop()
			t.Fatal("stream call returned before closing its endpoint finished", r.err)
		case <-hold.C:
		}
		end.release()
		var r result
		select {
		case r = <-done:
		case <-time.After(deadlineWatchdog):
			t.Fatal("stream call did not return after its endpoint closed")
		}
		if !r.joined {
			t.Fatal("stream call did not join the deadline close")
		}
		if !errors.Is(r.err, want) {
			t.Fatal("deadline-closed stream returned", r.err, "want", want)
		}
		return c
	}
	t.Fatal("no attempt blocked the owned stream before its deadline, up to a budget of", deadlineMaxBudget)
	return Command{}
}

// releaseJoined releases c with a bounded wait for the operation slot, so a
// stream call that kept the slot fails instead of hanging.
func releaseJoined(t *testing.T, e *Engine, c Command) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), deadlineWatchdog)
	defer cancel()
	if _, err := e.Release(ctx, c); err != nil {
		t.Fatal("operation slot not joined/released", err)
	}
}

func TestEngineDeadlineClosesBlockedOwnedReadAndJoins(t *testing.T) {
	var e *Engine
	c := deadlineClosesBlockedEnd(t, io.ErrClosedPipe, func(budget time.Duration) (Command, func(*blockingEnd) error, bool) {
		e, _ = engineFixture(t)
		c := engineCommand("1", []byte("abc"))
		c.ExpiresAt = c.IssuedAt.Add(budget)
		if _, err := e.Prepare(context.Background(), c); err != nil {
			if expired(c, time.Now()) {
				return c, nil, false
			}
			t.Fatal(err)
		}
		return c, func(end *blockingEnd) error { _, err := e.Write(context.Background(), c, end); return err }, true
	})
	releaseJoined(t, e, c)
}

func TestEngineDeadlineClosesBlockedOwnedWriterAndJoins(t *testing.T) {
	var e *Engine
	var root string
	get := deadlineClosesBlockedEnd(t, ErrUncertain, func(budget time.Duration) (Command, func(*blockingEnd) error, bool) {
		e, root = engineFixture(t)
		c := engineCommand("1", []byte("abc"))
		d := preparedPut(t, e, c, []byte("abc"))
		if _, err := e.Commit(context.Background(), c, d); err != nil {
			t.Fatal(err)
		}
		get := engineCommand("2", nil)
		get.Action = ActionGet
		get.Size = 0
		get.ContentSHA256 = ""
		get.MaxBytes = MaxFileBytes
		get.IssuedAt = time.Now().UTC()
		get.ExpiresAt = get.IssuedAt.Add(budget)
		gd, err := e.Prepare(context.Background(), get)
		if err != nil {
			if expired(get, time.Now()) {
				return get, nil, false
			}
			t.Fatal(err)
		}
		return get, func(end *blockingEnd) error { _, err := e.Read(context.Background(), get, gd, end); return err }, true
	})
	releaseJoined(t, e, get)
	if _, err := os.Stat(filepath.Join(root, "workspace", get.Name)); err != nil {
		t.Fatal("release removed original source", err)
	}
}
