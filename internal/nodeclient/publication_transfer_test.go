package nodeclient

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPublicationTransferCanceledWaitDoesNotReleaseOwner(t *testing.T) {
	c := &Client{}
	owner, e := c.acquirePublicationTransfer(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	defer owner()
	ctx, cancel := context.WithCancel(context.Background())
	entered := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		close(entered)
		release, e := c.acquirePublicationTransfer(ctx)
		if release != nil {
			release()
		}
		result <- e
	}()
	<-entered
	// The general client mutex is available while a transfer waiter is blocked.
	unlocked := make(chan struct{})
	go func() { c.mu.Lock(); c.mu.Unlock(); close(unlocked) }()
	select {
	case <-unlocked:
	case <-time.After(time.Second):
		t.Fatal("wait held general mutex")
	}
	cancel()
	select {
	case e = <-result:
		if !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("wait ignored cancellation")
	}
	probe, stop := context.WithCancel(context.Background())
	stop()
	if release, e := c.acquirePublicationTransfer(probe); release != nil || !errors.Is(e, context.Canceled) {
		t.Fatal("canceled caller acquired", e)
	}
	if len(c.publicationTransfer.slot) != 1 {
		t.Fatal("wait cancellation released owner")
	}
	owner()
	owner() // duplicate cleanup cannot steal a later owner's token
	next, e := c.acquirePublicationTransfer(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	owner()
	if len(c.publicationTransfer.slot) != 1 {
		t.Fatal("old release stole new ownership")
	}
	next()
}
func TestPublicationTransferConcurrentPublishVerifyImportShareOneSlot(t *testing.T) {
	c := &Client{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var active, peak atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			release, e := c.acquirePublicationTransfer(ctx)
			if e != nil {
				t.Error(e)
				return
			}
			n := active.Add(1)
			for old := peak.Load(); n > old; old = peak.Load() {
				if peak.CompareAndSwap(old, n) {
					break
				}
			}
			if n != 1 {
				t.Error("overlapping bulk work")
			}
			active.Add(-1)
			release()
		}()
	}
	close(start)
	wg.Wait()
	if peak.Load() != 1 || active.Load() != 0 || len(c.publicationTransfer.slot) != 0 {
		t.Fatal("invalid final transfer state")
	}
}
func TestPublicationTransferDeadlineAndNilContext(t *testing.T) {
	c := &Client{}
	if release, e := c.acquirePublicationTransfer(nil); release != nil || e == nil {
		t.Fatal("nil context accepted")
	}
	owner, e := c.acquirePublicationTransfer(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	defer owner()
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if release, e := c.acquirePublicationTransfer(ctx); release != nil || !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
}
