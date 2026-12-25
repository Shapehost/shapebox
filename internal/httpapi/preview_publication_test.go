package httpapi

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestCustomerPublicationRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		p := &CustomerPublication{ctx: ctx, monitorDone: make(chan struct{})}
		var checks atomic.Int32
		go p.monitor(func(context.Context) bool {
			return checks.Add(1) == 3
		}, cancel)
		synctest.Wait()
		// Two misses, recovery, then two more misses must leave it live.
		for i := 1; i <= 5; i++ {
			time.Sleep(time.Second)
			synctest.Wait()
			if checks.Load() != int32(i) || ctx.Err() != nil {
				t.Fatalf("tick %d, checks %d, publication error %v", i, checks.Load(), ctx.Err())
			}
		}
		time.Sleep(time.Second)
		synctest.Wait()
		select {
		case <-p.monitorDone:
			if checks.Load() != 6 || ctx.Err() != context.Canceled || !p.ApprovalLost() {
				t.Fatal("sustained loss did not retire the publication", checks.Load(), ctx.Err())
			}
		default:
			t.Fatal("monitor survived three consecutive misses")
		}
	})
}

type publicationTestListener struct{ net.Listener }

func (publicationTestListener) Close() error { return nil }

func TestCustomerPublicationCancellation(t *testing.T) {
	// Go chooses randomly when both select cases are ready.
	for range 20 {
		testCustomerPublicationCancellation(t)
	}
}

func testCustomerPublicationCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		parent, stop := context.WithCancel(t.Context())
		defer stop()
		ctx, retire := context.WithCancelCause(parent)
		release := make(chan struct{})
		canceled := make(chan struct{})
		defer retire(nil)
		p := &CustomerPublication{ctx: ctx, cancel: func() { retire(nil) }, listener: publicationTestListener{}, monitorDone: make(chan struct{})}
		var checks atomic.Int32
		go p.monitor(func(check context.Context) bool {
			if checks.Add(1) != 1 {
				return false
			}
			<-check.Done()
			close(canceled)
			<-release
			return false
		}, retire)
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		if checks.Load() != 1 {
			t.Fatal("expected an in-flight approval check")
		}
		stop()
		<-canceled
		closed := make(chan error, 1)
		go func() { closed <- p.Close() }()
		// Hold the canceled check past the next tick. Both select cases
		// can be ready when the monitor regains control.
		time.Sleep(1500 * time.Millisecond)
		synctest.Wait()
		select {
		case <-closed:
			close(release)
			t.Fatal("Close returned before the approval check finished")
		default:
		}
		close(release)
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		select {
		case <-p.monitorDone:
			if p.ApprovalLost() || checks.Load() != 1 {
				t.Fatal("parent cancellation misclassified or retried")
			}
		default:
			t.Fatal("approval check survived parent cancellation")
		}
	})
}
