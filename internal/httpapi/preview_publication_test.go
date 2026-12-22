package httpapi

import (
	"context"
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
