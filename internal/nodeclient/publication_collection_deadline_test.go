package nodeclient

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

type timedCollectionBackend struct {
	*collectingTestBackend
	deadline time.Time
}

func (b *timedCollectionBackend) Delete(ctx context.Context, key string) error {
	b.deadline, _ = ctx.Deadline()
	return errInjectedDelete
}

// Setup and waiting for a slot must not give in-flight storage calls any of
// the final minute intended for a progress report. Use the actual deadline
// passed to the backend without waiting fourteen minutes.
func TestPublicationCollectionWorkBudget(t *testing.T) {
	for _, paused := range []bool{false, true} {
		t.Run(map[bool]string{false: "work deadline", true: "host resumed after expiry"}[paused], func(t *testing.T) {
			inner := &collectingTestBackend{publicationTestBackend: &publicationTestBackend{objects: map[string][]byte{}}}
			backend := &timedCollectionBackend{collectingTestBackend: inner}
			cp := &fakeCollectionCP{t: t}
			c, a, b := collectionScaleFixture(t, cp, backend, inner, func(w http.ResponseWriter, r *http.Request) {
				t.Error("unexpected request", r.URL.Path)
				http.Error(w, "unexpected", 400)
			})
			plan := scaleCollection(a, []snapshotpublication.ManifestRef{b}, false)
			cp.mu.Lock()
			cp.collection = &plan
			cp.mu.Unlock()
			prev := collectionWallClock
			defer func() { collectionWallClock = prev }()
			var started, openDeadline time.Time
			const budget = machines.PublicationCollectionRunLimit - machines.PublicationCollectionReportReserve
			collectionWallClock = func() time.Time {
				if started.IsZero() {
					started = time.Now()
					return started
				}
				if paused {
					return started.Add(budget)
				}
				return time.Now()
			}
			opens, closes := 0, 0
			settings := c.publicationBackend
			settings.Open = func(ctx context.Context) (snapshotpublication.Backend, func(), error) {
				opens++
				openDeadline, _ = ctx.Deadline()
				return backend, func() { closes++ }, nil
			}
			c.publicationMu.Lock()
			err := c.collectPublication(t.Context(), commandTestNode, settings, true)
			c.publicationMu.Unlock()
			cp.mu.Lock()
			attempts := cp.attempt
			cp.mu.Unlock()
			if err == nil || attempts != 1 || opens != closes || len(c.publicationTransfer.slot) != 0 {
				t.Fatal("collection did not stop cleanly", err, attempts, opens, closes)
			}
			if paused {
				if !errors.Is(err, errCollectionRunExpired) || opens != 0 {
					t.Fatal("opened backend after pause", opens, err)
				}
				return
			}
			if opens != 1 || openDeadline.IsZero() || openDeadline.After(started.Add(budget)) || !backend.deadline.Equal(openDeadline) {
				t.Fatal("storage budget from run start", openDeadline.Sub(started), backend.deadline.Sub(started))
			}
		})
	}
}
