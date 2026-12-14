package nodeclient

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Exercise the sweep's real cooldown and slot under virtual time. A wait
// alone is not a backend attempt. Once attempted, even failure must back off.
func TestPublicationMultipartSweepSlotCadence(t *testing.T) {
	for _, failure := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "open failure"}[failure], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := &Client{}
				release, err := c.acquirePublicationTransfer(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				defer release()
				var opens, closes int
				backend := &collectingTestBackend{publicationTestBackend: &publicationTestBackend{}}
				settings := publicationBackendSettings{Role: machines.PublicationRoleCollector, Open: func(context.Context) (snapshotpublication.Backend, func(), error) {
					opens++
					if failure {
						return nil, nil, errors.New("offline")
					}
					return backend, func() { closes++ }, nil
				}}
				run := func(ctx context.Context) error { return c.sweepPublicationMultipart(ctx, settings) }
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				if err := run(ctx); !errors.Is(err, context.DeadlineExceeded) || opens != 0 || len(c.publicationTransfer.slot) != 1 {
					t.Fatal("waiting sweep disturbed the owner", err, opens)
				}
				done := make(chan error, 1)
				go func() { done <- run(t.Context()) }()
				synctest.Wait()
				select {
				case err := <-done:
					t.Fatal("unattempted sweep was put on cooldown", err)
				default:
				}
				time.Sleep(time.Minute)
				release()
				if err := <-done; (err != nil) != failure || opens != 1 || len(c.publicationTransfer.slot) != 0 {
					t.Fatal("retry after transfer", err, opens)
				}
				time.Sleep(publicationMultipartInterval - time.Nanosecond)
				if err := run(t.Context()); err != nil || opens != 1 {
					t.Fatal("cooldown started while queued", err, opens)
				}
				time.Sleep(time.Nanosecond)
				if err := run(t.Context()); (err != nil) != failure || opens != 2 {
					t.Fatal("due sweep missed", err, opens)
				}
				want := 2
				if failure {
					want = 0
				}
				if closes != want || int(backend.multipart.Load()) != want {
					t.Fatal("sweep cleanup", closes, backend.multipart.Load())
				}
			})
		})
	}
}
