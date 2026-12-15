package hostruntime

import (
	"context"
	"errors"
	"sync"
)

// Positions in profileArtifacts and the generation metric role table.
const (
	rootDiskRole = 3
	dataDiskRole = 4
)

var errDiskCheckAborted = errors.New("artifact verification did not return")

func verifyObservationDisks(ctx context.Context, p Profile) error {
	return joinDiskChecks(ctx, func(ctx context.Context, role int) error {
		a := p.RootFS
		if role == dataDiskRole {
			a = p.DataDisk
		}
		return verifyArtifact(generationArtifactContext(ctx, role), a, artifactLimit(p, a))
	})
}

// Root has priority, regardless of completion order. Its failure can
// cancel data, but a data failure must never mask a root failure. Wait
// for both workers before returning, even when the caller has canceled.
func joinDiskChecks(ctx context.Context, check func(context.Context, int) error) error {
	dataCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	results := [2]error{errDiskCheckAborted, errDiskCheckAborted}
	for i, workerCtx := range []context.Context{ctx, dataCtx} {
		wg.Go(func() {
			// A panic or Goexit leaves the default error. The helper's
			// coalescer cannot recover a panic on a worker goroutine.
			defer func() {
				_ = recover()
				if i == 0 && results[i] != nil {
					cancel()
				}
			}()
			results[i] = check(workerCtx, rootDiskRole+i)
		})
	}
	wg.Wait()
	for _, err := range results {
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}
