package hostruntime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
)

// Positions in profileArtifacts and the generation metric role table.
const (
	rootDiskRole = 3
	dataDiskRole = 4
)

var errDiskCheckAborted = errors.New("artifact verification did not return")

// GenerationDiskFailure carries a worker stack to the generation coalescer.
// The panic value is never retained. The generic error omits diagnostics.
type GenerationDiskFailure struct {
	Data     bool
	Panicked bool
	Stack    []byte
}

func (*GenerationDiskFailure) Error() string { return errDiskCheckAborted.Error() }

// Capture only function names and source locations. Raw stack dumps can
// include arguments, and formatting the recovered value can invoke user code.
func diskWorkerStack() []byte {
	var pcs [64]uintptr
	n := runtime.Callers(2, pcs[:])
	frames := runtime.CallersFrames(pcs[:n])
	var buf bytes.Buffer
	for {
		frame, more := frames.Next()
		fmt.Fprintf(&buf, "%s\n\t%s:%d\n", frame.Function, filepath.Base(frame.File), frame.Line)
		if !more {
			return buf.Bytes()
		}
	}
}

func verifyObservationDisks(ctx context.Context, p Profile) error {
	return joinDiskChecks(ctx, profileDiskCheck(p))
}

func profileDiskCheck(p Profile) func(context.Context, int) error {
	return func(ctx context.Context, role int) error {
		a := p.RootFS
		if role == dataDiskRole {
			a = p.DataDisk
		}
		return verifyArtifact(generationArtifactContext(ctx, role), a, artifactLimit(p, a))
	}
}

// Root failure can cancel data. Wait for both workers before returning,
// even when the caller has canceled. Preserve both outcomes so callers
// that classify timeouts can exclude mixed failures.
func collectDiskChecks(ctx context.Context, check func(context.Context, int) error) [2]error {
	dataCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	var results [2]error
	for i, workerCtx := range []context.Context{ctx, dataCtx} {
		wg.Go(func() {
			// Only this worker can capture its stack before unwinding.
			returned := false
			defer func() {
				if p := recover(); p != nil || !returned {
					results[i] = &GenerationDiskFailure{Data: i == 1, Panicked: p != nil, Stack: diskWorkerStack()}
				}
				if i == 0 && results[i] != nil {
					cancel()
				}
			}()
			results[i] = check(workerCtx, rootDiskRole+i)
			returned = true
		})
	}
	wg.Wait()
	return results
}

// For generation and smoke checks, abnormal exits take priority, then
// root before data. Ordinary data errors never mask root failures.
func joinDiskChecks(ctx context.Context, check func(context.Context, int) error) error {
	results := collectDiskChecks(ctx, check)
	for _, err := range results {
		if _, abnormal := err.(*GenerationDiskFailure); abnormal {
			return err
		}
	}
	for _, err := range results {
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}
