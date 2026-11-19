package localhelper

import (
	"context"
	"errors"
	"sync"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

var errGenerationValidationPanicked = errors.New("generation validation did not return")

// coalesceGeneration lets concurrent requests share one fresh generation
// validation without weakening the freshness rule: every caller receives the
// result of a validation that started at or after it arrived.
//
// At most one validation runs at a time. A caller that arrives while no
// validation runs starts one. A caller that arrives while one runs never joins
// it, because that run started before the caller arrived. It registers on the
// single pending run instead, which starts only when the current run ends, so
// after every registrant arrived. Results are never cached: once a run has
// ended, the next caller starts a new one, and an error reaches every caller
// registered on that run.
//
// A run uses the values of its first registrant's context, not that context's
// cancellation or deadline. A caller whose context ends stops waiting at once,
// and the run continues for the remaining callers. When the last caller of a
// run leaves, the run is canceled. If it had already started, that caller waits
// until it returns, as it did when it ran the validation itself. A run therefore
// never outlives all of its callers by more than its cancellation response, and
// the callers' own timeouts still bound it. A pending run whose callers all
// leave never starts.
//
// Callers share the returned observation. Its pointer fields must be treated
// as read-only.
func coalesceGeneration(observe generationOperation) generationOperation {
	if observe == nil {
		return nil
	}
	return (&generationCoalescer{observe: observe}).observeFresh
}

type generationCoalescer struct {
	observe generationOperation
	mu      sync.Mutex
	running *generationRun // started before any later arrival; never joinable
	next    *generationRun // pending; starts when running ends
	// registered is a test hook. It runs outside mu after a caller registers.
	registered func(*generationRun)
}

type generationRun struct {
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	waiters int
	result  hostruntime.GenerationObservation
	err     error
}

func (c *generationCoalescer) observeFresh(ctx context.Context) (hostruntime.GenerationObservation, error) {
	if err := ctx.Err(); err != nil {
		return hostruntime.GenerationObservation{}, err
	}
	c.mu.Lock()
	var run *generationRun
	if c.running == nil {
		run = newGenerationRun(ctx)
		c.running = run
		go c.execute(run)
	} else {
		if c.next == nil {
			c.next = newGenerationRun(ctx)
		}
		run = c.next
	}
	run.waiters++
	c.mu.Unlock()
	if c.registered != nil {
		c.registered(run)
	}
	select {
	case <-run.done:
		return run.result, run.err
	case <-ctx.Done():
		if c.leave(run) {
			<-run.done
		}
		return hostruntime.GenerationObservation{}, ctx.Err()
	}
}

func newGenerationRun(ctx context.Context) *generationRun {
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	return &generationRun{ctx: runCtx, cancel: cancel, done: make(chan struct{})}
}

// leave unregisters a caller. It reports whether that caller was the last one
// of a started run, which it has now canceled and must wait for.
func (c *generationCoalescer) leave(run *generationRun) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	run.waiters--
	if run.waiters > 0 {
		return false
	}
	run.cancel()
	if c.next == run {
		c.next = nil
		return false
	}
	return true
}

// execute runs one validation and then, under mu, publishes its outcome and
// starts the pending run. The defaults are what the run's callers receive when
// the validation does not return normally: a panic or runtime.Goexit ends the
// run as an error, never as an empty success, and never leaves running set.
// The validation runs on its own goroutine, where net/http's per-request
// recovery would no longer apply.
func (c *generationCoalescer) execute(run *generationRun) {
	result, err := hostruntime.GenerationObservation{}, errGenerationValidationPanicked
	defer func() {
		_ = recover() // a panic keeps the default error
		run.cancel()
		c.mu.Lock()
		defer c.mu.Unlock()
		run.result, run.err = result, err
		close(run.done)
		c.running = nil
		if next := c.next; next != nil {
			c.next = nil
			c.running = next
			go c.execute(next)
		}
	}()
	result, err = c.observe(run.ctx)
}
