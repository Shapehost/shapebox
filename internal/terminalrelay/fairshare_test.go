package terminalrelay

import (
	"context"
	"errors"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/noderelay"
	"github.com/coder/websocket"
)

// BRW-81: the node terminal relay's call window is shared per project, so one
// project's terminals cannot hold another project's call slot, and no refusal
// depends on another project's calls.

var (
	projA = strings.Repeat("a", 32)
	projB = strings.Repeat("b", 32)
	projC = strings.Repeat("c", 32)
)

// fairBroker is fixtureBroker with the default project share: one of the
// node's two call slots per project.
func fairBroker(t *testing.T) (*Broker, func() *websocket.Conn) {
	t.Helper()
	b, dial := fixtureBroker(t)
	if e := b.SetProjectPercent(DefaultProjectPercent); e != nil {
		t.Fatal(e)
	}
	return b, dial
}

// fakeNode runs requests like nodeclient's terminal relay: at most window at
// once, each answered after its project's delay. It records the most requests
// it ever held unanswered, in all and per project.
type fakeNode struct {
	mu                  sync.Mutex
	delay               func(project string) time.Duration
	running             map[string]int
	total, maxTotal     int
	maxRunning, served  map[string]int
	tooMany, wrongCount atomic.Int32
}

func newFakeNode(delay func(string) time.Duration) *fakeNode {
	return &fakeNode{delay: delay, running: map[string]int{}, maxRunning: map[string]int{}, served: map[string]int{}}
}

func (n *fakeNode) serve(ctx context.Context, c *websocket.Conn) {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		q, e := ReadRequest(ctx, c)
		if e != nil {
			return
		}
		project := requestProject(q)
		n.mu.Lock()
		n.running[project]++
		n.total++
		n.maxRunning[project] = max(n.maxRunning[project], n.running[project])
		n.maxTotal = max(n.maxTotal, n.total)
		if n.total > window {
			n.tooMany.Add(1)
		}
		d := n.delay(project)
		n.mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-time.After(d):
			case <-ctx.Done():
				return
			}
			// Counted out before the answer is written: the broker admits
			// another call only after it has read this answer.
			n.mu.Lock()
			n.running[project]--
			n.total--
			n.served[project]++
			n.mu.Unlock()
			WriteResponse(ctx, c, response(q))
		}()
	}
}

func (n *fakeNode) stats() (maxTotal int, maxRunning, served map[string]int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	m, s := map[string]int{}, map[string]int{}
	for k, v := range n.maxRunning {
		m[k] = v
	}
	for k, v := range n.served {
		s[k] = v
	}
	return n.maxTotal, m, s
}

// idle waits until the broker holds no call and no waiter.
func idle(t *testing.T, ctx context.Context, b *Broker, p *peer) {
	t.Helper()
	for {
		b.mu.Lock()
		count, pending, retired, queued := b.count, len(p.pending), len(p.retired), len(p.queue)
		b.mu.Unlock()
		if count == 0 && pending == 0 && retired == 0 && queued == 0 {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("broker not idle", count, pending, retired, queued)
		case <-time.After(time.Millisecond):
		}
	}
}

func TestSetProjectPercent(t *testing.T) {
	b := New(context.Background())
	defer b.Close()
	if b.share != 1 {
		t.Fatal("default share", b.share)
	}
	for percent, want := range map[int]int{1: 1, 49: 1, 50: 1, 99: 1, 100: 2} {
		if e := b.SetProjectPercent(percent); e != nil || b.share != want {
			t.Fatal(percent, b.share, e)
		}
	}
	if e := b.SetProjectPercent(100); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []int{0, -1, 101} {
		if b.SetProjectPercent(bad) == nil || b.share != 2 {
			t.Fatal("accepted", bad)
		}
	}
}

// A project at its share waits, unsent and unrefused, while another project's
// later call is written at once.
func TestBRW81ProjectAtShareWaitsWhileOtherProjectProceeds(t *testing.T) {
	b, dial := fairBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	call := func(project string) chan error {
		done := make(chan error, 1)
		go func() { _, e := b.Call(ctx, "node-a", projectRequest(t, project)); done <- e }()
		return done
	}
	a1 := call(projA)
	first, e := ReadRequest(ctx, c)
	if e != nil || requestProject(first) != projA {
		t.Fatal(e)
	}
	a2 := call(projA)
	waitQueued(t, ctx, b, p, 1)
	b1 := call(projB)
	second, e := ReadRequest(ctx, c)
	if e != nil || requestProject(second) != projB {
		t.Fatal("the other project's call was not written ahead of the waiting one", e)
	}
	if e = WriteResponse(ctx, c, response(second)); e != nil {
		t.Fatal(e)
	}
	if e = <-b1; e != nil {
		t.Fatal("other project", e)
	}
	select {
	case e = <-a2:
		t.Fatal("call beyond the project share ended while its project held its share", e)
	default:
	}
	if e = WriteResponse(ctx, c, response(first)); e != nil {
		t.Fatal(e)
	}
	if e = <-a1; e != nil {
		t.Fatal(e)
	}
	third, e := ReadRequest(ctx, c)
	if e != nil || requestProject(third) != projA || third.Sequence != 3 {
		t.Fatal("waiting call not written once its project's call was answered", e, third.Sequence)
	}
	if e = WriteResponse(ctx, c, response(third)); e != nil {
		t.Fatal(e)
	}
	if e = <-a2; e != nil {
		t.Fatal("waiting call", e)
	}
	idle(t, ctx, b, p)
}

// Waiting calls are admitted oldest first among the projects below their
// share: a later call of a project that is free never overtakes an older
// call of another free project.
func TestBRW81WaitingCallsAdmittedOldestFirst(t *testing.T) {
	b, dial := fairBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	call := func(project string) chan error {
		done := make(chan error, 1)
		go func() { _, e := b.Call(ctx, "node-a", projectRequest(t, project)); done <- e }()
		return done
	}
	a := call(projA)
	qa, _ := ReadRequest(ctx, c)
	cc := call(projC)
	qc, _ := ReadRequest(ctx, c)
	// The window is full: B waits first, then a second C call.
	b1 := call(projB)
	waitQueued(t, ctx, b, p, 1)
	c2 := call(projC)
	waitQueued(t, ctx, b, p, 2)
	// A's answer frees a slot. C is at its share, so B, the oldest, goes.
	WriteResponse(ctx, c, response(qa))
	if e := <-a; e != nil {
		t.Fatal(e)
	}
	qb, e := ReadRequest(ctx, c)
	if e != nil || requestProject(qb) != projB {
		t.Fatal("oldest waiting call not admitted first", e)
	}
	WriteResponse(ctx, c, response(qc))
	if e = <-cc; e != nil {
		t.Fatal(e)
	}
	qc2, e := ReadRequest(ctx, c)
	if e != nil || requestProject(qc2) != projC {
		t.Fatal(e)
	}
	WriteResponse(ctx, c, response(qb))
	WriteResponse(ctx, c, response(qc2))
	if e = <-b1; e != nil {
		t.Fatal(e)
	}
	if e = <-c2; e != nil {
		t.Fatal(e)
	}
	idle(t, ctx, b, p)
}

// One project driving many calls in tight loops never closes another
// project's calls, and the node never holds more than the project's share of
// its window for either.
func TestBRW81SaturatingProjectDoesNotRefuseAnother(t *testing.T) {
	b, dial := fairBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	node := newFakeNode(func(string) time.Duration { return 200 * time.Microsecond })
	go node.serve(ctx, c)
	span, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	var wg sync.WaitGroup
	var aCalls, bCalls atomic.Int32
	var mu sync.Mutex
	var failures []string
	loop := func(project string, pause time.Duration, n *atomic.Int32) {
		defer wg.Done()
		for span.Err() == nil {
			callCtx, done := context.WithTimeout(ctx, 2*time.Second)
			_, e := b.Call(callCtx, "node-a", projectRequest(t, project))
			done()
			if e != nil {
				mu.Lock()
				failures = append(failures, project[:1]+": "+e.Error())
				mu.Unlock()
				return
			}
			n.Add(1)
			time.Sleep(pause)
		}
	}
	for range 4 {
		wg.Add(1)
		go loop(projA, 0, &aCalls)
	}
	wg.Add(1)
	go loop(projB, 5*time.Millisecond, &bCalls)
	wg.Wait()
	if len(failures) != 0 {
		t.Fatal("calls failed", failures)
	}
	maxTotal, maxRunning, _ := node.stats()
	if aCalls.Load() < 50 || bCalls.Load() < 20 {
		t.Fatal("calls", aCalls.Load(), bCalls.Load())
	}
	if maxTotal > window || maxRunning[projA] > 1 || maxRunning[projB] > 1 || node.tooMany.Load() != 0 {
		t.Fatal("node held more than the shares", maxTotal, maxRunning)
	}
	idle(t, ctx, b, p)
}

// A project whose guest stalls its answers, and whose callers give up, holds
// only its share: its abandoned requests count until the node answers them,
// so another project's calls keep being written and answered at once.
func TestBRW81StalledProjectHoldsOnlyItsShare(t *testing.T) {
	b, dial := fairBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	node := newFakeNode(func(project string) time.Duration {
		if project == projA {
			return 400 * time.Millisecond
		}
		return 0
	})
	go node.serve(ctx, c)
	span, stop := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer stop()
	var wg sync.WaitGroup
	var bad atomic.Value
	var slowest atomic.Int64
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for span.Err() == nil {
				callCtx, done := context.WithTimeout(ctx, 50*time.Millisecond)
				_, e := b.Call(callCtx, "node-a", projectRequest(t, projA))
				done()
				if !errors.Is(e, ErrUnknown) && !errors.Is(e, ErrUnavailable) || errors.Is(e, ErrBusy) {
					bad.Store("stalled project: " + errString(e))
					return
				}
			}
		}()
	}
	calls := 0
	for span.Err() == nil {
		start := time.Now()
		callCtx, done := context.WithTimeout(ctx, time.Second)
		_, e := b.Call(callCtx, "node-a", projectRequest(t, projB))
		done()
		if e != nil {
			t.Fatal("other project", e)
		}
		slowest.Store(max(slowest.Load(), int64(time.Since(start))))
		calls++
		time.Sleep(5 * time.Millisecond)
	}
	wg.Wait()
	if v := bad.Load(); v != nil {
		t.Fatal(v)
	}
	maxTotal, maxRunning, served := node.stats()
	if maxRunning[projA] != 1 || maxTotal > window || served[projA] < 2 || calls < 20 {
		t.Fatal("stalled project share", maxTotal, maxRunning, served, calls)
	}
	// Each of B's calls found its slot free: none waited behind A's stall.
	if d := time.Duration(slowest.Load()); d > 300*time.Millisecond {
		t.Fatal("other project waited behind the stalled one", d)
	}
	idle(t, ctx, b, p)
}

func errString(e error) string {
	if e == nil {
		return "<nil>"
	}
	return e.Error()
}

// No refusal depends on another project: a call that finds the window held by
// other projects fails, at its bound, with the same fixed error as any call
// that found no slot; only a project's own waiting calls beyond
// maxProjectWaiting are refused busy, whatever other projects wait.
func TestBRW81RefusalsRevealNoOtherProject(t *testing.T) {
	b, dial := fairBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	held := func(project string) Request {
		go b.Call(ctx, "node-a", projectRequest(t, project))
		q, e := ReadRequest(ctx, c)
		if e != nil || requestProject(q) != project {
			t.Fatal(e)
		}
		return q
	}
	qa, qc := held(projA), held(projC)
	short := func(project string) error {
		callCtx, done := context.WithTimeout(ctx, 50*time.Millisecond)
		defer done()
		_, e := b.Call(callCtx, "node-a", projectRequest(t, project))
		return e
	}
	// B finds the window held by A and C: the fixed wait error, nothing
	// about who holds it.
	e := short(projB)
	if e != ErrWaitTimeout || strings.Contains(e.Error(), projA) || strings.Contains(e.Error(), projC) {
		t.Fatal("other projects' load", e)
	}
	// A at its share: its own call gets the very same error.
	if e = short(projA); e != ErrWaitTimeout {
		t.Fatal(e)
	}
	// A queues maxProjectWaiting calls; its next is refused busy, while B's
	// call (and C's) still only waits.
	waiting, stopWaiting := context.WithCancel(ctx)
	var wg sync.WaitGroup
	for range maxProjectWaiting {
		wg.Add(1)
		go func() { defer wg.Done(); b.Call(waiting, "node-a", projectRequest(t, projA)) }()
	}
	waitQueued(t, ctx, b, p, maxProjectWaiting)
	if e = short(projA); e != ErrBusy {
		t.Fatal("project beyond its own waiting bound", e)
	}
	for _, other := range []string{projB, projC} {
		if e = short(other); e != ErrWaitTimeout {
			t.Fatal("another project's waiting calls refused this one", e)
		}
	}
	stopWaiting()
	wg.Wait()
	waitQueued(t, ctx, b, p, 0)
	WriteResponse(ctx, c, response(qa))
	WriteResponse(ctx, c, response(qc))
	idle(t, ctx, b, p)
	// Once free, B's call is admitted.
	done := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", projectRequest(t, projB)); done <- e }()
	q, e := ReadRequest(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	WriteResponse(ctx, c, response(q))
	if e = <-done; e != nil {
		t.Fatal(e)
	}
}

// A call waiting on a connection that is replaced moves to the replacement.
func TestBRW81WaiterMovesToReplacementConnection(t *testing.T) {
	b, dial := fairBroker(t)
	first := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	old := currentPeer(t, b)
	a1 := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", projectRequest(t, projA)); a1 <- e }()
	q1, e := ReadRequest(ctx, first)
	if e != nil {
		t.Fatal(e)
	}
	a2 := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", projectRequest(t, projA)); a2 <- e }()
	waitQueued(t, ctx, b, old, 1)
	second := dial()
	q2, e := ReadRequest(ctx, second)
	if e != nil || requestProject(q2) != projA || q2.Sequence != 1 {
		t.Fatal("waiting call not moved to the replacement", e)
	}
	WriteResponse(ctx, second, response(q2))
	if e = <-a2; e != nil {
		t.Fatal(e)
	}
	WriteResponse(ctx, first, response(q1))
	if e = <-a1; e != nil {
		t.Fatal("draining connection's call", e)
	}
	b.mu.Lock()
	queued := len(old.queue)
	b.mu.Unlock()
	if queued != 0 {
		t.Fatal("waiter left on the replaced connection")
	}
}

// A waiting call fails at once, unsent, when its connection ends with no
// replacement, and when the broker closes.
func TestBRW81WaiterEndsWithConnection(t *testing.T) {
	b, dial := fairBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	go b.Call(ctx, "node-a", projectRequest(t, projA))
	if _, e := ReadRequest(ctx, c); e != nil {
		t.Fatal(e)
	}
	waiting := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", projectRequest(t, projA)); waiting <- e }()
	waitQueued(t, ctx, b, p, 1)
	c.CloseNow()
	select {
	case e := <-waiting:
		// The fixture is a discovery: unsent on a lost connection is
		// reconnecting, never the wait timeout.
		if !errors.Is(e, noderelay.ErrReconnecting) || errors.Is(e, ErrWaitTimeout) {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal("waiter kept after its connection ended")
	}
}

// Race: many projects, tight loops, random bounds and cancellations, a node
// with random delays. The node never holds more than the window, nor more
// than one call per project; every call ends; the broker ends idle.
func TestBRW81FairShareRace(t *testing.T) {
	b, dial := fairBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	node := newFakeNode(func(string) time.Duration {
		if rand.IntN(20) == 0 {
			return time.Duration(rand.IntN(30)) * time.Millisecond
		}
		return time.Duration(rand.IntN(300)) * time.Microsecond
	})
	go node.serve(ctx, c)
	projects := []string{}
	for i := range 6 {
		projects = append(projects, strings.Repeat(string(rune('a'+i)), 32))
	}
	span, stop := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer stop()
	var wg sync.WaitGroup
	var ok, failed atomic.Int32
	var unexpected atomic.Value
	for _, project := range projects {
		for range 3 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for span.Err() == nil {
					bound := time.Duration(1+rand.IntN(40)) * time.Millisecond
					callCtx, done := context.WithTimeout(ctx, bound)
					if rand.IntN(10) == 0 {
						go func() { time.Sleep(bound / 3); done() }()
					}
					_, e := b.Call(callCtx, "node-a", projectRequest(t, project))
					done()
					switch {
					case e == nil:
						ok.Add(1)
					case errors.Is(e, ErrUnknown), errors.Is(e, ErrWaitTimeout), errors.Is(e, ErrUnavailable):
						failed.Add(1)
					default:
						unexpected.Store(e)
					}
				}
			}()
		}
	}
	wg.Wait()
	if v := unexpected.Load(); v != nil {
		t.Fatal("unexpected failure", v)
	}
	maxTotal, maxRunning, _ := node.stats()
	for _, project := range projects {
		if maxRunning[project] > 1 {
			t.Fatal("project above its share on the node", project[:1], maxRunning[project])
		}
	}
	if maxTotal > window || node.tooMany.Load() != 0 || ok.Load() == 0 {
		t.Fatal("window", maxTotal, ok.Load(), failed.Load())
	}
	idle(t, ctx, b, p)
	if ended(p) {
		t.Fatal("connection ended")
	}
}

// admitLocked admits the oldest waiting call whose project is below its
// share; an older call whose own project is at its share does not hold a
// younger call of another project back.
func TestBRW81AdmitOrder(t *testing.T) {
	b := New(context.Background())
	defer b.Close()
	p := &peer{pending: map[string]*pending{}, retired: map[string]Request{}}
	wB, wD := &waiter{project: projB}, &waiter{project: projC}
	p.queue = []*waiter{wB, wD}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.admitLocked(p, wD) || !b.admitLocked(p, wB) {
		t.Fatal("younger call admitted ahead of an older free one")
	}
	// B holds its share: D goes first.
	p.retired["b1"] = projectRequest(t, projB)
	if !b.admitLocked(p, wD) || b.admitLocked(p, wB) {
		t.Fatal("an older call at its share held a younger call back")
	}
	// The window is full: nobody goes.
	p.retired["a1"] = projectRequest(t, projA)
	if b.admitLocked(p, wD) || b.admitLocked(p, wB) {
		t.Fatal("call admitted beyond the window")
	}
	// A call not in the queue is never admitted.
	delete(p.retired, "a1")
	if b.admitLocked(p, &waiter{project: projC}) {
		t.Fatal("unqueued call admitted")
	}
}

// The process-wide bound (maxCalls admitted calls over all nodes) also makes
// a call wait instead of refusing it.
func TestBRW81ProcessBoundWaits(t *testing.T) {
	b, dial := fairBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	b.mu.Lock()
	b.count = maxCalls
	b.mu.Unlock()
	done := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", projectRequest(t, projB)); done <- e }()
	waitQueued(t, ctx, b, p, 1)
	b.mu.Lock()
	b.count = maxCalls - 1
	b.notifyLocked()
	b.mu.Unlock()
	q, e := ReadRequest(ctx, c)
	if e != nil {
		t.Fatal("call not admitted below the process bound", e)
	}
	WriteResponse(ctx, c, response(q))
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	b.mu.Lock()
	count := b.count
	b.mu.Unlock()
	if count != maxCalls-1 {
		t.Fatal("count", count)
	}
}

// Round robin: a project with many waiting calls takes one slot per turn, so
// a third project's call is admitted after at most one admission per project
// queued ahead of it, not after every call those projects queued first.
func TestBRW81DeepQueueDoesNotStarveAnotherProject(t *testing.T) {
	b, dial := fairBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	var results []chan error
	call := func(project string) {
		done := make(chan error, 1)
		results = append(results, done)
		go func() { _, e := b.Call(ctx, "node-a", projectRequest(t, project)); done <- e }()
	}
	read := func() Request {
		t.Helper()
		q, e := ReadRequest(ctx, c)
		if e != nil {
			t.Fatal(e)
		}
		return q
	}
	call(projA)
	a1 := read()
	call(projB)
	b1 := read()
	queued := 0
	for _, project := range []string{projA, projB} {
		for range 4 {
			call(project)
			queued++
			waitQueued(t, ctx, b, p, queued)
		}
	}
	call(projC)
	waitQueued(t, ctx, b, p, queued+1)
	answer := func(q Request) {
		t.Helper()
		if e := WriteResponse(ctx, c, response(q)); e != nil {
			t.Fatal(e)
		}
	}
	answer(a1)
	a2 := read()
	answer(b1)
	b2 := read()
	answer(a2)
	next := read()
	order := requestProject(a2)[:1] + requestProject(b2)[:1] + requestProject(next)[:1]
	if order != "abc" {
		t.Fatal("admission order", order, "(the third project waited behind every queued call)")
	}
	answer(b2)
	answer(next)
	// Serve the rest; every call succeeds.
	go func() {
		for {
			q, e := ReadRequest(ctx, c)
			if e != nil {
				return
			}
			WriteResponse(ctx, c, response(q))
		}
	}()
	for i, done := range results {
		if e := <-done; e != nil {
			t.Fatal("call", i, e)
		}
	}
	idle(t, ctx, b, p)
}

// admittedLocked removes the admitted call and moves its project's other
// waiting calls, in order, behind every other project's.
func TestBRW81AdmittedRotatesProject(t *testing.T) {
	b := New(context.Background())
	defer b.Close()
	p := &peer{pending: map[string]*pending{}, retired: map[string]Request{}}
	a1, a2, b1, a3, c1 := &waiter{project: projA}, &waiter{project: projA}, &waiter{project: projB}, &waiter{project: projA}, &waiter{project: projC}
	p.queue = []*waiter{a1, a2, b1, a3, c1}
	b.mu.Lock()
	defer b.mu.Unlock()
	wake := b.wake
	b.admittedLocked(p, a1)
	want := []*waiter{b1, c1, a2, a3}
	if len(p.queue) != len(want) {
		t.Fatal("queue", len(p.queue))
	}
	for i := range want {
		if p.queue[i] != want[i] {
			t.Fatal("queue order at", i)
		}
	}
	select {
	case <-wake:
	default:
		t.Fatal("admission did not wake the waiting calls")
	}
	b.admittedLocked(p, c1)
	if len(p.queue) != 3 || p.queue[0] != b1 || p.queue[1] != a2 || p.queue[2] != a3 {
		t.Fatal("sole call of a project")
	}
}

// An admitted call that ends before it is written (here its writer wait
// times out) frees its slot to a waiting call at once, not at the next
// unrelated answer or at the waiter's own bound.
func TestBRW81UnwrittenCallFreesItsSlotAtOnce(t *testing.T) {
	b, dial := fairBroker(t)
	dial()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	// Hold the connection's writer: admitted calls wait for it, unsent.
	p.writeGate <- struct{}{}
	pendingCalls := func() int {
		b.mu.Lock()
		defer b.mu.Unlock()
		return len(p.pending)
	}
	short, stopShort := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stopShort()
	aDone := make(chan error, 1)
	go func() { _, e := b.Call(short, "node-a", projectRequest(t, projA)); aDone <- e }()
	bDone := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", projectRequest(t, projB)); bDone <- e }()
	for pendingCalls() != 2 {
		select {
		case <-ctx.Done():
			t.Fatal("calls not admitted")
		case <-time.After(time.Millisecond):
		}
	}
	cDone := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", projectRequest(t, projC)); cDone <- e }()
	waitQueued(t, ctx, b, p, 1)
	if e := <-aDone; !errors.Is(e, ErrUnavailable) {
		t.Fatal("unwritten call", e)
	}
	// C takes A's slot within a short bound, while B still waits to write.
	soon, stopSoon := context.WithTimeout(ctx, time.Second)
	defer stopSoon()
	waitQueued(t, soon, b, p, 0)
	if n := pendingCalls(); n != 2 {
		t.Fatal("pending", n)
	}
	// B and C end unsent at their bound, never stuck.
	cancel()
	for _, done := range []chan error{bDone, cDone} {
		select {
		case e := <-done:
			if !errors.Is(e, ErrUnavailable) {
				t.Fatal("unsent call", e)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("call stuck")
		}
	}
	<-p.writeGate
}

// A waiting call whose connection is cancelled before the broker removes it
// (a failed periodic identity check, the drain bound) fails unsent like a
// lost connection, never as the wait timeout (a stream would close
// node_timeout instead of node_unavailable).
func TestBRW81WaiterEndsWhenConnectionCancelled(t *testing.T) {
	b, dial := fairBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	go b.Call(ctx, "node-a", projectRequest(t, projA))
	if _, e := ReadRequest(ctx, c); e != nil {
		t.Fatal(e)
	}
	waiting := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", projectRequest(t, projA)); waiting <- e }()
	waitQueued(t, ctx, b, p, 1)
	// Cancelled while the broker is locked: the waiter sees its connection
	// end before remove can wake it.
	b.mu.Lock()
	p.cancel()
	time.Sleep(50 * time.Millisecond)
	b.mu.Unlock()
	select {
	case e := <-waiting:
		if !errors.Is(e, noderelay.ErrReconnecting) || errors.Is(e, ErrWaitTimeout) {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal("waiter kept after its connection was cancelled")
	}
}

// A waiting call that gives up wakes the calls behind it: a slot it was
// ahead for may now go to them.
func TestBRW81LeavingWaiterWakesOthers(t *testing.T) {
	projD := strings.Repeat("d", 32)
	b, dial := fairBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	// A and B fill the window; the node does not answer them.
	for _, project := range []string{projA, projB} {
		go b.Call(ctx, "node-a", projectRequest(t, project))
		if _, e := ReadRequest(ctx, c); e != nil {
			t.Fatal(e)
		}
	}
	quitCtx, quit := context.WithCancel(ctx)
	defer quit()
	go b.Call(quitCtx, "node-a", projectRequest(t, projC))
	waitQueued(t, ctx, b, p, 1)
	admitted := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", projectRequest(t, projD)); admitted <- e }()
	waitQueued(t, ctx, b, p, 2)
	// B's slot frees without a wake-up (as when C's departure races the
	// wake-up that freed it), so only C's departure can wake D.
	b.mu.Lock()
	for id, item := range p.pending {
		if requestProject(item.request) == projB {
			delete(p.pending, id)
			b.count--
			item.done <- result{err: ErrUnknown}
		}
	}
	b.mu.Unlock()
	quit()
	readCtx, readStop := context.WithTimeout(ctx, 2*time.Second)
	q, e := ReadRequest(readCtx, c)
	readStop()
	if e != nil || requestProject(q) != projD {
		t.Fatal("call behind a departed waiter not admitted", e)
	}
	if e = WriteResponse(ctx, c, response(q)); e != nil {
		t.Fatal(e)
	}
	if e = <-admitted; e != nil {
		t.Fatal(e)
	}
}
