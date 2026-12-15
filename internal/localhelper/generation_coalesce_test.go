package localhelper

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math/rand"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/telemetry"
)

const coalesceWait = 10 * time.Second

type validationOutcome struct {
	err    error
	panic  bool
	goexit bool
}

// scriptedValidation is one validation run of the fake observer. The test
// decides when and how it ends.
type scriptedValidation struct {
	n        int
	ctx      context.Context
	release  chan validationOutcome
	returned chan struct{}
}

type validationScript struct {
	count  atomic.Int64
	starts chan *scriptedValidation
}

func newValidationScript() *validationScript {
	return &validationScript{starts: make(chan *scriptedValidation, 128)}
}

func runTag(n int) string { return fmt.Sprintf("run-%d", n) }

func (s *validationScript) observe(ctx context.Context) (hostruntime.GenerationObservation, error) {
	v := &scriptedValidation{n: int(s.count.Add(1)), ctx: ctx, release: make(chan validationOutcome, 1), returned: make(chan struct{})}
	defer close(v.returned)
	s.starts <- v
	select {
	case o := <-v.release:
		if o.panic {
			panic("injected validation fault")
		}
		if o.goexit {
			runtime.Goexit()
		}
		if o.err != nil {
			return hostruntime.GenerationObservation{}, o.err
		}
		return hostruntime.GenerationObservation{SHA256: runTag(v.n)}, nil
	case <-ctx.Done():
		return hostruntime.GenerationObservation{}, ctx.Err()
	}
}

func (s *validationScript) next(t *testing.T) *scriptedValidation {
	t.Helper()
	select {
	case v := <-s.starts:
		return v
	case <-time.After(coalesceWait):
		t.Fatal("validation did not start")
		return nil
	}
}

func (s *validationScript) noStart(t *testing.T) {
	t.Helper()
	select {
	case v := <-s.starts:
		t.Fatalf("unexpected validation run %d started", v.n)
	case <-time.After(100 * time.Millisecond):
	}
}

type callResult struct {
	obs hostruntime.GenerationObservation
	err error
}

type coalesceHarness struct {
	c      *generationCoalescer
	script *validationScript
	regs   chan *generationRun
}

func newCoalesceHarness() *coalesceHarness {
	h := &coalesceHarness{script: newValidationScript(), regs: make(chan *generationRun, 128)}
	h.c = &generationCoalescer{observe: h.script.observe, registered: func(r *generationRun) { h.regs <- r }}
	return h
}

func (h *coalesceHarness) call(ctx context.Context) <-chan callResult {
	out := make(chan callResult, 1)
	go func() {
		obs, err := h.c.observeFresh(ctx)
		out <- callResult{obs, err}
	}()
	return out
}

// registered waits until k more callers are registered on a run.
func (h *coalesceHarness) registered(t *testing.T, k int) {
	t.Helper()
	for i := 0; i < k; i++ {
		select {
		case <-h.regs:
		case <-time.After(coalesceWait):
			t.Fatal("caller did not register")
		}
	}
}

func result(t *testing.T, ch <-chan callResult) callResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(coalesceWait):
		t.Fatal("caller did not return")
		return callResult{}
	}
}

func pending(t *testing.T, ch <-chan callResult) {
	t.Helper()
	select {
	case r := <-ch:
		t.Fatalf("caller returned early: %q %v", r.obs.SHA256, r.err)
	default:
	}
}

func success(t *testing.T, ch <-chan callResult, want int) {
	t.Helper()
	if r := result(t, ch); r.err != nil || r.obs.SHA256 != runTag(want) {
		t.Fatalf("got %q %v, want %s", r.obs.SHA256, r.err, runTag(want))
	}
}

// TestGenerationCoalescingNeverJoinsValidationStartedBeforeArrival is the
// freshness property: a request that arrives while a validation runs must not
// receive that validation's result, even though it is in flight and would
// succeed. It must receive a later run.
func TestGenerationCoalescingNeverJoinsValidationStartedBeforeArrival(t *testing.T) {
	h := newCoalesceHarness()
	a := h.call(context.Background())
	h.registered(t, 1)
	first := h.script.next(t)
	// Run 1 has started. B arrives now.
	b := h.call(context.Background())
	h.registered(t, 1)
	first.release <- validationOutcome{}
	success(t, a, 1)
	select {
	case r := <-b:
		t.Fatalf("request served by %q, a validation that started before it arrived (err %v)", r.obs.SHA256, r.err)
	case second := <-h.script.starts:
		pending(t, b)
		second.release <- validationOutcome{}
		success(t, b, 2)
	case <-time.After(coalesceWait):
		t.Fatal("neither a result nor a new validation")
	}
}

// TestGenerationCoalescingRunStartBoundary pins both edges of the pending run.
// It does not start while the current run is in flight, even though a caller
// is waiting for it. Once it has started, it is no longer joinable: a caller
// that registers after the start receives a later run, not the one that was
// promoted just before it arrived.
func TestGenerationCoalescingRunStartBoundary(t *testing.T) {
	h := newCoalesceHarness()
	a := h.call(context.Background())
	h.registered(t, 1)
	run1 := h.script.next(t)
	b := h.call(context.Background())
	h.registered(t, 1)
	// The pending run waits for run 1 to end.
	h.script.noStart(t)
	run1.release <- validationOutcome{}
	success(t, a, 1)
	run2 := h.script.next(t)
	// Run 2 is now in flight. C arrives after its start.
	c := h.call(context.Background())
	h.registered(t, 1)
	h.c.mu.Lock()
	joined := h.c.next == nil
	h.c.mu.Unlock()
	if joined {
		t.Fatal("caller arriving after run 2 started did not register on a pending run")
	}
	run2.release <- validationOutcome{}
	success(t, b, 2)
	select {
	case r := <-c:
		t.Fatalf("request served by %q, a validation that started before it arrived (err %v)", r.obs.SHA256, r.err)
	case run3 := <-h.script.starts:
		pending(t, c)
		run3.release <- validationOutcome{}
		success(t, c, 3)
	case <-time.After(coalesceWait):
		t.Fatal("neither a result nor a new validation")
	}
	h.script.noStart(t)
}

// TestGenerationCoalescingFreshnessUnderConcurrency checks the same property
// with a logical clock across many racing callers: every result comes from a
// run whose start tick is later than the caller's arrival tick.
func TestGenerationCoalescingFreshnessUnderConcurrency(t *testing.T) {
	var clock atomic.Int64
	var runs, active, overlaps atomic.Int64
	observe := func(ctx context.Context) (hostruntime.GenerationObservation, error) {
		if active.Add(1) > 1 {
			overlaps.Add(1)
		}
		defer active.Add(-1)
		start := clock.Add(1)
		runs.Add(1)
		time.Sleep(time.Duration(rand.Intn(500)) * time.Microsecond)
		return hostruntime.GenerationObservation{SHA256: strconv.FormatInt(start, 10)}, nil
	}
	coalesced := coalesceGeneration(observe)
	const callers, rounds = 32, 25
	var calls atomic.Int64
	var wg sync.WaitGroup
	errs := make(chan string, callers*rounds)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < rounds; j++ {
				time.Sleep(time.Duration(rand.Intn(300)) * time.Microsecond)
				arrival := clock.Add(1)
				obs, err := coalesced(context.Background())
				calls.Add(1)
				start, perr := strconv.ParseInt(obs.SHA256, 10, 64)
				if err != nil || perr != nil {
					errs <- fmt.Sprint(err, perr)
				} else if start <= arrival {
					errs <- fmt.Sprintf("arrival tick %d served by validation started at tick %d", arrival, start)
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	if overlaps.Load() != 0 {
		t.Errorf("%d validation runs overlapped another run", overlaps.Load())
	}
	t.Logf("%d calls, %d validation runs", calls.Load(), runs.Load())
}

// TestGenerationCoalescingReducesConcurrentValidations measures validation
// runs for N concurrent requests, without and with coalescing.
func TestGenerationCoalescingReducesConcurrentValidations(t *testing.T) {
	const n = 16
	// Without coalescing every request runs its own validation.
	before := newValidationScript()
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); before.observe(context.Background()) }()
	}
	for i := 0; i < n; i++ {
		before.next(t).release <- validationOutcome{}
	}
	wg.Wait()

	// With coalescing: one request starts a run, the other N-1 arrive during
	// it and share the next run.
	h := newCoalesceHarness()
	first := h.call(context.Background())
	h.registered(t, 1)
	run1 := h.script.next(t)
	rest := make([]<-chan callResult, 0, n-1)
	for i := 1; i < n; i++ {
		rest = append(rest, h.call(context.Background()))
	}
	h.registered(t, n-1)
	run1.release <- validationOutcome{}
	success(t, first, 1)
	h.script.next(t).release <- validationOutcome{}
	for _, ch := range rest {
		success(t, ch, 2)
	}
	h.script.noStart(t)
	if before.count.Load() != n || h.script.count.Load() != 2 {
		t.Fatalf("runs without %d, with %d", before.count.Load(), h.script.count.Load())
	}
	t.Logf("%d concurrent requests: %d validation runs without coalescing, %d with", n, before.count.Load(), h.script.count.Load())
}

// TestGenerationCoalescingNeverReusesCompletedValidation: sequential requests
// each get a new run; a completed result is never cached.
func TestGenerationCoalescingNeverReusesCompletedValidation(t *testing.T) {
	h := newCoalesceHarness()
	for i := 1; i <= 3; i++ {
		ch := h.call(context.Background())
		h.script.next(t).release <- validationOutcome{}
		success(t, ch, i)
	}
}

func TestGenerationCoalescingErrorReachesEveryJoinerWithoutStaleSuccess(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome validationOutcome
		want    error
	}{
		{"error", validationOutcome{err: hostruntime.ErrRecoveryRequired}, hostruntime.ErrRecoveryRequired},
		{"panic", validationOutcome{panic: true}, errGenerationValidationPanicked},
		{"goexit", validationOutcome{goexit: true}, errGenerationValidationPanicked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCoalesceHarness()
			a := h.call(context.Background())
			h.registered(t, 1)
			run1 := h.script.next(t)
			b, c := h.call(context.Background()), h.call(context.Background())
			h.registered(t, 2)
			run1.release <- validationOutcome{}
			success(t, a, 1)
			h.script.next(t).release <- tc.outcome
			for _, ch := range []<-chan callResult{b, c} {
				if r := result(t, ch); !errors.Is(r.err, tc.want) || r.obs.SHA256 != "" {
					t.Fatalf("joiner got %q %v, want %v and no observation", r.obs.SHA256, r.err, tc.want)
				}
			}
			// The failure is not cached either: the next caller runs afresh.
			d := h.call(context.Background())
			h.script.next(t).release <- validationOutcome{}
			success(t, d, 3)
		})
	}
}

// capturedLogs records log lines. When hold is set, the first line blocks the
// logging goroutine until hold is closed, after signaling entered.
type capturedLogs struct {
	mu      sync.Mutex
	lines   []string
	entered chan struct{}
	hold    chan struct{}
}

func (l *capturedLogs) logf(format string, args ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
	first := len(l.lines) == 1
	l.mu.Unlock()
	if first && l.hold != nil {
		close(l.entered)
		<-l.hold
	}
}

func (l *capturedLogs) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.lines...)
}

// TestGenerationCoalescingLogsAbnormalEndOnceAndReleasesEveryWaiter: a run
// whose validation panics or calls runtime.Goexit is logged exactly once, with
// the recovered value and the stack of the validation. Every caller still
// receives errGenerationValidationPanicked, and an ordinary error or success
// is not logged. The line is written after release: a logger that blocks (a
// stalled journald or stderr pipe) neither holds the run's callers nor wedges
// the coalescer.
func TestGenerationCoalescingLogsAbnormalEndOnceAndReleasesEveryWaiter(t *testing.T) {
	const operation = "0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name    string
		outcome validationOutcome
		want    []string
	}{
		{"disk panic", validationOutcome{err: &hostruntime.GenerationDiskFailure{Data: true, Panicked: true, Stack: []byte("data worker frames")}}, []string{"generation validation data disk worker panicked", "operation_id=" + operation, "data worker frames"}},
		{"disk goexit", validationOutcome{err: &hostruntime.GenerationDiskFailure{Stack: []byte("root worker frames")}}, []string{"generation validation root disk worker ended by runtime.Goexit", "operation_id=" + operation, "root worker frames"}},
		{"panic", validationOutcome{panic: true}, []string{`generation validation panicked: "injected validation fault"`, "operation_id=" + operation, "panic(", "(*validationScript).observe"}},
		{"goexit", validationOutcome{goexit: true}, []string{"generation validation ended by runtime.Goexit", "operation_id=" + operation, "runtime.Goexit(", "(*validationScript).observe"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := &capturedLogs{entered: make(chan struct{}), hold: make(chan struct{})}
			h := newCoalesceHarness()
			h.c.logf = logs.logf
			a := h.call(context.Background())
			h.registered(t, 1)
			run1 := h.script.next(t)
			// Three waiters register on the pending run. The first one's
			// context values, including its operation, become the run's.
			waiters := []<-chan callResult{h.call(telemetry.WithOperation(context.Background(), operation))}
			h.registered(t, 1)
			waiters = append(waiters, h.call(context.Background()), h.call(context.Background()))
			h.registered(t, 2)
			run1.release <- validationOutcome{}
			success(t, a, 1)
			h.script.next(t).release <- tc.outcome
			select {
			case <-logs.entered:
			case <-time.After(coalesceWait):
				t.Fatal("abnormal end was not logged")
			}
			// The logger is now held. Every waiter has its error anyway, and
			// fresh runs, an error and a success, are served meanwhile.
			for _, ch := range waiters {
				if r := result(t, ch); !errors.Is(r.err, errGenerationValidationPanicked) || r.obs.SHA256 != "" {
					t.Fatalf("waiter got %q %v, want %v and no observation", r.obs.SHA256, r.err, errGenerationValidationPanicked)
				}
			}
			e := h.call(context.Background())
			h.script.next(t).release <- validationOutcome{err: hostruntime.ErrRecoveryRequired}
			if r := result(t, e); !errors.Is(r.err, hostruntime.ErrRecoveryRequired) {
				t.Fatalf("got %v, want %v", r.err, hostruntime.ErrRecoveryRequired)
			}
			f := h.call(context.Background())
			h.script.next(t).release <- validationOutcome{}
			success(t, f, 4)
			close(logs.hold)
			// A second line, or a line for an ordinary run, would be written
			// by now.
			time.Sleep(100 * time.Millisecond)
			lines := logs.snapshot()
			if len(lines) != 1 {
				t.Fatalf("logged %d lines, want exactly 1: %q", len(lines), lines)
			}
			for _, want := range tc.want {
				if !strings.Contains(lines[0], want) {
					t.Fatalf("log line lacks %q:\n%s", want, lines[0])
				}
			}
		})
	}
}

// TestBoundedPanicValueQuotesAndTruncates: the logged panic value is one
// quoted line, cut to maxLoggedPanicValue bytes of its text.
func TestBoundedPanicValueQuotesAndTruncates(t *testing.T) {
	if got := boundedPanicValue(errors.New("a\nforged line")); got != `"a\nforged line"` {
		t.Fatalf("got %s", got)
	}
	long := strings.Repeat("x", maxLoggedPanicValue+10)
	got := boundedPanicValue(long)
	if want := strconv.Quote(long[:maxLoggedPanicValue]) + fmt.Sprintf(" (truncated, %d bytes)", len(long)); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	if got := boundedPanicValue(strings.Repeat("y", maxLoggedPanicValue)); got != strconv.Quote(strings.Repeat("y", maxLoggedPanicValue)) {
		t.Fatalf("a value of exactly the bound was cut: %s", got)
	}
}

// TestGenerationCoalescingJoinerCancellationKeepsSharedRun cancels one caller
// of a shared run, before and after the run starts, including the caller whose
// context the run was created from. The run is not canceled and the others
// still receive its result.
func TestGenerationCoalescingJoinerCancellationKeepsSharedRun(t *testing.T) {
	for _, afterStart := range []bool{false, true} {
		t.Run(fmt.Sprintf("after_start=%v", afterStart), func(t *testing.T) {
			h := newCoalesceHarness()
			a := h.call(context.Background())
			h.registered(t, 1)
			run1 := h.script.next(t)
			ctxB, cancelB := context.WithCancel(context.Background())
			defer cancelB()
			b := h.call(ctxB) // first registrant of the pending run
			h.registered(t, 1)
			c := h.call(context.Background())
			h.registered(t, 1)
			var run2 *scriptedValidation
			if afterStart {
				run1.release <- validationOutcome{}
				success(t, a, 1)
				run2 = h.script.next(t)
			}
			cancelB()
			if r := result(t, b); !errors.Is(r.err, context.Canceled) {
				t.Fatalf("canceled caller got %q %v", r.obs.SHA256, r.err)
			}
			if !afterStart {
				run1.release <- validationOutcome{}
				success(t, a, 1)
				run2 = h.script.next(t)
			}
			if run2.ctx.Err() != nil {
				t.Fatal("shared run canceled by one caller")
			}
			pending(t, c)
			run2.release <- validationOutcome{}
			success(t, c, 2)
		})
	}
}

// TestGenerationCoalescingLastCallerCancellationStopsRun: when every caller of
// a started run has left, the run is canceled and the last caller returns only
// after it has stopped, as before coalescing.
func TestGenerationCoalescingLastCallerCancellationStopsRun(t *testing.T) {
	h := newCoalesceHarness()
	ctx, cancel := context.WithCancel(context.Background())
	a := h.call(ctx)
	run1 := h.script.next(t)
	cancel()
	r := result(t, a)
	if !errors.Is(r.err, context.Canceled) {
		t.Fatal(r.err)
	}
	select {
	case <-run1.returned:
	default:
		t.Fatal("last caller returned before its canceled validation stopped")
	}
	if run1.ctx.Err() == nil {
		t.Fatal("abandoned run not canceled")
	}
	b := h.call(context.Background())
	h.script.next(t).release <- validationOutcome{}
	success(t, b, 2)
}

// TestGenerationCoalescingAbandonedPendingRunNeverStarts: a pending run whose
// callers all left is dropped instead of validating for nobody.
func TestGenerationCoalescingAbandonedPendingRunNeverStarts(t *testing.T) {
	h := newCoalesceHarness()
	a := h.call(context.Background())
	h.registered(t, 1)
	run1 := h.script.next(t)
	ctx, cancel := context.WithCancel(context.Background())
	b := h.call(ctx)
	h.registered(t, 1)
	cancel()
	if r := result(t, b); !errors.Is(r.err, context.Canceled) {
		t.Fatal(r.err)
	}
	run1.release <- validationOutcome{}
	success(t, a, 1)
	h.script.noStart(t)
	c := h.call(context.Background())
	h.script.next(t).release <- validationOutcome{}
	success(t, c, 2)
}

func TestGenerationCoalescingRefusesEndedContextWithoutValidating(t *testing.T) {
	h := newCoalesceHarness()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.c.observeFresh(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	h.script.noStart(t)
	if coalesceGeneration(nil) != nil {
		t.Fatal("nil observer must stay nil (smoke profile disabled)")
	}
}

// TestCoalescedGenerationKeepsPerRequestOperationMetrics: operation metrics
// stay per request; only the validation work is shared.
func TestCoalescedGenerationKeepsPerRequestOperationMetrics(t *testing.T) {
	m := &hostruntime.GenerationMetrics{}
	h := newCoalesceHarness()
	measured := measuredGeneration(m, h.c.observeFresh)
	call := func(path string) <-chan callResult {
		out := make(chan callResult, 1)
		ctx := context.WithValue(context.Background(), generationOperationKey{}, generationMetricOperation(path))
		go func() { obs, err := measured(ctx); out <- callResult{obs, err} }()
		return out
	}
	heartbeat := call("/v1/linux-smoke/generation")
	h.registered(t, 1)
	run1 := h.script.next(t)
	var requests []<-chan callResult
	for i := 0; i < 3; i++ {
		requests = append(requests, call("/v1/linux-runtime/pty"))
	}
	h.registered(t, 3)
	run1.release <- validationOutcome{}
	success(t, heartbeat, 1)
	h.script.next(t).release <- validationOutcome{}
	for _, ch := range requests {
		success(t, ch, 2)
	}
	s := m.Snapshot()
	if s.Operations[0].Count != 1 || s.Operations[0].Outcomes[0] != 1 || s.Operations[3].Count != 3 || s.Operations[3].Outcomes[0] != 3 || s.Active != 0 || s.MaxActive != 4 {
		t.Fatalf("operation metrics %+v active %d max %d", s.Operations, s.Active, s.MaxActive)
	}
	if h.script.count.Load() != 2 {
		t.Fatal(h.script.count.Load())
	}
}

// TestServeCoalescesProfileGenerationValidation keeps the helper's only fresh
// profile validation behind the shared coalescer, so the public observation,
// runtime requests and reboot preparation cannot overlap or bypass it.
func TestServeCoalescesProfileGenerationValidation(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	found := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		var stack []ast.Node
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "ObserveGenerationWithPolicy" {
				return true
			}
			found++
			if !wrappedByCoalescer(stack) {
				t.Errorf("%s: ObserveGenerationWithPolicy is not inside a function passed to coalesceGeneration", fset.Position(call.Pos()))
			}
			return true
		})
	}
	if found == 0 {
		t.Fatal("no profile generation validation found")
	}
}

func wrappedByCoalescer(stack []ast.Node) bool {
	for i := len(stack) - 1; i > 0; i-- {
		lit, ok := stack[i].(*ast.FuncLit)
		if !ok {
			continue
		}
		call, ok := stack[i-1].(*ast.CallExpr)
		if !ok {
			return false
		}
		id, ok := call.Fun.(*ast.Ident)
		return ok && id.Name == "coalesceGeneration" && len(call.Args) == 1 && call.Args[0] == lit
	}
	return false
}

// TestGenerationCoalescingMeasurement logs validation runs and elapsed time for
// N concurrent callers with a CPU-bound fake validation (SHA-256 over 32 MiB).
// It asserts only the bound that never depends on scheduling.
func TestGenerationCoalescingMeasurement(t *testing.T) {
	buf := make([]byte, 8<<20)
	measure := func(n int, wrap func(generationOperation) generationOperation) (int64, time.Duration) {
		var runs atomic.Int64
		observe := wrap(func(context.Context) (hostruntime.GenerationObservation, error) {
			runs.Add(1)
			for i := 0; i < 4; i++ {
				sha256.Sum256(buf)
			}
			return hostruntime.GenerationObservation{}, nil
		})
		start := time.Now()
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); observe(context.Background()) }()
		}
		wg.Wait()
		return runs.Load(), time.Since(start)
	}
	identity := func(o generationOperation) generationOperation { return o }
	for _, n := range []int{2, 8} {
		beforeRuns, beforeElapsed := measure(n, identity)
		afterRuns, afterElapsed := measure(n, coalesceGeneration)
		if beforeRuns != int64(n) || afterRuns < 1 || afterRuns > int64(n) {
			t.Fatal(beforeRuns, afterRuns)
		}
		t.Logf("N=%d concurrent: without coalescing %d runs in %v; with %d runs in %v", n, beforeRuns, beforeElapsed.Round(time.Millisecond), afterRuns, afterElapsed.Round(time.Millisecond))
	}
}
