package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/snapshotstore"
)

func TestPublicationPublishBackoffIsCapped(t *testing.T) {
	for failures, want := range map[int]time.Duration{0: 15 * time.Second, 1: 15 * time.Second, 2: 30 * time.Second, 3: time.Minute, 6: 8 * time.Minute, 7: 10 * time.Minute, 8: 10 * time.Minute, 1000: 10 * time.Minute} {
		if got := publicationPublishBackoff(failures); got != want {
			t.Errorf("backoff(%d) = %s, want %s", failures, got, want)
		}
	}
}

// callCountingBackend counts every backend call, can run a hook first, and
// refuses manifest PUTs while refuseManifest is set (chunks still store).
type callCountingBackend struct {
	snapshotpublication.Backend
	calls          atomic.Int32
	hook           func()
	refuseManifest atomic.Bool
	putError       error
}

func (b *callCountingBackend) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error {
	b.calls.Add(1)
	if b.hook != nil {
		b.hook()
	}
	if b.refuseManifest.Load() && strings.HasSuffix(key, "/manifest-v1.json") {
		if b.putError != nil {
			return b.putError
		}
		return errObjectStoreDown
	}
	return b.Backend.PutIfAbsent(ctx, key, body, size)
}
func (b *callCountingBackend) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	b.calls.Add(1)
	if b.hook != nil {
		b.hook()
	}
	return b.Backend.Open(ctx, key)
}

type publishBackoffFixture struct {
	c               *Client
	open            func()
	dir             string
	command         hostruntime.ExportCommand
	store           *outageBackend
	backend         *callCountingBackend
	reads, complete atomic.Int32
	drained         atomic.Int32
	collections     atomic.Int32
	cancel          atomic.Bool
	helperOverride  atomic.Pointer[hostruntime.ExportStatus]
	clockMu         sync.Mutex
	now             time.Time
}

func (f *publishBackoffFixture) advance(d time.Duration) {
	f.clockMu.Lock()
	f.now = f.now.Add(d)
	f.clockMu.Unlock()
}

// pass runs one worker pass and reports the backend calls and source reads
// it made.
func (f *publishBackoffFixture) pass(ctx context.Context) (error, int32, int32) {
	calls, reads := f.backend.calls.Load(), f.reads.Load()
	e := f.c.ReconcilePublications(ctx)
	return e, f.backend.calls.Load() - calls, f.reads.Load() - reads
}

func (f *publishBackoffFixture) failures() int {
	if r := f.c.publicationPublishFailures[f.command.PublicationID]; r != nil {
		return r.failures
	}
	return 0
}

// newPublishBackoffFixture: a publication whose manifest PUT is refused, so
// every byte pass fails after the chunks are stored (SNP-57).
func newPublishBackoffFixture(t *testing.T) *publishBackoffFixture {
	t.Helper()
	return newPublishBackoffFixtureForCommand(t, nodePublicationCommand())
}

func newPublishBackoffFixtureForCommand(t *testing.T, command hostruntime.ExportCommand) *publishBackoffFixture {
	t.Helper()
	f := &publishBackoffFixture{command: command, now: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)}
	raw, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(raw)
	if e != nil {
		t.Fatal(e)
	}
	f.store = &outageBackend{objects: map[string][]byte{}, downAfterPuts: -1}
	f.backend = &callCountingBackend{Backend: f.store}
	f.backend.refuseManifest.Store(true)
	cancellation := machines.PublicationCancellation{Command: command, CancelOperationID: strings.Repeat("9", 32), RequestedAt: time.Now().UTC()}
	var mu sync.Mutex
	var helper *hostruntime.ExportStatus
	var completion *machines.PublicationCompletion
	open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/publications/collection-next":
			f.collections.Add(1)
			json.NewEncoder(w).Encode(map[string]any{"collection_page": nil})
		case "/v1/nodes/publications/cancellation-next":
			json.NewEncoder(w).Encode(map[string]any{"cancellation": nil})
		case "/v1/nodes/publications/cancellation-get":
			var value *machines.PublicationCancellation
			if f.cancel.Load() {
				value = &cancellation
			}
			json.NewEncoder(w).Encode(map[string]any{"cancellation": value})
		case "/v1/nodes/publications/next":
			json.NewEncoder(w).Encode(map[string]any{"command": command})
		case "/v1/nodes/publications/authorize":
			var in struct {
				Scope string `json:"scope"`
			}
			json.NewDecoder(r.Body).Decode(&in)
			hash := command.SHA256()
			if in.Scope == executiongrant.SnapshotExportReleaseScope {
				mu.Lock()
				hash = completion.Decision.SHA256()
				mu.Unlock()
			}
			grant, e := signer.SignSnapshotExport(in.Scope, hash, command.NodeID, command.NodeGenerationSHA256, command.OperationID, time.Now().UTC())
			if e != nil {
				t.Error(e)
			}
			json.NewEncoder(w).Encode(machines.PublicationAuthorization{Grant: grant})
		case "/v1/nodes/publications/complete":
			f.complete.Add(1)
			var in machines.PublicationResult
			if json.NewDecoder(r.Body).Decode(&in) != nil || !in.Valid() {
				http.Error(w, "bad", 400)
				return
			}
			mu.Lock()
			completion = &machines.PublicationCompletion{PublicationID: command.PublicationID, OperationID: command.OperationID, CommandSHA256: command.SHA256(), State: "verified", Decision: hostruntime.ExportDecision{Version: 1, PublicationID: command.PublicationID, OperationID: command.OperationID, CommandSHA256: command.SHA256(), Outcome: "verified", ManifestSHA256: in.ManifestSHA256}, CompletedAt: time.Now().UTC()}
			reply := *completion
			mu.Unlock()
			json.NewEncoder(w).Encode(map[string]any{"completion": reply, "replayed": false})
		case "/v1/nodes/publications/released":
			mu.Lock()
			completion.State = "released"
			now := time.Now().UTC()
			completion.ReleasedAt = &now
			reply := *completion
			mu.Unlock()
			json.NewEncoder(w).Encode(map[string]any{"completion": reply, "replayed": false})
		case "/v1/nodes/publications/drained":
			f.drained.Add(1)
			http.Error(w, "drain acknowledgement unavailable", 503)
		default:
			t.Error("unexpected path", r.URL.Path)
			http.Error(w, "missing", 404)
		}
	}))
	f.dir = dir
	runtime := PublicationRuntime{
		Lookup: func(context.Context, string, hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error) {
			if o := f.helperOverride.Load(); o != nil {
				return *o, true, nil
			}
			mu.Lock()
			defer mu.Unlock()
			if helper == nil {
				return hostruntime.ExportStatus{}, false, nil
			}
			return *helper, true, nil
		},
		Begin: func(_ context.Context, _ string, c hostruntime.ExportCommand, _ executiongrant.Grant) (hostruntime.ExportStatus, error) {
			mu.Lock()
			defer mu.Unlock()
			status := hostruntime.ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "prepared"}
			helper = &status
			return status, nil
		},
		Reader: func(ctx context.Context, _ string, _ hostruntime.ExportCommand, role string, refresh func(context.Context) (executiongrant.Grant, error)) (io.ReaderAt, error) {
			return publicationTestReader{ctx, []byte(role), refresh, &f.reads}, nil
		},
		Release: func(_ context.Context, _ string, c hostruntime.ExportCommand, d hostruntime.ExportDecision, _ executiongrant.Grant) (hostruntime.ExportStatus, error) {
			mu.Lock()
			defer mu.Unlock()
			status := hostruntime.ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "released", Decision: &d}
			helper = &status
			return status, nil
		},
	}
	f.open = func() {
		f.c = open()
		t.Cleanup(f.c.Close)
		f.c.mu.Lock()
		f.c.cfg.PublicationReconciliation = true
		f.c.cfg.HelperSocket = "/tmp/test-helper"
		f.c.mu.Unlock()
		f.c.publicationPublishClock = func() time.Time {
			f.clockMu.Lock()
			defer f.clockMu.Unlock()
			return f.now
		}
		if e := f.c.SetPublicationBackend(machines.PublicationBackend{ID: command.BackendID, ConfigSHA256: command.BackendConfigSHA256, Scope: command.BackendScope, Enabled: true}, func(context.Context) (snapshotpublication.Backend, func(), error) {
			return f.backend, func() {}, nil
		}); e != nil {
			t.Fatal(e)
		}
		if err := f.c.SetPublicationRuntime(runtime); err != nil {
			t.Fatal(err)
		}
	}
	f.open()
	return f
}

// SNP-57: a publication that keeps failing after its chunks are stored is
// retried with a capped per-publication backoff, not on every 2 s pass. A
// deferred pass makes no backend call and no source read, still fails (the
// worker keeps reporting), and recovery after the window completes once.
func TestPublicationByteRetryBacksOffPerPublication(t *testing.T) {
	f := newPublishBackoffFixture(t)
	ctx := context.Background()
	e, calls, reads := f.pass(ctx)
	if e == nil || errors.Is(e, errPublicationPublishDeferred) || calls == 0 || reads == 0 {
		t.Fatalf("first pass: err=%v backend calls=%d source reads=%d", e, calls, reads)
	}
	if f.failures() != 1 {
		t.Fatal("first failure not recorded", f.failures())
	}
	for i, step := range []struct {
		advance time.Duration
		runs    bool
	}{{0, false}, {2 * time.Second, false}, {12 * time.Second, false}, {time.Second, true}, {29 * time.Second, false}, {time.Second, true}, {59 * time.Second, false}, {time.Second, true}} {
		f.advance(step.advance)
		e, calls, reads = f.pass(ctx)
		if e == nil {
			t.Fatal("pass succeeded while the manifest PUT is refused", i)
		}
		if !step.runs {
			if !errors.Is(e, errPublicationPublishDeferred) || calls != 0 || reads != 0 {
				t.Fatalf("step %d: deferred pass err=%v backend calls=%d source reads=%d", i, e, calls, reads)
			}
			continue
		}
		if errors.Is(e, errPublicationPublishDeferred) || calls == 0 || reads == 0 {
			t.Fatalf("step %d: retry after the backoff did not run: err=%v calls=%d reads=%d", i, e, calls, reads)
		}
	}
	if f.failures() != 4 || f.complete.Load() != 0 || f.store.manifestPresent() {
		t.Fatal("state while failing", f.failures(), f.complete.Load())
	}
	saved, e := readFileState(filepath.Join(f.dir, "publications", f.command.PublicationID+".json"))
	var state publicationState
	if e != nil || json.Unmarshal(saved, &state) != nil || !state.Intent || state.Result != nil {
		t.Fatal("journal must keep the intent without a result", e)
	}

	// Recovery: the fault clears, the next pass inside the window still
	// waits, and the first pass after it completes exactly once.
	f.backend.refuseManifest.Store(false)
	if e, calls, _ = f.pass(ctx); !errors.Is(e, errPublicationPublishDeferred) || calls != 0 {
		t.Fatal("pass inside the window", e, calls)
	}
	f.advance(publicationPublishBackoff(4))
	if e, _, _ = f.pass(ctx); e != nil {
		t.Fatal("pass after the window", e)
	}
	if _, ok := f.c.publicationPublishFailures[f.command.PublicationID]; ok {
		t.Fatal("failure record kept after success")
	}
	if e, _, _ = f.pass(ctx); e != nil {
		t.Fatal("idle pass", e)
	}
	records, e := f.c.readPublications(ctx)
	if e != nil || records[f.command.PublicationID].Released == nil || f.complete.Load() != 1 {
		t.Fatal("completion after recovery", e, f.complete.Load())
	}
}

// A deferred head must still check its receipt, but must not consume
// the only byte attempt. No additional export is admitted by this pass.
func TestPublicationDeferredHeadAllowsJournalProgress(t *testing.T) {
	for _, scenario := range []string{"success", "storage_full", "lookup_failure", "mixed_lookup_failure", "budget"} {
		t.Run(scenario, func(t *testing.T) {
			f := newPublishBackoffFixture(t)
			ctx := context.Background()
			save := func(cmd hostruntime.ExportCommand) {
				t.Helper()
				if err := f.c.savePublication(publicationState{Version: 1, Command: cmd, CommandSHA256: cmd.SHA256(), Intent: true}); err != nil {
					t.Fatal(err)
				}
			}
			save(f.command)
			// Two sleeping exports precede the eligible one. A fourth,
			// also eligible, must not start on the same pass.
			var sleepers []hostruntime.ExportCommand
			digits := []string{"1", "2", "f"}
			if scenario == "budget" {
				digits = []string{"0", "1", "2", "f"}
			}
			for _, digit := range digits {
				cmd := f.command
				cmd.PublicationID = strings.Repeat(digit, 32)
				cmd.OperationID = "7" + cmd.PublicationID[1:]
				cmd.SnapshotID = "8" + cmd.PublicationID[1:]
				cmd.Source.SnapshotID = cmd.SnapshotID
				save(cmd)
				if digit != "f" {
					sleepers = append(sleepers, cmd)
					f.c.publicationPublishFailed(cmd.PublicationID)
				}
			}
			rt := f.c.publicationRuntime
			lookup := rt.Lookup
			var probes int
			rt.Lookup = func(ctx context.Context, socket string, cmd hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error) {
				if cmd.PublicationID == f.command.PublicationID {
					return lookup(ctx, socket, cmd)
				}
				probes++
				if probes > len(sleepers) || cmd.PublicationID != sleepers[probes-1].PublicationID {
					t.Error("extra publication probed")
				}
				if scenario == "lookup_failure" || (scenario == "mixed_lookup_failure" && probes == 2) {
					return hostruntime.ExportStatus{}, false, errors.New("unavailable")
				}
				return hostruntime.ExportStatus{}, false, nil
			}
			if err := f.c.SetPublicationRuntime(rt); err != nil {
				t.Fatal(err)
			}
			f.backend.refuseManifest.Store(scenario == "storage_full")
			f.backend.putError = snapshotstore.ErrStorageFull
			err, calls, reads := f.pass(ctx)
			if scenario != "budget" && f.collections.Load() != 0 {
				t.Fatal("collection ran after a lookup failure or byte attempt")
			}
			if scenario == "mixed_lookup_failure" {
				if !errors.Is(err, errPublicationPublishDeferred) || !strings.Contains(err.Error(), "lookup unavailable") || probes != 2 || calls != 0 || reads != 0 {
					t.Fatal("lookup failure after deferral lost", err, probes, calls, reads)
				}
				return
			}
			if scenario == "lookup_failure" {
				if err == nil || errors.Is(err, errPublicationPublishDeferred) || probes != 1 || calls != 0 || reads != 0 {
					t.Fatal("lookup failure did not stop the pass", err, probes, calls, reads)
				}
				return
			}
			if scenario == "budget" {
				if !errors.Is(err, errPublicationPublishDeferred) || probes != 3 || calls != 0 || reads != 0 {
					t.Fatal("unbounded receipt pass", err, probes, calls, reads)
				}
				if f.collections.Load() != 1 || !f.c.publicationMultipartSweep.IsZero() {
					t.Fatal("expected one collection poll without an idle sweep")
				}
				err, calls, reads = f.pass(ctx)
				if err != nil || f.collections.Load() != 1 || probes != 3 || calls == 0 || reads == 0 || f.complete.Load() != 1 {
					t.Fatal("did not resume beyond sleeping probes", err, probes, calls, reads)
				}
				return
			}
			full := scenario == "storage_full"
			if !errors.Is(err, errPublicationPublishDeferred) || errors.Is(err, snapshotstore.ErrStorageFull) != full || probes != 2 || calls == 0 || reads == 0 {
				t.Fatal("wrong deferred pass accounting", err, probes, calls, reads)
			}
			records, err := f.c.readPublications(ctx)
			if err != nil || len(records) != 4 {
				t.Fatal("journal changed", err)
			}
			for _, cmd := range sleepers {
				s := records[cmd.PublicationID]
				retry := f.c.publicationPublishFailures[cmd.PublicationID]
				if !s.Intent || s.CommandSHA256 != cmd.SHA256() || s.Result != nil || retry == nil || retry.failures != 1 {
					t.Fatal("deferred identity or retry count changed")
				}
			}
			s := records[f.command.PublicationID]
			if full {
				if f.failures() != 1 || s.Result != nil || f.complete.Load() != 0 {
					t.Fatal("failed byte attempt was not retained")
				}
			} else if f.failures() != 0 || s.Released == nil || f.complete.Load() != 1 {
				t.Fatal("independent publication did not complete exactly once")
			}
		})
	}
}

// A cancellation is never delayed by the byte backoff: it is handled on the
// very next pass, inside the window, and the failure record is dropped.
func TestPublicationByteBackoffNeverDelaysCancellation(t *testing.T) {
	f := newPublishBackoffFixture(t)
	ctx := context.Background()
	if e, _, _ := f.pass(ctx); e == nil || f.failures() != 1 {
		t.Fatal("first pass", e)
	}
	if e, _, _ := f.pass(ctx); !errors.Is(e, errPublicationPublishDeferred) {
		t.Fatal("second pass not deferred", e)
	}
	f.cancel.Store(true)
	e, calls, reads := f.pass(ctx)
	if e == nil || errors.Is(e, errPublicationPublishDeferred) || f.collections.Load() != 1 || f.drained.Load() != 1 || calls != 0 || reads != 0 {
		t.Fatalf("cancellation inside the window: err=%v drained=%d calls=%d reads=%d", e, f.drained.Load(), calls, reads)
	}
	saved, e := readFileState(filepath.Join(f.dir, "publications", f.command.PublicationID+".json"))
	var state publicationState
	if e != nil || json.Unmarshal(saved, &state) != nil || state.Cancellation == nil || !state.Drained {
		t.Fatal("cancellation not journaled and drained inside the window", e)
	}
	if e, _, _ = f.pass(ctx); e == nil || f.drained.Load() != 2 {
		t.Fatal("cancellation acknowledgement not retried on the next pass", e, f.drained.Load())
	}
	if _, ok := f.c.publicationPublishFailures[f.command.PublicationID]; ok {
		t.Fatal("failure record kept for a canceled publication")
	}
}

// A pass whose context ends mid-publication (worker stopping, cancellation
// observed) is not a publication failure and does not defer the next pass.
func TestPublicationByteBackoffIgnoresCanceledPass(t *testing.T) {
	f := newPublishBackoffFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	f.backend.hook = cancel
	if e, _, _ := f.pass(ctx); e == nil {
		t.Fatal("canceled pass succeeded")
	}
	if f.failures() != 0 {
		t.Fatal("canceled pass recorded as a failure", f.failures())
	}
	f.backend.hook = nil
	if e, calls, _ := f.pass(context.Background()); errors.Is(e, errPublicationPublishDeferred) || calls == 0 {
		t.Fatal("pass after a canceled pass was deferred", e, calls)
	}
}

// Receipt lookups are never delayed (SNP-57): inside the byte backoff window,
// a helper receipt that already holds a verified decision (a prior
// acknowledgement outlived the journal) is recovered and completed on the next
// pass, with no backend call and no source read.
func TestPublicationByteBackoffNeverDelaysReceiptRecovery(t *testing.T) {
	f := newPublishBackoffFixture(t)
	ctx := context.Background()
	if e, _, _ := f.pass(ctx); e == nil || f.failures() != 1 {
		t.Fatal("first pass", e)
	}
	if e, _, _ := f.pass(ctx); !errors.Is(e, errPublicationPublishDeferred) {
		t.Fatal("second pass not deferred", e)
	}
	c := f.command
	manifest := strings.Repeat("a", 64)
	f.helperOverride.Store(&hostruntime.ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "released", Decision: &hostruntime.ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "verified", ManifestSHA256: manifest}})
	e, calls, reads := f.pass(ctx)
	if e != nil || calls != 0 || reads != 0 || f.collections.Load() != 1 || f.complete.Load() != 1 {
		t.Fatalf("receipt recovery inside the window: err=%v backend calls=%d source reads=%d completions=%d", e, calls, reads, f.complete.Load())
	}
	records, e := f.c.readPublications(ctx)
	if s := records[c.PublicationID]; e != nil || s.Result == nil || s.Result.ManifestSHA256 != manifest || s.Released == nil {
		t.Fatal("recovered receipt not journaled and released", e)
	}
}

func TestPublicationWorkerStorageFullRedactionAndRetry(t *testing.T) {
	for _, tc := range []struct {
		name  string
		v2    bool
		cause error
		full  bool
	}{
		{"v1", false, snapshotstore.ErrStorageFull, true},
		{"v2", true, snapshotstore.ErrStorageFull, true},
		{"unavailable", false, snapshotstore.ErrUnavailable, false},
		{"same_text", false, errors.New(snapshotstore.ErrStorageFull.Error()), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			command := nodePublicationCommand()
			if tc.v2 {
				command.Version = 2
				command.PublicationFormat = nodeV2Format()
			}
			f := newPublishBackoffFixtureForCommand(t, command)
			private := errors.New("private provider response")
			f.backend.putError = errors.Join(private, tc.cause)
			ctx := context.Background()
			err, calls, reads := f.pass(ctx)
			if err == nil || calls == 0 || reads == 0 || errors.Is(err, private) || strings.Contains(err.Error(), private.Error()) {
				t.Fatalf("unexpected failure or provider detail exposed: %v", err)
			}
			if errors.Is(err, snapshotstore.ErrStorageFull) != tc.full {
				t.Fatalf("wrong storage classification: %v", err)
			}
			if !tc.full && err.Error() != "publication bytes not verified; intent and charges retained" {
				t.Fatalf("unexpected generic failure: %v", err)
			}
			if f.complete.Load() != 0 || f.failures() != 1 {
				t.Fatal("write refusal did not retain the publication for retry")
			}
			// A deferred pass reports the generic diagnostic. The next actual
			// write carries the explicit capacity signal again if still full.
			var expected uint64
			workerPass := func(wantFull bool) {
				if wantFull {
					expected++
				}
				t.Helper()
				run, stop := context.WithTimeout(ctx, 10*time.Second)
				defer stop()
				count := 0
				f.c.RunPublicationWorker(run, func(full bool) {
					count++
					stop()
					caps := make(map[string]any)
					f.c.heartbeatEnvelope(1, caps)
					if caps["publication_storage_full_total"] != expected {
						t.Errorf("wrong refusal count: %v", caps)
					}
					if full != wantFull {
						t.Errorf("storage full = %v, want %v", full, wantFull)
					}
				})
				if count != 1 {
					t.Fatalf("worker reported %d errors, want one", count)
				}
			}
			before := f.backend.calls.Load()
			workerPass(false)
			if f.backend.calls.Load() != before || f.failures() != 1 {
				t.Fatal("deferred pass contacted backend or changed backoff")
			}
			f.advance(15 * time.Second)
			workerPass(tc.full)
			if f.failures() != 2 || f.complete.Load() != 0 {
				t.Fatal("second refusal changed completion or did not back off")
			}
			f.backend.refuseManifest.Store(false)
			f.advance(30 * time.Second)
			if err, _, _ := f.pass(ctx); err != nil || f.complete.Load() != 1 || f.failures() != 0 {
				t.Fatalf("recovery failed: %v", err)
			}
		})
	}
}

// A rejected manifest write leaves two uncommitted chunks. On restart a
// missing chunk can be recreated, but a conflicting one must never be
// overwritten or referenced by a newly published manifest.
func TestPublicationWorkerInterruptedBeforeManifestWithDamagedChunks(t *testing.T) {
	command := nodePublicationCommand()
	command.Version = 2
	command.PublicationFormat = nodeV2Format()
	f := newPublishBackoffFixtureForCommand(t, command)
	ctx := t.Context()
	prefix := "projects/" + command.ProjectID + "/chunks/raw/"
	root, data := prefix+command.Source.Root.SHA256, prefix+command.Source.Data.SHA256

	checkInterrupted := func() {
		t.Helper()
		err, _, reads := f.pass(ctx)
		if err == nil || errors.Is(err, errPublicationPublishDeferred) || reads != 2 {
			t.Fatal("expected failure after reading both disks", err, reads)
		}
		records, err := f.c.readPublications(ctx)
		r := records[command.PublicationID]
		if err != nil || len(records) != 1 || r.CommandSHA256 != command.SHA256() || !r.Intent || r.Prepared == nil || r.Result != nil || r.Completion != nil || r.Released != nil {
			t.Fatal("worker advanced or lost the prepared publication", err)
		}
		if f.complete.Load() != 0 || f.store.manifestPresent() || len(f.store.objects) != 2 {
			t.Fatal("incomplete publication became visible")
		}
		f.c.Close()
	}
	checkInterrupted()
	if string(f.store.objects[root]) != "root" || string(f.store.objects[data]) != "data" {
		t.Fatal("expected both original chunks before interruption")
	}
	delete(f.store.objects, root)
	const damaged = "bad!" // Same size as the source data.
	f.store.objects[data] = []byte(damaged)
	f.backend.refuseManifest.Store(false)
	f.open()
	checkInterrupted()
	if f.store.puts != 3 || string(f.store.objects[root]) != "root" || string(f.store.objects[data]) != damaged {
		t.Fatal("expected only the missing root to be written")
	}

	// Simulate independent removal of the corrupt object. The next fresh
	// worker must fill only the missing data and commit exactly once.
	delete(f.store.objects, data)
	f.open()
	if err, _, _ := f.pass(ctx); err != nil {
		t.Fatal("recovery", err)
	}
	if err, calls, reads := f.pass(ctx); err != nil || calls != 0 || reads != 0 {
		t.Fatal("completed worker repeated byte work", err, calls, reads)
	}
	records, err := f.c.readPublications(ctx)
	r := records[command.PublicationID]
	if err != nil || len(records) != 1 || r.CommandSHA256 != command.SHA256() || r.Released == nil || f.complete.Load() != 1 || f.store.puts != 5 {
		t.Fatal("expected one released publication after recovery", err, f.complete.Load(), f.store.puts)
	}
	engine, err := snapshotpublication.New(f.store)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := engine.VerifyVersioned(ctx, command.Source, command.PublicationID, command.EffectiveManifestVersion())
	if err != nil || pub.ManifestSHA256 != r.Released.Decision.ManifestSHA256 {
		t.Fatal("recovered bytes do not match the released manifest", err)
	}
}

func TestPublicationStorageFullHeartbeatBudget(t *testing.T) {
	const key = "publication_storage_full_total"
	c := new(Client)
	c.publicationStorageFull.Store(3)
	caps := map[string]any{"required": ""}
	c.heartbeatEnvelope(9, caps)
	if _, ok := caps[key]; ok {
		t.Fatal("inactive worker reported")
	}
	c.publicationWorkers.Add(1)
	raw, err := json.Marshal(c.heartbeatEnvelope(9, caps))
	if err != nil || caps[key] != uint64(3) {
		t.Fatal("missing report", err)
	}
	padding := strings.Repeat("x", 16384-len(raw))
	caps["required"] = padding
	raw, err = json.Marshal(c.heartbeatEnvelope(9, caps))
	if err != nil || len(raw) != 16384 || caps[key] != uint64(3) {
		t.Fatal("exact fit", len(raw), err)
	}
	// A second sequence digit crosses the limit even with unchanged capabilities.
	request := c.heartbeatEnvelope(10, caps)
	if _, ok := caps[key]; ok || request["sequence"] != int64(10) || caps["required"] != padding {
		t.Fatal("optional diagnostic displaced required data")
	}
}
