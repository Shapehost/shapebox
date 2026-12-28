package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// terminalCanceledPublication is a journal record whose cancellation was
// drained and released: no further node work exists for it.
func terminalCanceledPublication(i int) publicationState {
	command := nodePublicationCommand()
	command.PublicationID = fmt.Sprintf("a%031x", i)
	command.OperationID = fmt.Sprintf("b%031x", i)
	requested := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	drained, released := requested.Add(time.Second), requested.Add(2*time.Second)
	cancellation := machines.PublicationCancellation{Command: command, CancelOperationID: fmt.Sprintf("c%031x", i), RequestedAt: requested}
	decision := hostruntime.ExportDecision{Version: 1, PublicationID: command.PublicationID, OperationID: command.OperationID, CommandSHA256: command.SHA256(), Outcome: "canceled"}
	drainedCompletion := machines.PublicationCancellationCompletion{Cancellation: cancellation, Decision: decision, State: "drained", DrainedAt: drained}
	helper := hostruntime.ExportStatus{Version: 1, Command: command, CommandSHA256: command.SHA256(), State: "released", Decision: &decision}
	releasedCompletion := drainedCompletion
	releasedCompletion.State, releasedCompletion.ReleasedAt = "released", &released
	return publicationState{Version: 1, Command: command, CommandSHA256: command.SHA256(), Cancellation: &cancellation, Drained: true, CancelCompletion: &drainedCompletion, CancelHelperReleased: &helper, CancelReleased: &releasedCompletion}
}

// fillPublicationJournal writes publicationInboxLimit terminal records. The
// first goes through savePublication; the rest are written directly with the
// same mode so the fixture does not pay a fsync per record.
func fillPublicationJournal(t *testing.T, c *Client) {
	t.Helper()
	fillPublicationJournalWithFirst(t, c, terminalCanceledPublication(0))
}

func fillPublicationJournalWithFirst(t *testing.T, c *Client, first publicationState) {
	t.Helper()
	if e := c.savePublication(first); e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(c.cfg.StateDirectory, "publications")
	for i := 1; i < publicationInboxLimit; i++ {
		s := terminalCanceledPublication(i)
		if !validPublicationState(s) {
			t.Fatal("fixture record invalid")
		}
		raw, _ := json.Marshal(s)
		if e := os.WriteFile(filepath.Join(dir, s.Command.PublicationID+".json"), raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	records, e := c.readPublications(context.Background())
	if e != nil || len(records) != publicationInboxLimit {
		t.Fatal("journal fixture", len(records), e)
	}
}

// unshrinkableJournal answers the retention requests of a full journal whose
// records the control plane will not retire (for example: it has no settled
// outcome for them), so the journal stays full. It reports whether it served.
func unshrinkableJournal(w http.ResponseWriter, r *http.Request) bool {
	switch r.URL.Path {
	case "/v1/nodes/publications/journal-retire":
		http.Error(w, "unsettled", 409)
	case "/v1/nodes/publications/cancellation-refused":
		var in machines.PublicationCancellationRefusalRequest
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			http.Error(w, "bad", 400)
			return true
		}
		now := time.Now().UTC()
		json.NewEncoder(w).Encode(map[string]any{"refusal": machines.PublicationCancellationRefusal{PublicationID: in.Cancellation.Command.PublicationID, CancelOperationID: in.Cancellation.CancelOperationID, Reason: in.Reason, JournalRecords: in.JournalRecords, Refusals: 1, FirstRefusedAt: now, LastRefusedAt: now}})
	default:
		return false
	}
	return true
}

// onlyRetirementRefused accepts a poll whose only failure is the typed
// retirement refusal of unshrinkableJournal.
func onlyRetirementRefused(e error) bool {
	if e == nil {
		return true
	}
	if !errors.Is(e, errPublicationRetirementRefused) {
		return false
	}
	joined, ok := e.(interface{ Unwrap() []error })
	if !ok {
		return true
	}
	for _, part := range joined.Unwrap() {
		if part != nil && !onlyRetirementRefused(part) {
			return false
		}
	}
	return true
}

// fullJournalCollection publishes one target into a test backend and returns
// the control-plane collection that deletes it.
func fullJournalCollection(t *testing.T) (*collectingTestBackend, machines.PublicationBackend, machines.PublicationCollection) {
	t.Helper()
	backend := &collectingTestBackend{publicationTestBackend: &publicationTestBackend{objects: map[string][]byte{}}}
	engine, _ := snapshotpublication.New(backend)
	source := collectionSource(strings.Repeat("3", 32), []byte("root-x"), []byte("data-x"))
	target := strings.Repeat("e", 32)
	published, e := engine.Publish(context.Background(), source, target, bytes.NewReader([]byte("root-x")), bytes.NewReader([]byte("data-x")))
	if e != nil {
		t.Fatal(e)
	}
	identity := machines.PublicationBackend{ID: "test-store", ConfigSHA256: strings.Repeat("1", 64), Scope: "local", Enabled: true}
	plan := snapshotpublication.CollectionPlan{Target: snapshotpublication.ManifestRef{ID: target, Version: 1, Source: source, ManifestSHA256: published.ManifestSHA256}, Protectors: []snapshotpublication.ManifestRef{}}
	raw, _ := json.Marshal(plan)
	collection := machines.PublicationCollection{PublicationID: target, TombstoneOperationID: strings.Repeat("f", 32), ProjectID: "project", NodeID: commandTestNode, Backend: identity, Plan: plan, PlanSHA256: publicationHash(raw)}
	if !collection.Valid() {
		t.Fatal("fixture collection invalid")
	}
	return backend, identity, collection
}

// SNP-05: a node whose publication journal holds publicationInboxLimit
// terminal records admits no new export, but still runs control-plane fenced
// collection and the multipart sweep, which use no journal record.
func TestPublicationCollectionRunsWhenJournalIsFull(t *testing.T) {
	backend, identity, collection := fullJournalCollection(t)
	cp := &fakeCollectionCP{t: t, collection: &collection}
	var mu sync.Mutex
	var completed []machines.PublicationCollectionResult
	var nexts atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cp.serve(w, r) || unshrinkableJournal(w, r) {
			return
		}
		switch r.URL.Path {
		case "/v1/nodes/publications/cancellation-next":
			json.NewEncoder(w).Encode(map[string]any{"cancellation": nil})
		case "/v1/nodes/publications/next":
			// A full journal cannot record another identity, so none is requested.
			nexts.Add(1)
			json.NewEncoder(w).Encode(map[string]any{"command": nil})
		case "/v1/nodes/publications/collection-complete":
			var in machines.PublicationCollectionResult
			if json.NewDecoder(r.Body).Decode(&in) != nil || !in.ValidFor(collection) {
				t.Error("invalid collection result")
				http.Error(w, "bad", 400)
				return
			}
			mu.Lock()
			completed = append(completed, in)
			mu.Unlock()
			json.NewEncoder(w).Encode(map[string]any{"tombstone": completedCollectionTombstone(collection, in), "replayed": false})
		default:
			t.Error("unexpected path", r.URL.Path)
			http.Error(w, "missing", 404)
		}
	}))
	c := open()
	defer c.Close()
	c.mu.Lock()
	c.cfg.PublicationReconciliation = true
	c.mu.Unlock()
	if e := c.SetPublicationBackend(identity, func(context.Context) (snapshotpublication.Backend, func(), error) { return backend, func() {}, nil }); e != nil {
		t.Fatal(e)
	}
	fillPublicationJournal(t, c)
	if e := c.ReconcilePublications(context.Background()); !onlyRetirementRefused(e) {
		t.Fatal("collection with a full journal", e)
	}
	mu.Lock()
	done := len(completed)
	mu.Unlock()
	backend.mu.Lock()
	remaining := len(backend.objects)
	backend.mu.Unlock()
	if done != 1 || remaining != 0 || !completed[0].Report.ManifestDeleted {
		t.Fatalf("collection did not run: completed=%d remaining=%d", done, remaining)
	}
	// Idle with a full journal: the multipart sweep still runs.
	cp.mu.Lock()
	cp.collection = nil
	cp.mu.Unlock()
	if e := c.ReconcilePublications(context.Background()); !onlyRetirementRefused(e) {
		t.Fatal(e)
	}
	if backend.multipart.Load() != 1 {
		t.Fatal("multipart sweep did not run with a full journal", backend.multipart.Load())
	}
	if nexts.Load() != 0 {
		t.Fatal("new export requested with a full journal", nexts.Load())
	}
	if records, e := c.readPublications(context.Background()); e != nil || len(records) != publicationInboxLimit {
		t.Fatal("journal changed", len(records), e)
	}
}

// A cancellation for a command the full journal cannot record is refused, and
// that refusal does not stop collection from running.
func TestPublicationCollectionRunsWhenFullJournalRefusesCancellation(t *testing.T) {
	checkPublicationCollectionDuringRefusal(t, false, false)
}

func TestPublicationCollectionDuringByteBackoff(t *testing.T) {
	t.Run("success", func(t *testing.T) { checkPublicationCollectionDuringRefusal(t, true, false) })
	t.Run("backend_error", func(t *testing.T) { checkPublicationCollectionDuringRefusal(t, true, true) })
}

func checkPublicationCollectionDuringRefusal(t *testing.T, deferred, failOpen bool) {
	t.Helper()
	backend, identity, collection := fullJournalCollection(t)
	cp := &fakeCollectionCP{t: t, collection: &collection}
	command := nodePublicationCommand()
	command.PublicationID, command.OperationID = strings.Repeat("9", 32), strings.Repeat("8", 32)
	command.ProjectID, command.Source.ProjectID = "another-project", "another-project"
	cancellation := machines.PublicationCancellation{Command: command, CancelOperationID: strings.Repeat("7", 32), RequestedAt: time.Now().UTC()}
	var completed atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cp.serve(w, r) || unshrinkableJournal(w, r) {
			return
		}
		switch r.URL.Path {
		case "/v1/nodes/publications/cancellation-next":
			json.NewEncoder(w).Encode(map[string]any{"cancellation": cancellation})
		case "/v1/nodes/publications/cancellation-get":
			json.NewEncoder(w).Encode(map[string]any{"cancellation": nil})
		case "/v1/nodes/publications/collection-complete":
			var in machines.PublicationCollectionResult
			if json.NewDecoder(r.Body).Decode(&in) != nil || !in.ValidFor(collection) {
				t.Error("invalid completion after refusal")
				http.Error(w, "bad", 400)
				return
			}
			completed.Add(1)
			json.NewEncoder(w).Encode(map[string]any{"tombstone": completedCollectionTombstone(collection, in), "replayed": false})
		default:
			t.Error("unexpected path", r.URL.Path)
			http.Error(w, "missing", 404)
		}
	}))
	c := open()
	defer c.Close()
	c.mu.Lock()
	c.cfg.PublicationReconciliation = true
	c.cfg.HelperSocket = "/tmp/helper"
	c.mu.Unlock()
	sleeping := command
	sleeping.PublicationID, sleeping.OperationID = strings.Repeat("6", 32), strings.Repeat("5", 32)
	probes := 0
	c.publicationRuntime.Lookup = func(_ context.Context, _ string, cmd hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error) {
		if !deferred || cmd.SHA256() != sleeping.SHA256() {
			t.Error("unexpected helper lookup")
		}
		probes++
		return hostruntime.ExportStatus{}, false, nil
	}
	if e := c.SetPublicationBackend(identity, func(ctx context.Context) (snapshotpublication.Backend, func(), error) {
		if deferred {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > publicationPublishBackoffBase {
				t.Fatal("unbounded collection during byte backoff")
			}
		}
		if failOpen {
			return nil, nil, errors.New("backend down")
		}
		return backend, func() {}, nil
	}); e != nil {
		t.Fatal(e)
	}
	if deferred {
		fillPublicationJournalWithFirst(t, c, publicationState{Version: 1, Command: sleeping, CommandSHA256: sleeping.SHA256(), Intent: true})
		now := time.Now()
		c.publicationPublishClock = func() time.Time { return now }
		c.publicationPublishFailed(sleeping.PublicationID)
	} else {
		fillPublicationJournal(t, c)
	}
	e := c.ReconcilePublications(context.Background())
	if deferred {
		retry := c.publicationPublishFailures[sleeping.PublicationID]
		if !errors.Is(e, errPublicationPublishDeferred) || !errors.Is(e, errPublicationRetirementRefused) || probes != 1 || retry == nil || retry.failures != 1 {
			t.Fatal("deferral, retirement refusal or retry state lost", e, probes, retry)
		}
	}
	if !errors.Is(e, errPublicationInboxFull) {
		t.Fatal("unrecordable cancellation accepted", e)
	}
	if failOpen {
		if completed.Load() != 0 || !strings.Contains(e.Error(), "collection retained") || !c.publicationMultipartSweep.IsZero() {
			t.Fatal("lost collection failure or unexpected cleanup", e)
		}
	} else if completed.Load() != 1 {
		t.Fatal("collection starved by a refused cancellation", completed.Load())
	}
	if records, e := c.readPublications(context.Background()); e != nil || len(records) != publicationInboxLimit {
		t.Fatal("journal changed", len(records), e)
	}
	if _, e := os.Stat(filepath.Join(c.cfg.StateDirectory, "publications", command.PublicationID+".json")); !os.IsNotExist(e) {
		t.Fatal("cancellation journaled past the bound", e)
	}
}

// With the cancellation refused, a collection failure is still reported next
// to the refusal rather than lost.
func TestPublicationFullJournalRefusalKeepsCollectionError(t *testing.T) {
	_, identity, collection := fullJournalCollection(t)
	cp := &fakeCollectionCP{t: t, collection: &collection}
	command := nodePublicationCommand()
	command.PublicationID, command.OperationID = strings.Repeat("9", 32), strings.Repeat("8", 32)
	cancellation := machines.PublicationCancellation{Command: command, CancelOperationID: strings.Repeat("7", 32), RequestedAt: time.Now().UTC()}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cp.serve(w, r) || unshrinkableJournal(w, r) {
			return
		}
		if r.URL.Path == "/v1/nodes/publications/cancellation-next" {
			json.NewEncoder(w).Encode(map[string]any{"cancellation": cancellation})
			return
		}
		t.Error("unexpected path", r.URL.Path)
		http.Error(w, "missing", 404)
	}))
	c := open()
	defer c.Close()
	c.mu.Lock()
	c.cfg.PublicationReconciliation = true
	c.mu.Unlock()
	if e := c.SetPublicationBackend(identity, func(context.Context) (snapshotpublication.Backend, func(), error) {
		return nil, nil, errors.New("backend down")
	}); e != nil {
		t.Fatal(e)
	}
	fillPublicationJournal(t, c)
	e := c.ReconcilePublications(context.Background())
	if !errors.Is(e, errPublicationInboxFull) || !strings.Contains(e.Error(), "collection retained") {
		t.Fatal("refusal or collection error lost", e)
	}
}
