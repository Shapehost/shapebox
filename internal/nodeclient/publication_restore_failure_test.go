package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/snapshotstore"
)

// publicationRestorePairFixture returns two restores on one node and one store:
// low sorts before high. Each has its own publication and disk bytes.
func publicationRestorePairFixture(t *testing.T) (low, high machines.Command, backend *publicationTestBackend) {
	t.Helper()
	return publicationRestorePairVersion(t, snapshotexport.Version)
}

func publicationRestorePairVersion(t *testing.T, version int) (low, high machines.Command, backend *publicationTestBackend) {
	t.Helper()
	backend = &publicationTestBackend{objects: map[string][]byte{}}
	engine, err := snapshotpublication.New(backend)
	if err != nil {
		t.Fatal(err)
	}
	build := func(op, machine, assignment, publication, root, data string) machines.Command {
		command, _ := publicationRestoreFixture(t)
		source := *command.PublicationRestore
		m := source.Snapshot
		m.Root = hostruntime.SnapshotDisk{Bytes: int64(len(root)), SHA256: publicationHash([]byte(root))}
		m.Data = hostruntime.SnapshotDisk{Bytes: int64(len(data)), SHA256: publicationHash([]byte(data))}
		source.Snapshot = m
		source.PublicationID = publication
		rr, dr := strings.NewReader(root), strings.NewReader(data)
		if version == snapshotexport.VersionV2 {
			source.PublicationFormat = nodeV2Format()
			p, err := engine.PublishV2(t.Context(), source.SourceSpec(), publication, source.PublicationFormat.EncoderProfile, rr, dr)
			if err != nil {
				t.Fatal(err)
			}
			source.PublicationManifestSHA256 = p.ManifestSHA256
		} else {
			p, err := engine.Publish(t.Context(), source.SourceSpec(), publication, rr, dr)
			if err != nil {
				t.Fatal(err)
			}
			source.PublicationManifestSHA256 = p.ManifestSHA256
		}
		command.OperationID, command.MachineID, command.AssignmentID = op, machine, assignment
		command.SnapshotManifestSHA256 = m.SHA256()
		command.PublicationRestore = &source
		command.RestoreIdentity = &guestbootstrap.RestoreIdentity{Version: 1, SnapshotID: command.SnapshotID, MachineID: machine, OperationID: op, Nonce: strings.Repeat("9", 64)}
		if !command.Valid() {
			t.Fatal("invalid publication restore pair fixture")
		}
		return command
	}
	low = build(strings.Repeat("2", 32), strings.Repeat("1", 32), strings.Repeat("3", 32), strings.Repeat("7", 32), "rooA", "datA")
	high = build(strings.Repeat("d", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("6", 32), "rooB", "datB")
	return low, high, backend
}

// corruptPublicationChunk replaces a stored chunk with same-length bytes whose
// digest differs, the way the A6 tamper does.
func corruptPublicationChunk(t *testing.T, backend *publicationTestBackend, content string) string {
	t.Helper()
	backend.mu.Lock()
	defer backend.mu.Unlock()
	digest := publicationHash([]byte(content))
	for key := range backend.objects {
		if strings.HasSuffix(key, "/"+digest) {
			backend.objects[key] = []byte(strings.Repeat("X", len(content)))
			return key
		}
	}
	t.Fatal("chunk not found")
	return ""
}

type publicationRestorePairHarness struct {
	t                     *testing.T
	commands              map[string]machines.Command
	abortHandler          http.Handler
	abortGetFails         map[string]bool
	abortFor              map[string]*machines.PublicationRestoreAbort
	writeFails            map[string]bool
	drains                atomic.Int32
	mu                    sync.Mutex
	helper                map[string]*hostruntime.PublicationImportStatus
	written, sealed       map[string][]byte
	begins, seals, aborts map[string]int
	writeCalls            int
	opens                 atomic.Int32
	now                   time.Time
	openFails             atomic.Bool
	// cp simulates the control plane's failure count (SNP-56 (a)); off, the
	// failure route answers 404 like a control plane without it.
	cp                     bool
	refused                int
	reports                []machines.PublicationRestoreFailureReport
	counted                map[string]int
	lastAttempt, lastClass map[string]string
	terminal               map[string]bool
	// reportFails answers the next n reports of an operation 503 before
	// (lostReply) or without (reportFails) committing them.
	reportFails, lostReply map[string]int
}

// Read a stable copy of the HTTP handler's reports between worker passes.
func (h *publicationRestorePairHarness) reportSnapshot() []machines.PublicationRestoreFailureReport {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.reports)
}

// failureReport mirrors machines.Store.ReportPublicationRestoreFailure: a
// replay changes nothing, only the terminal classes count, and the fifth
// counted failure requests the abort.
func (h *publicationRestorePairHarness) failureReport(w http.ResponseWriter, r *http.Request) {
	var in machines.PublicationRestoreFailureReport
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		h.t.Error(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.cp {
		h.refused++
		http.Error(w, "not found", 404)
		return
	}
	command, ok := h.commands[in.OperationID]
	if !ok || in.Version != 1 || in.CommandSHA256 != command.SHA256() || len(in.AttemptID) != 32 {
		h.t.Error("bad failure report", in)
	}
	h.reports = append(h.reports, in)
	if h.reportFails[in.OperationID] > 0 {
		h.reportFails[in.OperationID]--
		http.Error(w, "unavailable", 503)
		return
	}
	if h.lastAttempt[in.OperationID] == in.AttemptID {
		if h.lastClass[in.OperationID] != in.Class {
			http.Error(w, "conflict", 409)
			return
		}
	} else if !h.terminal[in.OperationID] {
		h.lastClass[in.OperationID] = in.Class
		h.lastAttempt[in.OperationID] = in.AttemptID
		if in.Class == "integrity_mismatch" || in.Class == "store_missing" {
			h.counted[in.OperationID]++
		}
		if h.counted[in.OperationID] == machines.PublicationRestoreTerminalAttempts {
			h.terminal[in.OperationID] = true
			spec, _ := command.PublicationRestoreSpec()
			h.abortFor[in.OperationID] = &machines.PublicationRestoreAbort{Command: command, Abort: hostruntime.PublicationImportAbort{Spec: spec, AbortOperationID: strings.Repeat("e", 32), RequestedAt: time.Now().UTC()}, State: "requested"}
		}
	}
	if h.lostReply[in.OperationID] > 0 {
		h.lostReply[in.OperationID]--
		http.Error(w, "unavailable", 503)
		return
	}
	state := machines.PublicationRestoreFailureState{LastClass: h.lastClass[in.OperationID], TerminalFailures: h.counted[in.OperationID], Terminal: h.terminal[in.OperationID]}
	if state.Terminal {
		state.TerminalClass = state.LastClass
	}
	json.NewEncoder(w).Encode(state)
}

func newPublicationRestorePairHarness(t *testing.T, backend snapshotpublication.Backend, commands ...machines.Command) (*Client, *publicationRestorePairHarness) {
	t.Helper()
	h := &publicationRestorePairHarness{t: t, commands: map[string]machines.Command{}, abortGetFails: map[string]bool{}, abortFor: map[string]*machines.PublicationRestoreAbort{}, writeFails: map[string]bool{}, helper: map[string]*hostruntime.PublicationImportStatus{}, written: map[string][]byte{}, sealed: map[string][]byte{}, begins: map[string]int{}, seals: map[string]int{}, aborts: map[string]int{}, now: time.Now(), counted: map[string]int{}, lastAttempt: map[string]string{}, lastClass: map[string]string{}, terminal: map[string]bool{}, reportFails: map[string]int{}, lostReply: map[string]int{}}
	for _, command := range commands {
		h.commands[command.OperationID] = command
	}
	raw, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(raw)
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/nodes/publication-restores/failure" {
			h.failureReport(w, r)
			return
		}
		h.mu.Lock()
		handler := h.abortHandler
		h.mu.Unlock()
		if handler != nil {
			handler.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/v1/nodes/publication-restores/abort-drain" {
			h.drains.Add(1)
			http.Error(w, "unavailable", 503)
			return
		}
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
			Scope         string `json:"scope"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		command, ok := h.commands[in.OperationID]
		if !ok || in.CommandSHA256 != command.SHA256() {
			t.Error("unexpected restore identity", r.URL.Path)
			http.Error(w, "bad", 400)
			return
		}
		switch r.URL.Path {
		case "/v1/nodes/publication-restores/abort-get":
			h.mu.Lock()
			fail, abort := h.abortGetFails[in.OperationID], h.abortFor[in.OperationID]
			h.mu.Unlock()
			if fail {
				http.Error(w, "unavailable", 503)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"abort": abort})
		case "/v1/nodes/publication-restores/authorize":
			grant, e := signer.SignPublicationRestore(in.Scope, command.SHA256(), command.NodeID, command.NodeGeneration, command.OperationID, time.Now().UTC())
			if e != nil {
				t.Error(e)
			}
			json.NewEncoder(w).Encode(grant)
		default:
			t.Error("unexpected request", r.URL.Path)
			http.Error(w, "bad", 400)
		}
	}))
	c := open()
	t.Cleanup(func() { c.Close() })
	c.mu.Lock()
	c.cfg.PublicationReconciliation = true
	c.cfg.HelperSocket = "/tmp/helper"
	c.mu.Unlock()
	c.publicationRestoreClock = func() time.Time { h.mu.Lock(); defer h.mu.Unlock(); return h.now }
	source := commands[0].PublicationRestore
	if err := c.SetPublicationBackend(machines.PublicationBackend{ID: source.BackendID, ConfigSHA256: source.BackendConfigSHA256, Scope: source.BackendScope, Enabled: true}, func(context.Context) (snapshotpublication.Backend, func(), error) {
		h.opens.Add(1)
		if h.openFails.Load() {
			return nil, nil, errors.New("backend unavailable")
		}
		return backend, func() {}, nil
	}); err != nil {
		t.Fatal(err)
	}
	status := func(command machines.Command, state string) hostruntime.PublicationImportStatus {
		spec, _ := command.PublicationRestoreSpec()
		return hostruntime.PublicationImportStatus{Version: 1, Spec: spec, CommandSHA256: command.SHA256(), State: state}
	}
	if err := c.SetPublicationRestoreRuntime(PublicationRestoreRuntime{
		Lookup: func(_ context.Context, _ string, command machines.Command) (hostruntime.PublicationImportStatus, bool, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			if s := h.helper[command.OperationID]; s != nil {
				return *s, true, nil
			}
			return hostruntime.PublicationImportStatus{}, false, nil
		},
		Begin: func(_ context.Context, _ string, command machines.Command, _ executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			s := status(command, "receiving")
			h.helper[command.OperationID] = &s
			h.begins[command.OperationID]++
			h.written[command.OperationID] = make([]byte, 8)
			return s, nil
		},
		Writer: func(_ context.Context, _ string, command machines.Command, role string, _ func(context.Context) (executiongrant.Grant, error)) (io.WriterAt, error) {
			return publicationRestorePairWriter{h: h, id: command.OperationID, role: role}, nil
		},
		Seal: func(_ context.Context, _ string, command machines.Command, _ executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.sealed[command.OperationID] = bytes.Clone(h.written[command.OperationID])
			s := status(command, "prepared")
			h.helper[command.OperationID] = &s
			h.seals[command.OperationID]++
			return s, nil
		},
		AbortLookup: func(context.Context, string, machines.Command, hostruntime.PublicationImportAbort) (hostruntime.PublicationImportAbortReceipt, bool, error) {
			t.Error("unexpected abort lookup")
			return hostruntime.PublicationImportAbortReceipt{}, false, errors.New("unexpected")
		},
		Abort: func(_ context.Context, _ string, command machines.Command, _ hostruntime.PublicationImportAbort, _ executiongrant.Grant) (hostruntime.PublicationImportAbortReceipt, error) {
			h.mu.Lock()
			h.aborts[command.OperationID]++
			h.mu.Unlock()
			return hostruntime.PublicationImportAbortReceipt{}, errors.New("unexpected")
		},
	}); err != nil {
		t.Fatal(err)
	}
	for _, command := range commands {
		seedPublicationRestore(t, c, command)
	}
	return c, h
}

func (h *publicationRestorePairHarness) advance(d time.Duration) {
	h.mu.Lock()
	h.now = h.now.Add(d)
	h.mu.Unlock()
}

type publicationRestorePairWriter struct {
	h        *publicationRestorePairHarness
	id, role string
}

func (w publicationRestorePairWriter) WriteAt(p []byte, off int64) (int, error) {
	w.h.mu.Lock()
	defer w.h.mu.Unlock()
	w.h.writeCalls++
	if w.h.writeFails[w.id] {
		return 0, errors.New("scratch write failed")
	}
	if w.role == "data" {
		off += 4
	}
	return copy(w.h.written[w.id][off:], p), nil
}

// SNP-56 (b) and (c): a restore whose publication has a corrupt chunk fails
// with a typed class, stays unsealed and unaborted, is retried only after a
// per-operation backoff, and never stops a later-sorted restore from sealing.
func TestPublicationRestoreCorruptChunkDoesNotStarveLaterRestores(t *testing.T) {
	low, high, backend := publicationRestorePairFixture(t)
	key := corruptPublicationChunk(t, backend, "rooA")
	c, h := newPublicationRestorePairHarness(t, backend, low, high)

	err := c.ReconcilePublicationRestores(context.Background())
	if !errors.Is(err, snapshotexport.ErrIntegrity) {
		t.Fatal("corrupt chunk not refused", err)
	}
	failures := publicationRestoreFailuresOf(err)
	want := PublicationRestoreFailure{OperationID: low.OperationID, Class: PublicationRestoreIntegrityMismatch, Attempt: 1, RetryAfter: publicationRestoreBackoffBase}
	if len(failures) != 1 || failures[0] != want {
		t.Fatalf("failures %+v, want %+v", failures, want)
	}
	if h.begins[high.OperationID] != 0 {
		t.Fatal("more than one import in a pass")
	}
	// The next pass must not re-read the corrupt publication; it imports high.
	if err = c.ReconcilePublicationRestores(context.Background()); err != nil {
		t.Fatal("held restore failed the pass of a later restore", err)
	}
	if ready, err := c.publicationRestorePrepared(high); err != nil || !ready || h.seals[high.OperationID] != 1 || !bytes.Equal(h.written[high.OperationID], []byte("rooBdatB")) {
		t.Fatal("later restore starved behind the corrupt one", err)
	}
	opens := h.opens.Load()
	for range 3 {
		if err = c.ReconcilePublicationRestores(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if h.opens.Load() != opens || h.begins[low.OperationID] != 1 {
		t.Fatal("corrupt publication re-read before its backoff")
	}
	// After the backoff the held restore is retried, fails the same way and
	// backs off further; the cause is not re-reported (attempt 2).
	h.advance(publicationRestoreBackoffBase)
	err = c.ReconcilePublicationRestores(context.Background())
	failures = publicationRestoreFailuresOf(err)
	want = PublicationRestoreFailure{OperationID: low.OperationID, Class: PublicationRestoreIntegrityMismatch, Attempt: 2, RetryAfter: 2 * publicationRestoreBackoffBase}
	if len(failures) != 1 || failures[0] != want {
		t.Fatalf("retry failures %+v, want %+v", failures, want)
	}
	s, found, err := c.readPublicationRestore(low)
	if err != nil || !found || s.Prepared != nil || s.Abort != nil || h.seals[low.OperationID] != 0 || h.aborts[low.OperationID] != 0 {
		t.Fatal("corrupt restore sealed, released or aborted", err)
	}
	if h.helper[low.OperationID].State != "receiving" {
		t.Fatal("corrupt restore lost its staging import")
	}
	if ready, _ := c.publicationRestorePrepared(low); ready {
		t.Fatal("corrupt restore start gate open")
	}
	if _, err = c.RuntimeCommand(context.Background(), low.OperationID, "start"); err == nil {
		t.Fatal("corrupt restore started")
	}
	// The report is typed and bounded: no error text, key, digest or backend.
	line := failures[0].String()
	if line != fmt.Sprintf("operation=%s class=integrity_mismatch attempt=2 retry_after=30s", low.OperationID) {
		t.Fatal("unexpected report", line)
	}
	for _, secret := range []string{key, "projects/", "integrity mismatch", low.PublicationRestore.BackendID, low.PublicationRestore.BackendConfigSHA256, low.PublicationRestore.PublicationManifestSHA256} {
		if strings.Contains(line, secret) {
			t.Fatal("report leaks", secret)
		}
	}
	// Repair: the retry after the next backoff seals and clears the record.
	backend.mu.Lock()
	backend.objects[key] = []byte("rooA")
	backend.mu.Unlock()
	h.advance(2 * publicationRestoreBackoffBase)
	if err = c.ReconcilePublicationRestores(context.Background()); err != nil {
		t.Fatal("repaired restore", err)
	}
	if ready, err := c.publicationRestorePrepared(low); err != nil || !ready || !bytes.Equal(h.written[low.OperationID], []byte("rooAdatA")) {
		t.Fatal("repaired restore not prepared", err)
	}
	if len(c.publicationRestoreFailures) != 0 {
		t.Fatal("failure record retained after success", c.publicationRestoreFailures)
	}
}

// A verified root alone cannot make a disk pair startable. Fail the
// second disk after the first reaches scratch, then repair the same object.
func TestPublicationRestoreLateDataFailureAndRetry(t *testing.T) {
	for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
		for _, tc := range []struct {
			fault string
			cause error
			class PublicationRestoreFailureClass
		}{
			{"missing", snapshotpublication.ErrNotFound, PublicationRestoreStoreMissing},
			{"corrupt", snapshotexport.ErrIntegrity, PublicationRestoreIntegrityMismatch},
		} {
			t.Run(fmt.Sprintf("v%d/%s", version, tc.fault), func(t *testing.T) {
				low, high, backend := publicationRestorePairVersion(t, version)
				ctx := t.Context()
				engine, err := snapshotpublication.New(backend)
				if err != nil {
					t.Fatal(err)
				}
				source := low.PublicationRestore
				spec := source.SourceSpec()
				publication, err := engine.LookupVersioned(ctx, spec, source.PublicationID, version)
				if err != nil || publication.ManifestSHA256 != source.PublicationManifestSHA256 {
					t.Fatal("missing fixture manifest", err)
				}
				encoding, digest := "raw", spec.Data.SHA256
				if publication.V2 != nil {
					extent := publication.V2.Data.Extents[0]
					encoding, digest = extent.Encoding, extent.StoredSHA256
				}
				key := "projects/" + spec.ProjectID + "/chunks/" + encoding + "/" + digest
				original := bytes.Clone(backend.objects[key])
				if len(original) == 0 || publicationHash(original) != digest {
					t.Fatal("missing fixture data object")
				}
				if tc.fault == "missing" {
					delete(backend.objects, key)
				} else {
					backend.objects[key][0] ^= 1
				}
				c, h := newPublicationRestorePairHarness(t, backend, low, high)
				err = c.ReconcilePublicationRestores(ctx)
				want := PublicationRestoreFailure{OperationID: low.OperationID, Class: tc.class, Attempt: 1, RetryAfter: publicationRestoreBackoffBase}
				failures := publicationRestoreFailuresOf(err)
				if !errors.Is(err, tc.cause) || len(failures) != 1 || failures[0] != want {
					t.Fatalf("unexpected second disk failure: %v, %+v", err, failures)
				}
				partial := func() {
					t.Helper()
					id := low.OperationID
					state, found, err := c.readPublicationRestore(low)
					if err != nil || !found || state.Prepared != nil || state.Abort != nil || h.begins[id] != 1 || h.seals[id] != 0 || h.aborts[id] != 0 ||
						h.helper[id] == nil || h.helper[id].State != "receiving" || string(h.written[id]) != "rooA\x00\x00\x00\x00" {
						t.Fatalf("partial pair did not stay in scratch: %q, %v", h.written[id], err)
					}
					if _, err := c.RuntimeCommand(ctx, id, "start"); err == nil || err.Error() != "publication restore import not prepared" {
						t.Fatalf("wrong start gate for partial pair: %v", err)
					}
				}
				reconcile := func() {
					t.Helper()
					if err := c.ReconcilePublicationRestores(ctx); err != nil {
						t.Fatal(err)
					}
				}
				prepared := func(command machines.Command, attempts int, pair string) {
					t.Helper()
					id := command.OperationID
					ready, err := c.publicationRestorePrepared(command)
					if err != nil || !ready || h.begins[id] != attempts || h.seals[id] != 1 || h.aborts[id] != 0 || string(h.sealed[id]) != pair || string(h.written[id]) != pair {
						t.Fatalf("expected one seal of %s after %d attempts, got %q at seal and %q afterward with %d attempts, %d seals: %v", pair, attempts, h.sealed[id], h.written[id], h.begins[id], h.seals[id], err)
					}
				}
				partial()
				// Admission permits one import per pass. The independent
				// pair must finish on the first pass during A's backoff.
				if h.begins[high.OperationID] != 0 || h.seals[high.OperationID] != 0 {
					t.Fatal("multiple imports in one pass")
				}
				reconcile()
				prepared(high, 1, "rooBdatB")
				backend.mu.Lock()
				backend.objects[key] = original
				backend.mu.Unlock()
				h.advance(publicationRestoreBackoffBase - time.Nanosecond)
				reconcile()
				partial()
				h.advance(time.Nanosecond)
				reconcile()
				prepared(low, 2, "rooAdatA")
				reconcile()
				prepared(low, 2, "rooAdatA")
				prepared(high, 1, "rooBdatB")
				if len(c.publicationRestoreFailures) != 0 {
					t.Fatal("failure retained after repair")
				}
			})
		}
	}
}

// The store can change after the catalog check authorizes scratch creation.
// Exercise the second manifest read before either disk receives any bytes.
func TestPublicationRestoreManifestChangedAtBegin(t *testing.T) {
	for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
		for _, tc := range []struct {
			fault string
			cause error
			class PublicationRestoreFailureClass
		}{
			{"missing", snapshotpublication.ErrNotFound, PublicationRestoreStoreMissing},
			{"corrupt", snapshotpublication.ErrConflict, PublicationRestoreIntegrityMismatch},
		} {
			t.Run(fmt.Sprintf("v%d/%s", version, tc.fault), func(t *testing.T) {
				command, _, backend := publicationRestorePairVersion(t, version)
				source, id := command.PublicationRestore, command.OperationID
				key := "projects/" + source.SourceSpec().ProjectID + "/publications/" + source.PublicationID + "/manifest-v1.json"
				original := bytes.Clone(backend.objects[key])
				if publicationHash(original) != source.PublicationManifestSHA256 {
					t.Fatal("fixture manifest does not match the catalog pin")
				}
				c, h := newPublicationRestorePairHarness(t, backend, command)
				c.mu.Lock()
				begin := c.publicationRestoreRuntime.Begin
				c.publicationRestoreRuntime.Begin = func(ctx context.Context, socket string, cmd machines.Command, grant executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
					status, err := begin(ctx, socket, cmd, grant)
					if err == nil && h.begins[id] == 1 {
						backend.mu.Lock()
						if tc.fault == "missing" {
							delete(backend.objects, key)
						} else {
							backend.objects[key][0] ^= 1
						}
						backend.mu.Unlock()
					}
					return status, err
				}
				c.mu.Unlock()

				ctx := t.Context()
				err := c.ReconcilePublicationRestores(ctx)
				want := PublicationRestoreFailure{OperationID: id, Class: tc.class, Attempt: 1, RetryAfter: publicationRestoreBackoffBase}
				if failures := publicationRestoreFailuresOf(err); !errors.Is(err, tc.cause) || len(failures) != 1 || failures[0] != want {
					t.Fatalf("manifest failure: %v, %+v", err, failures)
				}
				state, found, err := c.readPublicationRestore(command)
				if err != nil || !found || state.Prepared != nil || state.Abort != nil || h.begins[id] != 1 ||
					h.writeCalls != 0 || h.seals[id] != 0 || h.aborts[id] != 0 || h.helper[id] == nil || h.helper[id].State != "receiving" {
					t.Fatalf("unexpected import after manifest failure: writes=%d seals=%d err=%v", h.writeCalls, h.seals[id], err)
				}
				if _, err := c.RuntimeCommand(ctx, id, "start"); err == nil || err.Error() != "publication restore import not prepared" {
					t.Fatalf("unexpected start gate: %v", err)
				}

				backend.mu.Lock()
				backend.objects[key] = original
				backend.mu.Unlock()
				h.advance(publicationRestoreBackoffBase)
				if err := c.ReconcilePublicationRestores(ctx); err != nil {
					t.Fatal(err)
				}
				ready, err := c.publicationRestorePrepared(command)
				if err != nil || !ready || h.begins[id] != 2 || h.seals[id] != 1 || h.aborts[id] != 0 ||
					string(h.sealed[id]) != "rooAdatA" || len(c.publicationRestoreFailures) != 0 {
					t.Fatalf("retry failed: ready=%t sealed=%q err=%v", ready, h.sealed[id], err)
				}
			})
		}
	}
}

// A non-import failure (the control plane's abort lookup for one restore) is
// recorded and the pass still imports the next restore.
func TestPublicationRestoreAbortLookupFailureDoesNotBlockNextRestore(t *testing.T) {
	low, high, backend := publicationRestorePairFixture(t)
	c, h := newPublicationRestorePairHarness(t, backend, low, high)
	h.abortGetFails[low.OperationID] = true
	err := c.ReconcilePublicationRestores(context.Background())
	failures := publicationRestoreFailuresOf(err)
	if len(failures) != 1 || failures[0].OperationID != low.OperationID || failures[0].Class != PublicationRestoreControlPlane || failures[0].Attempt != 1 || failures[0].RetryAfter != 0 {
		t.Fatalf("failures %+v", failures)
	}
	if ready, err := c.publicationRestorePrepared(high); err != nil || !ready {
		t.Fatal("later restore blocked by an earlier abort lookup", err)
	}
	if h.begins[low.OperationID] != 0 {
		t.Fatal("imported without abort lookup")
	}
	// Abort lookups are never deferred, and a persisting failure is reported
	// once (attempt grows).
	err = c.ReconcilePublicationRestores(context.Background())
	if failures = publicationRestoreFailuresOf(err); len(failures) != 1 || failures[0].Attempt != 2 {
		t.Fatalf("second pass %+v", failures)
	}
	h.mu.Lock()
	h.abortGetFails[low.OperationID] = false
	h.mu.Unlock()
	if err = c.ReconcilePublicationRestores(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ready, err := c.publicationRestorePrepared(low); err != nil || !ready {
		t.Fatal("recovered restore not imported", err)
	}
}

// A deferred import never defers abort handling: an operator abort of the
// held restore is acted on at the next pass, inside its import backoff.
func TestPublicationRestoreDeferredImportStillHandlesAbort(t *testing.T) {
	low, high, backend := publicationRestorePairFixture(t)
	corruptPublicationChunk(t, backend, "rooA")
	c, h := newPublicationRestorePairHarness(t, backend, low, high)
	if err := c.ReconcilePublicationRestores(context.Background()); err == nil {
		t.Fatal("corrupt chunk accepted")
	}
	spec, _ := low.PublicationRestoreSpec()
	h.mu.Lock()
	h.abortFor[low.OperationID] = &machines.PublicationRestoreAbort{Command: low, Abort: hostruntime.PublicationImportAbort{Spec: spec, AbortOperationID: strings.Repeat("f", 32), RequestedAt: time.Now().UTC()}, State: "requested"}
	h.mu.Unlock()
	err := c.ReconcilePublicationRestores(context.Background())
	failures := publicationRestoreFailuresOf(err)
	if h.drains.Load() != 1 || len(failures) != 1 || failures[0].OperationID != low.OperationID || failures[0].Class != PublicationRestoreAbortFailed || failures[0].RetryAfter != 0 {
		t.Fatalf("abort of a deferred restore not handled: drains %d failures %+v", h.drains.Load(), failures)
	}
	if s, _, err := c.readPublicationRestore(low); err != nil || s.Abort == nil || !s.Drained {
		t.Fatal("abort not journaled", err)
	}
}

// A scratch write failure is the helper's, not the store's.
func TestPublicationRestoreScratchWriteFailureIsHelperClass(t *testing.T) {
	low, high, backend := publicationRestorePairFixture(t)
	c, h := newPublicationRestorePairHarness(t, backend, low, high)
	h.writeFails[low.OperationID] = true
	failures := publicationRestoreFailuresOf(c.ReconcilePublicationRestores(context.Background()))
	if len(failures) != 1 || failures[0].Class != PublicationRestoreHelper {
		t.Fatalf("failures %+v", failures)
	}
}

// An unavailable scratch writer is a helper failure, refused before any store
// read, never a nil dereference inside reconstruction.
func TestPublicationRestoreNilWriterIsHelperClass(t *testing.T) {
	low, high, backend := publicationRestorePairFixture(t)
	c, h := newPublicationRestorePairHarness(t, backend, low, high)
	c.mu.Lock()
	c.publicationRestoreRuntime.Writer = func(context.Context, string, machines.Command, string, func(context.Context) (executiongrant.Grant, error)) (io.WriterAt, error) {
		return nil, nil
	}
	c.mu.Unlock()
	failures := publicationRestoreFailuresOf(c.ReconcilePublicationRestores(context.Background()))
	if len(failures) != 1 || failures[0].OperationID != low.OperationID || failures[0].Class != PublicationRestoreHelper || h.seals[low.OperationID] != 0 {
		t.Fatalf("failures %+v seals %d", failures, h.seals[low.OperationID])
	}
}

func TestPublicationRestoreWorkerReportsTypedFailures(t *testing.T) {
	low, high, backend := publicationRestorePairFixture(t)
	corruptPublicationChunk(t, backend, "rooA")
	c, _ := newPublicationRestorePairHarness(t, backend, low, high)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan []PublicationRestoreFailure, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.RunPublicationRestoreWorker(ctx, func(f []PublicationRestoreFailure) {
			select {
			case got <- f:
			default:
			}
			cancel()
		})
	}()
	select {
	case f := <-got:
		if len(f) != 1 || f[0].OperationID != low.OperationID || f[0].Class != PublicationRestoreIntegrityMismatch || f[0].Attempt != 1 {
			t.Fatalf("worker report %+v", f)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("worker did not report")
	}
	<-done
}

func TestPublicationRestoreFailureClassification(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want PublicationRestoreFailureClass
	}{
		{snapshotexport.ErrIntegrity, PublicationRestoreIntegrityMismatch},
		{restoreStage(PublicationRestoreStoreUnreadable, fmt.Errorf("read: %w", snapshotexport.ErrIntegrity)), PublicationRestoreIntegrityMismatch},
		{snapshotpublication.ErrConflict, PublicationRestoreIntegrityMismatch},
		{errPublicationRestorePin, PublicationRestoreIntegrityMismatch},
		{restoreStage(PublicationRestoreStoreUnreadable, snapshotpublication.ErrNotFound), PublicationRestoreStoreMissing},
		{restoreStage(PublicationRestoreHelper, context.DeadlineExceeded), PublicationRestoreTimeout},
		{context.Canceled, PublicationRestoreCanceled},
		{restoreStage(PublicationRestoreStoreUnreadable, errors.New("s3 GET projects/p/chunks/raw/x: 500")), PublicationRestoreStoreUnreadable},
		{restoreStage(PublicationRestoreStoreUnreadable, restoreStage(PublicationRestoreHelper, errors.New("helper write"))), PublicationRestoreHelper},
		{restoreStage(PublicationRestoreStoreUnreadable, restoreStage(PublicationRestoreAuthority, errors.New("grant"))), PublicationRestoreAuthority},
		{restoreStage("bogus", errors.New("x")), PublicationRestoreJournal},
		{errors.New("untagged"), PublicationRestoreJournal},
	} {
		if got := classifyPublicationRestore(tc.err, PublicationRestoreJournal); got != tc.want {
			t.Errorf("%v: got %s want %s", tc.err, got, tc.want)
		}
	}
	// Attempt counts consecutive failures of one class; a new class restarts
	// it, so its cause is reported once too. Only imports back off.
	c := &Client{publicationRestoreClock: func() time.Time { return time.Unix(0, 0) }}
	op := strings.Repeat("a", 32)
	for i, step := range []struct {
		err      error
		imported bool
		attempt  int
		retry    time.Duration
	}{{snapshotexport.ErrIntegrity, true, 1, 15 * time.Second}, {snapshotexport.ErrIntegrity, true, 2, 30 * time.Second}, {context.DeadlineExceeded, true, 1, time.Minute}, {restoreStage(PublicationRestoreControlPlane, errors.New("503")), false, 1, 0}} {
		f := publicationRestoreFailuresOf(c.publicationRestoreFailed(op, step.err, PublicationRestoreInternal, step.imported))
		if len(f) != 1 || f[0].Attempt != step.attempt || f[0].RetryAfter != step.retry {
			t.Errorf("step %d: %+v", i, f)
		}
	}
	if !c.publicationRestoreDeferred(op, time.Unix(59, 0)) || c.publicationRestoreDeferred(op, time.Unix(60, 0)) || c.publicationRestoreDeferred(strings.Repeat("b", 32), time.Unix(0, 0)) {
		t.Error("deferral window wrong")
	}
	if restoreStage(PublicationRestoreHelper, nil) != nil {
		t.Fatal("nil error tagged")
	}
	for failures, want := range map[int]time.Duration{1: 15 * time.Second, 2: 30 * time.Second, 3: time.Minute, 6: 8 * time.Minute, 7: 10 * time.Minute, 1000: 10 * time.Minute} {
		if got := publicationRestoreBackoff(failures); got != want {
			t.Errorf("backoff(%d) = %s want %s", failures, got, want)
		}
	}
	for f, want := range map[PublicationRestoreFailure]string{
		{Class: PublicationRestoreJournal, Attempt: 1}:                                                                                 "operation=node class=journal attempt=1 retry_after=0s",
		{OperationID: "../x\nclass=fake", Class: "secret-key-AKIA", Attempt: 3, RetryAfter: time.Minute}:                               "operation=invalid class=internal attempt=3 retry_after=1m0s",
		{OperationID: strings.Repeat("a", 32), Class: PublicationRestoreStoreMissing, Attempt: 1, RetryAfter: 1500 * time.Millisecond}: "operation=" + strings.Repeat("a", 32) + " class=store_missing attempt=1 retry_after=2s",
	} {
		if got := f.String(); got != want {
			t.Errorf("String() = %q want %q", got, want)
		}
	}
	if f := publicationRestoreFailuresOf(errors.Join(errors.New("raw"), context.Canceled)); len(f) != 1 || f[0].Class != PublicationRestoreCanceled {
		t.Fatalf("untyped error %+v", f)
	}
	if f := publicationRestoreFailuresOf(nil); f != nil {
		t.Fatal("nil error reported")
	}
}

// publicationRestoreReportAsOldControlPlane answers a failure report the way
// a control plane without SNP-56 (a) does, for harnesses that do not count.
func publicationRestoreReportAsOldControlPlane(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/v1/nodes/publication-restores/failure" {
		return false
	}
	http.Error(w, "not found", 404)
	return true
}

// passUntilImport runs passes, advancing the clock past the backoff, until
// an import of op has failed (a failure with a retry delay), and returns
// that pass's failures of op.
func (h *publicationRestorePairHarness) passUntilImport(c *Client, op string) []PublicationRestoreFailure {
	h.t.Helper()
	for range 4 {
		var mine []PublicationRestoreFailure
		imported := false
		for _, f := range publicationRestoreFailuresOf(c.ReconcilePublicationRestores(context.Background())) {
			if f.OperationID == op {
				mine = append(mine, f)
				imported = imported || f.RetryAfter > 0
			}
		}
		if imported {
			return mine
		}
		h.advance(publicationRestoreBackoffMax)
	}
	h.t.Fatal("no import of", op, "failed")
	return nil
}

// SNP-56 (a): each failed import is reported with a fresh attempt ID; the
// control plane's fifth counted failure makes the restore terminal, the node
// says so once, and the next pass acts on the abort without importing again.
// The boundary: four counted failures are not terminal, the fifth is, and a
// sixth report is never made.
func TestPublicationRestoreTerminalAtFifthCountedFailure(t *testing.T) {
	for _, class := range []string{"integrity_mismatch", "store_missing"} {
		t.Run(class, func(t *testing.T) {
			low, high, backend := publicationRestorePairFixture(t)
			key := corruptPublicationChunk(t, backend, "rooA")
			if class == "store_missing" {
				backend.mu.Lock()
				delete(backend.objects, key)
				backend.mu.Unlock()
			}
			c, h := newPublicationRestorePairHarness(t, backend, low, high)
			h.mu.Lock()
			h.cp = true
			h.mu.Unlock()
			for attempt := 1; attempt <= machines.PublicationRestoreTerminalAttempts; attempt++ {
				f := h.passUntilImport(c, low.OperationID)
				if len(f) != 1 || string(f[0].Class) != class || f[0].Counted != attempt || f[0].Terminal != (attempt == machines.PublicationRestoreTerminalAttempts) {
					t.Fatalf("attempt %d: %+v", attempt, f)
				}
			}
			ids := map[string]bool{}
			reports := h.reportSnapshot()
			for _, r := range reports {
				if r.OperationID != low.OperationID || r.Class != class || ids[r.AttemptID] {
					t.Fatalf("report %+v", r)
				}
				ids[r.AttemptID] = true
			}
			if len(reports) != machines.PublicationRestoreTerminalAttempts {
				t.Fatal("reports", len(reports))
			}
			begins, opens := h.begins[low.OperationID], h.opens.Load()
			// The abort the control plane requested is acted on at the next
			// pass, inside the import backoff; nothing is imported again.
			h.advance(publicationRestoreBackoffMax)
			failures := publicationRestoreFailuresOf(c.ReconcilePublicationRestores(context.Background()))
			if h.drains.Load() != 1 || len(failures) != 1 || failures[0].Class != PublicationRestoreAbortFailed {
				t.Fatalf("terminal abort not handled: drains %d %+v", h.drains.Load(), failures)
			}
			if s, _, err := c.readPublicationRestore(low); err != nil || s.Abort == nil || s.Abort.AbortOperationID != strings.Repeat("e", 32) || s.Prepared != nil {
				t.Fatal("terminal abort not journaled", err)
			}
			if h.begins[low.OperationID] != begins || h.opens.Load() != opens || len(h.reportSnapshot()) != machines.PublicationRestoreTerminalAttempts {
				t.Fatal("terminal restore imported or reported again")
			}
		})
	}
}

// A failure of another class neither counts nor resets the count, so a
// flapping store cannot keep a corrupt restore held; it is still reported.
func TestPublicationRestoreMixedClassesCountOnlyTerminal(t *testing.T) {
	low, high, backend := publicationRestorePairFixture(t)
	corruptPublicationChunk(t, backend, "rooA")
	c, h := newPublicationRestorePairHarness(t, backend, low, high)
	h.mu.Lock()
	h.cp = true
	h.mu.Unlock()
	// high would import, and fail too while the backend is down: its import
	// is already prepared in the helper, so it never opens the backend.
	spec, _ := high.PublicationRestoreSpec()
	h.helper[high.OperationID] = &hostruntime.PublicationImportStatus{Version: 1, Spec: spec, CommandSHA256: high.SHA256(), State: "prepared"}
	for i, step := range []struct {
		down    bool
		class   PublicationRestoreFailureClass
		counted int
	}{{false, PublicationRestoreIntegrityMismatch, 1}, {true, PublicationRestoreBackendUnavailable, 1}, {false, PublicationRestoreIntegrityMismatch, 2}, {true, PublicationRestoreBackendUnavailable, 2}, {false, PublicationRestoreIntegrityMismatch, 3}, {false, PublicationRestoreIntegrityMismatch, 4}, {true, PublicationRestoreBackendUnavailable, 4}, {false, PublicationRestoreIntegrityMismatch, 5}} {
		h.openFails.Store(step.down)
		f := h.passUntilImport(c, low.OperationID)
		if len(f) != 1 || f[0].Class != step.class || f[0].Counted != step.counted || f[0].Terminal != (step.counted == 5) {
			t.Fatalf("step %d: %+v", i, f)
		}
	}
	if reports := h.reportSnapshot(); len(reports) != 8 || reports[1].Class != "backend_unavailable" {
		t.Fatal("reports", reports)
	}
}

// A report the control plane did not acknowledge is resent with the same
// attempt ID, so a lost reply is a replay and never a second count; a 404
// (a control plane without the route) drops it.
func TestPublicationRestoreFailureReportRetriedIdempotently(t *testing.T) {
	low, high, backend := publicationRestorePairFixture(t)
	corruptPublicationChunk(t, backend, "rooA")
	c, h := newPublicationRestorePairHarness(t, backend, low, high)
	h.mu.Lock()
	h.cp = true
	h.reportFails[low.OperationID] = 1
	h.mu.Unlock()
	if f := h.passUntilImport(c, low.OperationID); len(f) != 1 || f[0].Counted != 0 {
		t.Fatalf("unacknowledged report %+v", f)
	}
	// Inside the backoff the next pass only resends the pending report.
	if err := c.ReconcilePublicationRestores(context.Background()); err != nil {
		t.Fatal(err)
	}
	if reports := h.reportSnapshot(); len(reports) != 2 || reports[0].AttemptID != reports[1].AttemptID || h.counted[low.OperationID] != 1 {
		t.Fatal("pending report not resent once", reports)
	}
	h.mu.Lock()
	h.lostReply[low.OperationID] = 1
	h.mu.Unlock()
	h.passUntilImport(c, low.OperationID)
	if err := c.ReconcilePublicationRestores(context.Background()); err != nil {
		t.Fatal(err)
	}
	if reports := h.reportSnapshot(); len(reports) != 4 || reports[2].AttemptID != reports[3].AttemptID || reports[2].AttemptID == reports[1].AttemptID || h.counted[low.OperationID] != 2 {
		t.Fatal("lost reply counted twice or not resent", reports, h.counted)
	}
	// Nothing pending: an idle pass sends nothing.
	if err := c.ReconcilePublicationRestores(context.Background()); err != nil || len(h.reportSnapshot()) != 4 {
		t.Fatal("idle pass reported", err, len(h.reportSnapshot()))
	}
	h.mu.Lock()
	h.cp = false
	h.mu.Unlock()
	h.passUntilImport(c, low.OperationID)
	if err := c.ReconcilePublicationRestores(context.Background()); err != nil || len(h.reportSnapshot()) != 4 || h.refused != 1 {
		t.Fatal("refused report resent", err, len(h.reportSnapshot()), h.refused)
	}
}

// A newer failed import replaces a report the control plane has not
// acknowledged, so the control plane sees the latest attempt and its class,
// never a stale one resent in its place.
func TestPublicationRestoreFailureReportReplacedByNewerFailure(t *testing.T) {
	low, high, backend := publicationRestorePairFixture(t)
	corruptPublicationChunk(t, backend, "rooA")
	c, h := newPublicationRestorePairHarness(t, backend, low, high)
	h.mu.Lock()
	h.cp = true
	h.reportFails[low.OperationID] = 3
	h.mu.Unlock()
	h.passUntilImport(c, low.OperationID)
	// Past the backoff: the pending report is resent (503), the import fails
	// again and its new report replaces the pending one (503).
	h.advance(publicationRestoreBackoffMax)
	c.ReconcilePublicationRestores(context.Background())
	// Inside the backoff: only the newer pending report is resent, and
	// acknowledged.
	if err := c.ReconcilePublicationRestores(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := h.reportSnapshot()
	if len(r) != 4 || r[0].AttemptID != r[1].AttemptID || r[2].AttemptID != r[3].AttemptID || r[2].AttemptID == r[0].AttemptID {
		t.Fatal("newer failure did not replace the pending report", r)
	}
	if h.lastAttempt[low.OperationID] != r[2].AttemptID || h.counted[low.OperationID] != 1 {
		t.Fatal("acknowledged attempt", h.lastAttempt, h.counted)
	}
}

// Simulate the S3 reader losing the connection after delivering one byte.
// A successful short response is a different case and must fail integrity.
type interruptedRestoreBackend struct {
	*publicationTestBackend
	interrupt atomic.Bool
	match     func(string) bool
}

func (b *interruptedRestoreBackend) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	r, err := b.publicationTestBackend.Open(ctx, key)
	if err != nil || !b.interrupt.Load() || !b.match(key) {
		return r, err
	}
	return struct {
		io.Reader
		io.Closer
	}{io.MultiReader(io.LimitReader(r, 1), iotest.ErrReader(snapshotstore.ErrUnavailable)), r}, nil
}

func TestPublicationRestoreInterruptedChunkNeverCountsTowardAbort(t *testing.T) {
	for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			low, _, store := publicationRestorePairVersion(t, version)
			backend := &interruptedRestoreBackend{publicationTestBackend: store, match: func(key string) bool {
				return strings.Contains(key, "/chunks/")
			}}
			backend.interrupt.Store(true)
			c, h := newPublicationRestorePairHarness(t, backend, low)
			h.mu.Lock()
			h.cp = true
			h.mu.Unlock()
			id := low.OperationID
			for attempt := 1; attempt <= machines.PublicationRestoreTerminalAttempts; attempt++ {
				f := h.passUntilImport(c, id)
				if len(f) != 1 || f[0].Class != PublicationRestoreStoreUnreadable || f[0].Counted != 0 || f[0].Terminal {
					t.Fatalf("interrupted chunk attempt %d: %+v", attempt, f)
				}
				if reports := h.reportSnapshot(); len(reports) != attempt || reports[attempt-1].Class != "store_unreadable" || h.counted[id] != 0 || h.terminal[id] || h.seals[id] != 0 || h.aborts[id] != 0 || !bytes.Equal(h.written[id], make([]byte, 8)) {
					t.Fatal("partial chunk counted, written or settled", attempt)
				}
			}
			backend.interrupt.Store(false)
			h.advance(publicationRestoreBackoffMax)
			if err := c.ReconcilePublicationRestores(t.Context()); err != nil {
				t.Fatal(err)
			}
			if ready, err := c.publicationRestorePrepared(low); err != nil || !ready || h.seals[id] != 1 || h.aborts[id] != 0 || string(h.sealed[id]) != "rooAdatA" {
				t.Fatal("restore did not recover when reads resumed", err)
			}
		})
	}
}

// Both the initial catalog lookup and the pinned reread after Begin can
// lose their connection. Neither partial response proves manifest damage.
func TestPublicationRestoreInterruptedManifestNeverCountsTowardAbort(t *testing.T) {
	for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
		for _, stage := range []string{"catalog", "after-begin"} {
			t.Run(fmt.Sprintf("v%d/%s", version, stage), func(t *testing.T) {
				command, _, store := publicationRestorePairVersion(t, version)
				id := command.OperationID
				var reads atomic.Int32
				backend := &interruptedRestoreBackend{publicationTestBackend: store, match: func(key string) bool {
					if !strings.HasSuffix(key, "/manifest-v1.json") {
						return false
					}
					return stage == "catalog" || reads.Add(1) == 2
				}}
				backend.interrupt.Store(true)
				c, h := newPublicationRestorePairHarness(t, backend, command)
				h.mu.Lock()
				h.cp = true
				h.mu.Unlock()
				wantBegins := 0
				for attempt := 1; attempt <= machines.PublicationRestoreTerminalAttempts; attempt++ {
					reads.Store(0)
					failures := h.passUntilImport(c, id)
					if len(failures) != 1 || failures[0].Class != PublicationRestoreStoreUnreadable || failures[0].Counted != 0 || failures[0].Terminal {
						t.Fatalf("interrupted manifest attempt %d: %+v", attempt, failures)
					}
					if reports := h.reportSnapshot(); len(reports) != attempt || reports[attempt-1].Class != "store_unreadable" || h.counted[id] != 0 || h.terminal[id] {
						t.Fatalf("attempt %d: unexpected control plane reports: %+v", attempt, reports)
					}
					if stage == "after-begin" {
						wantBegins++
					}
					if h.begins[id] != wantBegins || h.writeCalls != 0 || h.seals[id] != 0 || h.aborts[id] != 0 {
						t.Fatalf("attempt %d: begins=%d writes=%d seals=%d aborts=%d", attempt, h.begins[id], h.writeCalls, h.seals[id], h.aborts[id])
					}
					if _, err := c.RuntimeCommand(t.Context(), id, "start"); err == nil || err.Error() != "publication restore import not prepared" {
						t.Fatalf("attempt %d: unexpected start gate: %v", attempt, err)
					}
				}
				backend.interrupt.Store(false)
				h.advance(publicationRestoreBackoffMax)
				if err := c.ReconcilePublicationRestores(t.Context()); err != nil {
					t.Fatal(err)
				}
				if ready, err := c.publicationRestorePrepared(command); err != nil || !ready || h.begins[id] != wantBegins+1 || h.seals[id] != 1 || h.aborts[id] != 0 || string(h.sealed[id]) != "rooAdatA" {
					t.Fatal("restore did not recover when manifest reads resumed", err)
				}
			})
		}
	}
}

// A sealed pair is still unavailable for start until its exact receipt
// reaches the node journal. Seed the simulated control plane one counted
// failure below abort, then keep the same node and backoff clock throughout.
func TestPublicationRestoreLostSealReportAndLookup(t *testing.T) {
	for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			command, _, backend := publicationRestorePairVersion(t, version)
			id := command.OperationID
			c, h := newPublicationRestorePairHarness(t, backend, command)
			const prior = machines.PublicationRestoreTerminalAttempts - 1
			h.mu.Lock()
			h.cp = true
			h.counted[id] = prior
			h.lostReply[id] = 1 // Commit the first report, then answer 503.
			h.mu.Unlock()

			runtime := c.publicationRestoreRuntime
			seal, lookup := runtime.Seal, runtime.Lookup
			lost := errors.New("lost seal reply")
			runtime.Seal = func(ctx context.Context, socket string, cmd machines.Command, grant executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
				if _, err := seal(ctx, socket, cmd, grant); err != nil {
					t.Fatal(err)
				}
				return hostruntime.PublicationImportStatus{}, lost
			}
			lookups := 0
			runtime.Lookup = func(ctx context.Context, socket string, cmd machines.Command) (hostruntime.PublicationImportStatus, bool, error) {
				lookups++
				status, found, err := lookup(ctx, socket, cmd)
				if lookups == 2 {
					spec := status.Spec
					status.Spec.Source.PublicationManifestSHA256 = strings.Repeat("0", 64)
					if !found || err != nil || status.State != "prepared" || !status.ValidFor(status.Spec) || status.ValidFor(spec) {
						t.Fatal("expected a well-formed receipt for a different manifest")
					}
				}
				return status, found, err
			}
			if err := c.SetPublicationRestoreRuntime(runtime); err != nil {
				t.Fatal(err)
			}
			pass := func() {
				t.Helper()
				if err := c.ReconcilePublicationRestores(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			failed := func(attempt, counted int) {
				t.Helper()
				err := c.ReconcilePublicationRestores(t.Context())
				if attempt == 1 && !errors.Is(err, lost) {
					t.Fatal("missing lost seal error", err)
				}
				want := PublicationRestoreFailure{OperationID: id, Class: PublicationRestoreHelper, Attempt: attempt,
					RetryAfter: publicationRestoreBackoff(attempt), Counted: counted}
				if got := publicationRestoreFailuresOf(err); len(got) != 1 || got[0] != want {
					t.Fatalf("got %+v, want %+v", got, want)
				}
				state, found, err := c.readPublicationRestore(command)
				if err != nil || !found || state.Prepared != nil || state.Abort != nil {
					t.Fatal("expected only a durable restore intent", err)
				}
				if _, err := c.RuntimeCommand(t.Context(), id, "start"); err == nil || err.Error() != "publication restore import not prepared" {
					t.Fatal("start was not blocked before authorization", err)
				}
			}
			failed(1, 0) // The node has no acknowledged count yet.
			writes := h.writeCalls
			if writes == 0 || !bytes.Equal(h.sealed[id], []byte("rooAdatA")) {
				t.Fatal("seal did not retain the reconstructed pair")
			}
			h.advance(publicationRestoreBackoff(1) - time.Nanosecond)
			pass()
			reports := h.reportSnapshot()
			if len(reports) != 2 || reports[0].Class != "helper" || reports[0] != reports[1] || lookups != 1 {
				t.Fatal("expected only the identical pending report during backoff", reports, lookups)
			}
			h.advance(time.Nanosecond)
			failed(2, prior)
			h.advance(publicationRestoreBackoff(2) - time.Nanosecond)
			pass()
			if lookups != 2 {
				t.Fatal("retried the rejected lookup early", lookups)
			}
			h.advance(time.Nanosecond)
			pass()
			pass() // The prepared journal now suffices without another lookup.
			state, found, err := c.readPublicationRestore(command)
			spec, specErr := command.PublicationRestoreSpec()
			if err != nil || specErr != nil || !found || state.Prepared == nil || state.Prepared.State != "prepared" ||
				!state.Prepared.ValidFor(spec) || state.Abort != nil || c.publicationRestoreFailures[id] != nil {
				t.Fatal("exact prepared receipt did not settle the import", err, specErr)
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			if len(h.reports) != 3 || h.reports[2].Class != "helper" || h.reports[2].AttemptID == reports[0].AttemptID ||
				h.counted[id] != prior || h.terminal[id] || h.abortFor[id] != nil || h.drains.Load() != 0 || h.aborts[id] != 0 {
				t.Fatal("helper failures changed accounting or triggered abort", h.reports, h.counted[id])
			}
			if lookups != 3 || h.opens.Load() != 1 || h.begins[id] != 1 || h.writeCalls != writes || h.seals[id] != 1 {
				t.Fatal("prepared recovery repeated import work", lookups, h.opens.Load(), h.begins[id], h.writeCalls, h.seals[id])
			}
		})
	}
}

func TestPublicationRestoreDelayedTerminal(t *testing.T) {
	for lost, name := range []string{"before_abort", "after_abort_error"} {
		t.Run(name, func(t *testing.T) {
			low, _, backend := publicationRestorePairFixture(t)
			corruptPublicationChunk(t, backend, "rooA")
			c, h := newPublicationRestorePairHarness(t, backend, low)
			id := low.OperationID
			h.mu.Lock()
			h.cp = true
			h.mu.Unlock()
			const bound = machines.PublicationRestoreTerminalAttempts
			for attempt := 1; attempt < bound; attempt++ {
				f := h.passUntilImport(c, id)
				if len(f) != 1 || f[0].Counted != attempt || f[0].Terminal {
					t.Fatalf("before terminal: %+v", f)
				}
			}
			h.mu.Lock()
			h.lostReply[id] = 1 + lost
			h.mu.Unlock()
			fifth := h.passUntilImport(c, id)
			want := PublicationRestoreFailure{OperationID: id, Class: PublicationRestoreIntegrityMismatch, Attempt: bound, RetryAfter: publicationRestoreBackoff(bound)}
			if len(fifth) != 1 || fifth[0] != want {
				t.Fatalf("unconfirmed: %+v", fifth)
			}
			want.Terminal, want.Counted = true, bound
			opens := h.opens.Load()
			var recovered []PublicationRestoreFailure
			for pass := 1; pass <= 2; pass++ {
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				var failures []PublicationRestoreFailure
				c.RunPublicationRestoreWorkerWithRecovery(ctx, func(f []PublicationRestoreFailure) {
					failures = append(failures, f...)
					cancel()
				}, func(f PublicationRestoreFailure) {
					if !c.publicationRestoreMu.TryLock() {
						t.Fatal("notification under restore lock")
					}
					c.publicationRestoreMu.Unlock()
					recovered = append(recovered, f)
				})
				cancel()
				if len(recovered) != 1 || recovered[0] != want {
					t.Fatalf("pass %d recovered %+v", pass, recovered)
				}
				if len(failures) != 1 || failures[0] != (PublicationRestoreFailure{OperationID: id, Class: PublicationRestoreAbortFailed, Attempt: pass}) {
					t.Fatalf("pass %d failures %+v", pass, failures)
				}
			}
			reports := h.reportSnapshot()
			if len(reports) != bound+1+lost || h.opens.Load() != opens || h.drains.Load() != 2 {
				t.Fatalf("reports %d opens %d drains %d", len(reports), h.opens.Load(), h.drains.Load())
			}
			for _, r := range reports[bound:] {
				if r != reports[bound-1] {
					t.Fatal("changed fifth report")
				}
			}
		})
	}
}

func TestPublicationRestoreTerminalAcknowledgement(t *testing.T) {
	f := PublicationRestoreFailure{Class: PublicationRestoreStoreMissing}
	const missing = "store_missing"
	const mismatch = "integrity_mismatch"
	for _, reply := range []machines.PublicationRestoreFailureState{
		{LastClass: missing, TerminalClass: missing, Terminal: true, TerminalFailures: 4},
		{LastClass: missing, TerminalClass: missing, TerminalFailures: 5},
		{LastClass: mismatch, TerminalClass: missing, Terminal: true, TerminalFailures: 5},
		{LastClass: missing, TerminalClass: mismatch, Terminal: true, TerminalFailures: 5},
		{LastClass: mismatch, TerminalClass: mismatch, Terminal: true, TerminalFailures: 5},
	} {
		if f.withAcknowledgement(reply).Terminal {
			t.Fatalf("unrelated terminal %+v", reply)
		}
	}
	for _, class := range []PublicationRestoreFailureClass{PublicationRestoreStoreMissing, PublicationRestoreIntegrityMismatch, PublicationRestoreHelper} {
		f.Class = class
		reply := machines.PublicationRestoreFailureState{LastClass: string(class), TerminalClass: string(class), Terminal: true, TerminalFailures: 5}
		if f.withAcknowledgement(reply).Terminal != (class != PublicationRestoreHelper) {
			t.Fatalf("terminal class %s", class)
		}
	}
}

func TestPublicationRestoreTerminalAfterRelease(t *testing.T) {
	low, _, backend := publicationRestorePairFixture(t)
	corruptPublicationChunk(t, backend, "rooA")
	c, h := newPublicationRestorePairHarness(t, backend, low)
	id := low.OperationID
	h.mu.Lock()
	h.cp = true
	h.counted[id] = 4
	h.lostReply[id] = 2
	h.mu.Unlock()
	fifth := h.passUntilImport(c, id)
	if len(fifth) != 1 || fifth[0].Terminal {
		t.Fatalf("unconfirmed: %+v", fifth)
	}
	h.mu.Lock()
	requested := h.abortFor[id]
	h.mu.Unlock()
	if requested == nil {
		t.Fatal("missing abort")
	}
	// Resume at the durable removal receipt. Release succeeds on the pass
	// where the first retry of the failure report still receives a 503.
	now := time.Now().UTC()
	drained := *requested
	drained.State, drained.DrainedAt = "drained", &now
	receipt := hostruntime.PublicationImportAbortReceipt{Version: 1, Abort: drained.Abort, RemovedAt: now}
	state := publicationRestoreState{Version: 1, Spec: drained.Abort.Spec, Abort: &drained.Abort, Drained: true, AbortCompletion: &drained, AbortReceipt: &receipt}
	if err := c.savePublicationRestore(low, state); err != nil {
		t.Fatal(err)
	}
	var completions atomic.Int32
	h.mu.Lock()
	h.abortHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/publication-restores/abort-get":
			json.NewEncoder(w).Encode(map[string]any{"abort": drained})
		case "/v1/nodes/publication-restores/abort-complete":
			completions.Add(1)
			released := drained
			released.State, released.ReleasedAt, released.Receipt = "released", &now, &receipt
			json.NewEncoder(w).Encode(released)
		default:
			t.Error("unexpected request", r.URL.Path)
		}
	})
	h.mu.Unlock()
	opens := h.opens.Load()
	var recovered []PublicationRestoreFailure
	for pass, want := range []int{0, 1, 1} {
		if err := c.reconcilePublicationRestores(t.Context(), &recovered); err != nil {
			t.Fatal(err)
		}
		saved, _, err := c.readPublicationRestore(low)
		if err != nil || saved.AbortReleased == nil || completions.Load() != 1 || h.opens.Load() != opens || len(recovered) != want {
			t.Fatalf("pass %d release or notification: %v %+v", pass, err, recovered)
		}
	}
	reports := h.reportSnapshot()
	if len(reports) != 3 || reports[0] != reports[1] || reports[1] != reports[2] || !recovered[0].Terminal || recovered[0].Counted != 5 || recovered[0].Class != fifth[0].Class {
		t.Fatal("terminal replay after release")
	}
}
