package nodeclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

func publicationHash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func nodePublicationCommand() hostruntime.ExportCommand {
	c := hostruntime.ExportCommand{Version: 1, PublicationID: strings.Repeat("a", 32), OperationID: strings.Repeat("b", 32), ProjectID: "project", SnapshotID: strings.Repeat("c", 32), SnapshotManifestSHA256: strings.Repeat("d", 64), NodeID: commandTestNode, NodeGenerationSHA256: strings.Repeat("e", 64), QualifiedProfileSHA256: strings.Repeat("f", 64), BackendID: "test-store", BackendConfigSHA256: strings.Repeat("1", 64), BackendScope: "local", StagingMiB: 40, RemoteMiB: 1}
	c.Source = snapshotexport.SourceSpec{ProjectID: c.ProjectID, SnapshotID: c.SnapshotID, SourceManifestSHA256: c.SnapshotManifestSHA256, Root: snapshotexport.DiskSpec{Bytes: 4, SHA256: publicationHash([]byte("root"))}, Data: snapshotexport.DiskSpec{Bytes: 4, SHA256: publicationHash([]byte("data"))}}
	return c
}

type publicationTestBackend struct {
	mu            sync.Mutex
	objects       map[string][]byte
	store         snapshotpublication.Backend
	storedKeys    []string
	ambiguous     bool
	failRead      bool
	puts          int
	putAttempts   int
	firstManifest []byte
	chunkOpens    int
}

func (b *publicationTestBackend) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.putAttempts++
	if b.store != nil {
		if err := b.store.PutIfAbsent(ctx, key, body, size); err != nil {
			return err
		}
		b.storedKeys = append(b.storedKeys, key)
	} else {
		if _, ok := b.objects[key]; ok {
			return snapshotpublication.ErrConflict
		}
		raw, e := io.ReadAll(io.LimitReader(body, size+1))
		if e != nil || int64(len(raw)) != size {
			return errors.New("bad body")
		}
		b.objects[key] = raw
	}
	b.puts++
	if b.ambiguous && strings.HasSuffix(key, "/manifest-v1.json") {
		b.ambiguous = false
		b.failRead = true
		return errors.New("manifest PUT reply lost")
	}
	return nil
}
func (b *publicationTestBackend) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if strings.Contains(key, "/chunks/") {
		b.chunkOpens++
	}
	if b.firstManifest != nil && strings.HasSuffix(key, "/manifest-v1.json") {
		raw := b.firstManifest
		b.firstManifest = nil
		return io.NopCloser(bytes.NewReader(raw)), nil
	}
	if b.failRead && strings.HasSuffix(key, "/manifest-v1.json") {
		b.failRead = false
		return nil, errors.New("readback unavailable")
	}
	if b.store != nil {
		return b.store.Open(ctx, key)
	}
	raw, ok := b.objects[key]
	if !ok {
		return nil, snapshotpublication.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(append([]byte(nil), raw...))), nil
}

type publicationTestReader struct {
	ctx     context.Context
	bytes   []byte
	refresh func(context.Context) (executiongrant.Grant, error)
	reads   *atomic.Int32
}

func (r publicationTestReader) ReadAt(b []byte, off int64) (int, error) {
	if off < int64(len(r.bytes)) {
		if _, e := r.refresh(r.ctx); e != nil {
			return 0, e
		}
		r.reads.Add(1)
	}
	return bytes.NewReader(r.bytes).ReadAt(b, off)
}

func TestPublicationWorkerRecoversLostManifestAndAcknowledgements(t *testing.T) {
	for _, failure := range []string{"manifest", "complete", "lost_journal", "release_reply", "released", "manifest_v2", "complete_v2", "lost_journal_v2", "release_reply_v2", "released_v2", "damaged_gzip_v2"} {
		t.Run(failure, func(t *testing.T) {
			runPublicationRecovery(t, failure, nodePublicationCommand(), &publicationTestBackend{objects: map[string][]byte{}}, []byte("root"), []byte("data"))
		})
	}
}

func TestPublicationWorkerLostManifestReplyWithDamagedData(t *testing.T) {
	for _, fault := range []string{"missing_data", "corrupt_data", "missing_data_v2", "corrupt_data_v2", "manifest_drift", "manifest_drift_v2"} {
		t.Run(fault, func(t *testing.T) {
			runPublicationRecovery(t, fault, nodePublicationCommand(), &publicationTestBackend{objects: map[string][]byte{}}, []byte("root"), []byte("data"))
		})
	}
}

// Each fixture disk fits one chunk. For a lost manifest acknowledgement,
// erase both source buffers before reopening the client on its journal.
func runPublicationRecovery(t *testing.T, failure string, command hostruntime.ExportCommand, backend *publicationTestBackend, root, data []byte) string {
	t.Helper()
	if len(root) == 0 || len(data) == 0 {
		t.Fatal("empty fixture disk")
	}
	command.Source.Root = snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: publicationHash(root)}
	command.Source.Data = snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: publicationHash(data)}
	command.RemoteMiB = (command.Source.Root.Bytes + command.Source.Data.Bytes + (1 << 20) - 1) >> 20
	if failure == "damaged_gzip_v2" {
		// Lose the manifest PUT reply, then damage the stored root
		// before the restarted worker can verify it.
		root = bytes.Repeat(root, 16384)
		command.Source.Root = snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: publicationHash(root)}
	}
	if strings.HasSuffix(failure, "_v2") {
		command.Version = 2
		command.PublicationFormat = nodeV2Format()
		failure = strings.TrimSuffix(failure, "_v2")
	}
	var fault string
	switch failure {
	case "damaged_gzip", "missing_data", "corrupt_data", "manifest_drift":
		fault, failure = failure, "manifest"
	}
	raw, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(raw)
	if e != nil {
		t.Fatal(e)
	}
	backend.ambiguous = failure == "manifest"
	var reads, beginCalls, releaseCalls, backendCalls, beginGrants, completeCalls, releaseAckCalls atomic.Int32
	var helperMu sync.Mutex
	var helper *hostruntime.ExportStatus
	var completionMu sync.Mutex
	var completion *machines.PublicationCompletion
	var dir string
	open, stateDir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/publications/cancellation-next", "/v1/nodes/publications/cancellation-get":
			json.NewEncoder(w).Encode(map[string]any{"cancellation": nil})
		case "/v1/nodes/publications/next":
			json.NewEncoder(w).Encode(map[string]any{"command": command})
		case "/v1/nodes/publications/authorize":
			var in struct {
				PublicationID string `json:"publication_id"`
				CommandSHA256 string `json:"command_sha256"`
				Scope         string `json:"scope"`
			}
			if json.NewDecoder(r.Body).Decode(&in) != nil || in.PublicationID != command.PublicationID || in.CommandSHA256 != command.SHA256() {
				t.Error("wrong authority request")
				http.Error(w, "bad", 400)
				return
			}
			hash := command.SHA256()
			if in.Scope == executiongrant.SnapshotExportBeginScope {
				beginGrants.Add(1)
				completionMu.Lock()
				terminal := completion != nil
				completionMu.Unlock()
				if terminal {
					http.Error(w, "already terminal", 409)
					return
				}
			}
			if in.Scope == executiongrant.SnapshotExportReleaseScope {
				completionMu.Lock()
				if completion == nil {
					completionMu.Unlock()
					t.Error("release before completion")
					http.Error(w, "bad", 400)
					return
				}
				hash = completion.Decision.SHA256()
				completionMu.Unlock()
			}
			grant, e := signer.SignSnapshotExport(in.Scope, hash, command.NodeID, command.NodeGenerationSHA256, command.OperationID, time.Now().UTC())
			if e != nil {
				t.Error(e)
			}
			json.NewEncoder(w).Encode(machines.PublicationAuthorization{Grant: grant})
		case "/v1/nodes/publications/complete":
			var in machines.PublicationResult
			if json.NewDecoder(r.Body).Decode(&in) != nil || !in.Valid() || in.Command.SHA256() != command.SHA256() {
				t.Error("wrong completion")
				http.Error(w, "bad", 400)
				return
			}
			saved, e := readFileState(filepath.Join(dir, "publications", command.PublicationID+".json"))
			var state publicationState
			if e != nil || json.Unmarshal(saved, &state) != nil || state.Result == nil {
				t.Error("result not durable before ACK")
			}
			completionMu.Lock()
			if completion == nil {
				completion = &machines.PublicationCompletion{PublicationID: command.PublicationID, OperationID: command.OperationID, CommandSHA256: command.SHA256(), State: "verified", Decision: hostruntime.ExportDecision{Version: 1, PublicationID: command.PublicationID, OperationID: command.OperationID, CommandSHA256: command.SHA256(), Outcome: "verified", ManifestSHA256: in.ManifestSHA256}, CompletedAt: time.Now().UTC()}
			}
			reply := *completion
			completionMu.Unlock()
			if completeCalls.Add(1) == 1 && (failure == "complete" || failure == "lost_journal") {
				http.Error(w, "committed reply lost", 503)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"completion": reply, "replayed": false})
		case "/v1/nodes/publications/released":
			var status hostruntime.ExportStatus
			if json.NewDecoder(r.Body).Decode(&status) != nil || !status.ValidFor(command) || status.State != "released" {
				t.Error("invalid released receipt")
			}
			saved, e := readFileState(filepath.Join(dir, "publications", command.PublicationID+".json"))
			var state publicationState
			if e != nil || json.Unmarshal(saved, &state) != nil || state.HelperReleased == nil {
				t.Error("release not durable before ACK")
			}
			completionMu.Lock()
			completion.State = "released"
			if completion.ReleasedAt == nil {
				now := time.Now().UTC()
				completion.ReleasedAt = &now
			}
			reply := *completion
			completionMu.Unlock()
			if releaseAckCalls.Add(1) == 1 && failure == "released" {
				http.Error(w, "committed reply lost", 503)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"completion": reply, "replayed": false})
		default:
			t.Error("unexpected path", r.URL.Path)
			http.Error(w, "missing", 404)
		}
	}))
	dir = stateDir
	configure := func(c *Client) {
		c.mu.Lock()
		c.cfg.PublicationReconciliation = true
		c.cfg.HelperSocket = "/tmp/test-helper"
		c.mu.Unlock()
		if e := c.SetPublicationBackend(machines.PublicationBackend{ID: command.BackendID, ConfigSHA256: command.BackendConfigSHA256, Scope: command.BackendScope, Enabled: true}, func(context.Context) (snapshotpublication.Backend, func(), error) {
			backendCalls.Add(1)
			return backend, func() {}, nil
		}); e != nil {
			t.Fatal(e)
		}
		runtime := PublicationRuntime{
			Lookup: func(context.Context, string, hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error) {
				helperMu.Lock()
				defer helperMu.Unlock()
				if helper == nil {
					return hostruntime.ExportStatus{}, false, nil
				}
				return *helper, true, nil
			},
			Begin: func(_ context.Context, _ string, c hostruntime.ExportCommand, _ executiongrant.Grant) (hostruntime.ExportStatus, error) {
				beginCalls.Add(1)
				helperMu.Lock()
				defer helperMu.Unlock()
				status := hostruntime.ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "prepared"}
				helper = &status
				return status, nil
			},
			Reader: func(ctx context.Context, _ string, c hostruntime.ExportCommand, role string, refresh func(context.Context) (executiongrant.Grant, error)) (io.ReaderAt, error) {
				if fault != "" && reads.Load() >= 2 {
					t.Error("reopened source reader after ambiguous manifest")
				}
				if c.SHA256() != command.SHA256() {
					t.Error("source changed")
				}
				if role == "root" {
					return publicationTestReader{ctx, root, refresh, &reads}, nil
				}
				if role != "data" {
					return nil, errors.New("unknown source disk")
				}
				return publicationTestReader{ctx, data, refresh, &reads}, nil
			},
			Release: func(_ context.Context, _ string, c hostruntime.ExportCommand, d hostruntime.ExportDecision, g executiongrant.Grant) (hostruntime.ExportStatus, error) {
				if executiongrant.VerifySnapshotExportFor(signer.PublicKey(), g, executiongrant.SnapshotExportReleaseScope, d.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, time.Now()) != nil {
					t.Error("wrong release authority")
				}
				helperMu.Lock()
				status := hostruntime.ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "released", Decision: &d}
				helper = &status
				helperMu.Unlock()
				if releaseCalls.Add(1) == 1 && failure == "release_reply" {
					return hostruntime.ExportStatus{}, errors.New("release reply lost")
				}
				return status, nil
			},
		}
		if e := c.SetPublicationRuntime(runtime); e != nil {
			t.Fatal(e)
		}
	}
	c := open()
	configure(c)
	if e = c.ReconcilePublications(context.Background()); e == nil {
		t.Fatal("injected failure ignored")
	}
	firstReads, firstBackend, firstGrants := reads.Load(), backendCalls.Load(), beginGrants.Load()
	c.Close()
	if failure == "manifest" {
		if completeCalls.Load() != 0 || releaseCalls.Load() != 0 || firstReads != 2 {
			t.Fatal("ambiguous manifest advanced before recovery")
		}
		clear(root)
		clear(data)
	}
	var originalPin string
	if fault != "" {
		probe := open()
		configure(probe)
		originalPin = checkDamagedObjectRetry(t, probe, backend, command, fault)
		probe.Close()
		if completeCalls.Load() != 0 || releaseCalls.Load() != 0 || reads.Load() != firstReads || beginGrants.Load() != firstGrants {
			t.Fatal("damaged publication completed, released or requested source access")
		}
	}
	if failure == "lost_journal" {
		if e = os.Remove(filepath.Join(dir, "publications", command.PublicationID+".json")); e != nil {
			t.Fatal(e)
		}
	}
	c = open()
	defer c.Close()
	configure(c)
	if failure != "manifest" && failure != "lost_journal" {
		c.mu.Lock()
		c.publicationBackend.Identity.Enabled = false
		c.mu.Unlock()
	}
	if e = c.ReconcilePublications(context.Background()); e != nil {
		t.Fatal("recovery", e)
	}
	records, e := c.readPublications(context.Background())
	if e != nil || len(records) != 1 || records[command.PublicationID].Released == nil {
		t.Fatal("terminal journal", e)
	}
	if reads.Load() != firstReads || reads.Load() != 2 || beginCalls.Load() != 1 || releaseCalls.Load() != 1 {
		t.Fatalf("replayed source/mutation: reads=%d begin=%d release=%d", reads.Load(), beginCalls.Load(), releaseCalls.Load())
	}
	if failure != "manifest" && failure != "lost_journal" && (backendCalls.Load() != firstBackend || beginGrants.Load() != firstGrants) {
		t.Fatal("historical recovery requested fresh backend/source")
	}
	backend.mu.Lock()
	puts := backend.puts
	backend.mu.Unlock()
	if failure == "manifest" && (backend.putAttempts != 3 || completeCalls.Load() != 1 || beginGrants.Load() != firstGrants) {
		t.Fatal("manifest recovery repeated writes, completion or source authorization")
	}
	if puts != 3 {
		t.Fatal("publication identity changed", puts)
	}
	if fault != "" {
		pin := records[command.PublicationID].Released.Decision.ManifestSHA256
		if pin != originalPin || backend.putAttempts != 3 || completeCalls.Load() != 1 || releaseAckCalls.Load() != 1 {
			t.Fatal("recovery changed pin or repeated writes, completion or release acknowledgement")
		}
		checkRecoveredPublicationDisks(t, backend, command, pin)
	}
	return records[command.PublicationID].Released.Decision.ManifestSHA256
}

// A readable manifest is insufficient. Verify its identity across reads
// and distinguish damaged objects from the original before completion.
func checkDamagedObjectRetry(t *testing.T, c *Client, backend *publicationTestBackend, command hostruntime.ExportCommand, fault string) string {
	t.Helper()
	engine, err := snapshotpublication.New(backend)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := engine.LookupVersioned(t.Context(), command.Source, command.PublicationID, command.EffectiveManifestVersion())
	if err != nil || pub.ManifestSHA256 == "" {
		t.Fatal("expected readable manifest", err)
	}
	key := "projects/" + command.ProjectID + "/chunks/raw/" + command.Source.Data.SHA256
	if fault == "damaged_gzip" {
		if pub.V2 == nil || len(pub.V2.Root.Extents) != 1 || pub.V2.Root.Extents[0].Encoding != "gzip" {
			t.Fatal("expected a stored gzip root")
		}
		key = "projects/" + command.ProjectID + "/chunks/gzip/" + pub.V2.Root.Extents[0].StoredSHA256
	}
	original := backend.objects[key]
	if len(original) == 0 {
		t.Fatal("missing fixture object")
	}
	var damaged []byte
	opens := backend.chunkOpens
	if fault == "manifest_drift" {
		// Both replies are canonical and name the same source. Only the first
		// substitutes the equal-length root extent for the data extent.
		if pub.V1 != nil {
			pub.V1.Data.Extents[0].SHA256 = pub.V1.Root.Extents[0].SHA256
			backend.firstManifest, err = pub.V1.Canonical()
		} else {
			pub.V2.Data.Extents[0] = pub.V2.Root.Extents[0]
			pub.V2.Data.Extents[0].Role = "data"
			backend.firstManifest, err = pub.V2.Canonical()
		}
		if err != nil || publicationHash(backend.firstManifest) == pub.ManifestSHA256 {
			t.Fatal("expected distinct canonical manifest", err)
		}
		damaged = original
	} else if fault == "missing_data" {
		delete(backend.objects, key)
	} else {
		damaged = bytes.Clone(original)
		damaged[len(damaged)-1] ^= 1
		backend.objects[key] = bytes.Clone(damaged)
	}
	if err := c.ReconcilePublications(t.Context()); err == nil || !strings.Contains(err.Error(), "existing publication failed byte verification") {
		t.Fatal("expected byte verification refusal", err)
	}
	states, err := c.readPublications(t.Context())
	state := states[command.PublicationID]
	if err != nil || len(states) != 1 || state.CommandSHA256 != command.SHA256() || !state.Intent || state.Prepared == nil || state.Result != nil || state.Completion != nil || state.HelperReleased != nil || state.Released != nil {
		t.Fatal("damaged publication lost prepared state or advanced", err)
	}
	if fault == "manifest_drift" && (backend.firstManifest != nil || backend.chunkOpens != opens) {
		t.Fatal("manifest drift must stop before chunk reads")
	}
	if got, present := backend.objects[key]; backend.putAttempts != 3 || present != (damaged != nil) || !bytes.Equal(got, damaged) {
		t.Fatal("worker rewrote damaged publication")
	}
	// Only the fixture supplies the original bytes at the same key.
	backend.objects[key] = original
	return pub.ManifestSHA256
}

func checkRecoveredPublicationDisks(t *testing.T, backend *publicationTestBackend, command hostruntime.ExportCommand, pin string) {
	t.Helper()
	engine, err := snapshotpublication.New(backend)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	scratch := func(name string) *os.File {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	r, d := scratch("root"), scratch("data")
	if _, err := engine.RestoreVersionedPinnedToScratch(t.Context(), command.Source, command.PublicationID, command.EffectiveManifestVersion(), pin, r, d); err != nil {
		t.Fatal("restore with released manifest digest", err)
	}
	for f, want := range map[*os.File]snapshotexport.DiskSpec{r: command.Source.Root, d: command.Source.Data} {
		if got, err := os.ReadFile(f.Name()); err != nil || int64(len(got)) != want.Bytes || publicationHash(got) != want.SHA256 {
			t.Fatal("restored disk mismatch", f.Name(), err)
		}
	}
}

func TestPublicationJournalRejectsRegressionAndUnsafeRecords(t *testing.T) {
	command := nodePublicationCommand()
	open, dir := commandClientFixture(t, http.NotFoundHandler())
	c := open()
	defer c.Close()
	s := publicationState{Version: 1, Command: command, CommandSHA256: command.SHA256(), Intent: true}
	if e := c.savePublication(s); e != nil {
		t.Fatal(e)
	}
	old := s
	s.Intent = false
	if c.savePublication(s) == nil {
		t.Fatal("intent regressed")
	}
	s = old
	s.Command.BackendConfigSHA256 = strings.Repeat("2", 64)
	s.CommandSHA256 = s.Command.SHA256()
	if c.savePublication(s) == nil {
		t.Fatal("destination rebound")
	}
	s = old
	s.Result = &machines.PublicationResult{Command: command, ManifestSHA256: strings.Repeat("3", 64)}
	if e := c.savePublication(s); e != nil {
		t.Fatal(e)
	}
	if c.savePublication(old) == nil {
		t.Fatal("result removed")
	}
	p := filepath.Join(dir, "publications", command.PublicationID+".json")
	if e := os.Chmod(p, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := c.readPublications(context.Background()); e == nil {
		t.Fatal("unsafe record mode accepted")
	}
}
func TestPublicationBackendMismatchAndDisabledWorkerDoNotPerformIO(t *testing.T) {
	command := nodePublicationCommand()
	var requests atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/cancellation-next") || strings.HasSuffix(r.URL.Path, "/cancellation-get") {
			json.NewEncoder(w).Encode(map[string]any{"cancellation": nil})
			return
		}
		requests.Add(1)
		http.Error(w, "unexpected", 500)
	}))
	c := open()
	defer c.Close()
	if e := c.ReconcilePublications(context.Background()); e != nil {
		t.Fatal(e)
	}
	if requests.Load() != 0 {
		t.Fatal("default worker enabled")
	}
	c.mu.Lock()
	c.cfg.PublicationReconciliation = true
	c.cfg.HelperSocket = "/tmp/helper"
	c.mu.Unlock()
	state := publicationState{Version: 1, Command: command, CommandSHA256: command.SHA256(), Intent: true}
	if e := c.savePublication(state); e != nil {
		t.Fatal(e)
	}
	var backendCalls atomic.Int32
	if e := c.SetPublicationBackend(machines.PublicationBackend{ID: command.BackendID, ConfigSHA256: strings.Repeat("0", 64), Scope: command.BackendScope, Enabled: true}, func(context.Context) (snapshotpublication.Backend, func(), error) {
		backendCalls.Add(1)
		return nil, nil, errors.New("unexpected")
	}); e != nil {
		t.Fatal(e)
	}
	c.publicationRuntime.Lookup = func(context.Context, string, hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error) {
		return hostruntime.ExportStatus{}, false, nil
	}
	if e := c.ReconcilePublications(context.Background()); e == nil || !strings.Contains(e.Error(), "backend unavailable or changed") {
		t.Fatal("changed backend accepted or rejected for unrelated reason", e)
	}
	if requests.Load() != 0 || backendCalls.Load() != 0 {
		t.Fatal("mismatch performed I/O")
	}
}
func TestPublicationWorkerDoesNotHoldClientMutexDuringBackendAndCancels(t *testing.T) {
	command := nodePublicationCommand()
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/cancellation-next") || strings.HasSuffix(r.URL.Path, "/cancellation-get") {
			json.NewEncoder(w).Encode(map[string]any{"cancellation": nil})
			return
		}
		http.NotFound(w, r)
	}))
	c := open()
	defer c.Close()
	c.mu.Lock()
	c.cfg.PublicationReconciliation = true
	c.cfg.HelperSocket = "/tmp/helper"
	c.mu.Unlock()
	prepared := hostruntime.ExportStatus{Version: 1, Command: command, CommandSHA256: command.SHA256(), State: "prepared"}
	if e := c.savePublication(publicationState{Version: 1, Command: command, CommandSHA256: command.SHA256(), Intent: true, Prepared: &prepared}); e != nil {
		t.Fatal(e)
	}
	entered := make(chan struct{})
	if e := c.SetPublicationBackend(machines.PublicationBackend{ID: command.BackendID, ConfigSHA256: command.BackendConfigSHA256, Scope: command.BackendScope, Enabled: true}, func(ctx context.Context) (snapshotpublication.Backend, func(), error) {
		close(entered)
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}); e != nil {
		t.Fatal(e)
	}
	if e := c.SetPublicationRuntime(PublicationRuntime{
		Begin: func(context.Context, string, hostruntime.ExportCommand, executiongrant.Grant) (hostruntime.ExportStatus, error) {
			return hostruntime.ExportStatus{}, errors.New("unexpected")
		},
		Lookup: func(context.Context, string, hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error) {
			return prepared, true, nil
		},
		Reader: func(context.Context, string, hostruntime.ExportCommand, string, func(context.Context) (executiongrant.Grant, error)) (io.ReaderAt, error) {
			return nil, errors.New("unexpected")
		},
		Release: func(context.Context, string, hostruntime.ExportCommand, hostruntime.ExportDecision, executiongrant.Grant) (hostruntime.ExportStatus, error) {
			return hostruntime.ExportStatus{}, errors.New("unexpected")
		},
	}); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); c.RunPublicationWorker(ctx, nil) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("backend not entered")
	}
	unlocked := make(chan struct{})
	go func() { c.mu.Lock(); c.mu.Unlock(); close(unlocked) }()
	select {
	case <-unlocked:
	case <-time.After(time.Second):
		t.Fatal("backend held heartbeat mutex")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("worker did not cancel")
	}
}
