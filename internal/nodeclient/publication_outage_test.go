package nodeclient

import (
	"bytes"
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
)

var errObjectStoreDown = errors.New("object store unavailable")

// outageBackend models an object store that becomes unavailable at a chosen
// point and stays down (both writes and reads) until restored.
type outageBackend struct {
	mu             sync.Mutex
	objects        map[string][]byte
	down           bool
	downAfterPuts  int
	downAtManifest bool
	puts, refused  int
}

func (b *outageBackend) trip(key string) bool {
	if !b.down && ((b.downAfterPuts >= 0 && b.puts >= b.downAfterPuts) || (b.downAtManifest && strings.HasSuffix(key, "/manifest-v1.json"))) {
		b.down = true
	}
	if b.down {
		b.refused++
	}
	return b.down
}
func (b *outageBackend) PutIfAbsent(_ context.Context, key string, body io.Reader, size int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.trip(key) {
		return errObjectStoreDown
	}
	if _, ok := b.objects[key]; ok {
		return snapshotpublication.ErrConflict
	}
	raw, e := io.ReadAll(io.LimitReader(body, size+1))
	if e != nil || int64(len(raw)) != size {
		return errors.New("bad body")
	}
	b.objects[key] = raw
	b.puts++
	return nil
}
func (b *outageBackend) Open(_ context.Context, key string) (io.ReadCloser, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.down {
		b.refused++
		return nil, errObjectStoreDown
	}
	raw, ok := b.objects[key]
	if !ok {
		return nil, snapshotpublication.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(append([]byte(nil), raw...))), nil
}
func (b *outageBackend) restore() {
	b.mu.Lock()
	b.down, b.downAfterPuts, b.downAtManifest = false, -1, false
	b.mu.Unlock()
}
func (b *outageBackend) manifestPresent() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k := range b.objects {
		if strings.HasSuffix(k, "/manifest-v1.json") {
			return true
		}
	}
	return false
}

// M7-02 object-store outage drill, node half: while the object store is down
// the publication is never reported complete (the CP cannot mark it durable),
// the manifest is never written, and the journal keeps the intent without a
// result. After recovery the same publication identity resumes, reuses chunks
// already stored, and completes exactly once.
func TestPublicationObjectStoreOutageNeverMarksDurableAndResumes(t *testing.T) {
	for name, configure := range map[string]func(*outageBackend){
		"before_first_put": func(b *outageBackend) { b.downAfterPuts = 0 },
		"mid_upload":       func(b *outageBackend) { b.downAfterPuts = 1 },
		"at_manifest":      func(b *outageBackend) { b.downAtManifest = true },
	} {
		t.Run(name, func(t *testing.T) {
			command := nodePublicationCommand()
			raw, e := executiongrant.GenerateKey()
			if e != nil {
				t.Fatal(e)
			}
			signer, e := executiongrant.NewSigner(raw)
			if e != nil {
				t.Fatal(e)
			}
			backend := &outageBackend{objects: map[string][]byte{}, downAfterPuts: -1}
			configure(backend)
			var completeCalls, beginCalls, reads atomic.Int32
			var mu sync.Mutex
			var helper *hostruntime.ExportStatus
			var completion *machines.PublicationCompletion
			open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/publications/collection-next":
					json.NewEncoder(w).Encode(map[string]any{"collection_page": nil})
				case "/v1/nodes/publications/cancellation-next", "/v1/nodes/publications/cancellation-get":
					json.NewEncoder(w).Encode(map[string]any{"cancellation": nil})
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
						if completion == nil {
							mu.Unlock()
							t.Error("release before completion")
							http.Error(w, "bad", 400)
							return
						}
						hash = completion.Decision.SHA256()
						mu.Unlock()
					}
					grant, e := signer.SignSnapshotExport(in.Scope, hash, command.NodeID, command.NodeGenerationSHA256, command.OperationID, time.Now().UTC())
					if e != nil {
						t.Error(e)
					}
					json.NewEncoder(w).Encode(machines.PublicationAuthorization{Grant: grant})
				case "/v1/nodes/publications/complete":
					completeCalls.Add(1)
					if !backend.manifestPresent() {
						t.Error("completion reported without a stored manifest")
					}
					var in machines.PublicationResult
					if json.NewDecoder(r.Body).Decode(&in) != nil || !in.Valid() {
						http.Error(w, "bad", 400)
						return
					}
					mu.Lock()
					if completion == nil {
						completion = &machines.PublicationCompletion{PublicationID: command.PublicationID, OperationID: command.OperationID, CommandSHA256: command.SHA256(), State: "verified", Decision: hostruntime.ExportDecision{Version: 1, PublicationID: command.PublicationID, OperationID: command.OperationID, CommandSHA256: command.SHA256(), Outcome: "verified", ManifestSHA256: in.ManifestSHA256}, CompletedAt: time.Now().UTC()}
					}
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
				default:
					t.Error("unexpected path", r.URL.Path)
					http.Error(w, "missing", 404)
				}
			}))
			c := open()
			defer c.Close()
			clock := time.Now()
			c.publicationPublishClock = func() time.Time { return clock }
			c.mu.Lock()
			c.cfg.PublicationReconciliation = true
			c.cfg.HelperSocket = "/tmp/test-helper"
			c.mu.Unlock()
			if e = c.SetPublicationBackend(machines.PublicationBackend{ID: command.BackendID, ConfigSHA256: command.BackendConfigSHA256, Scope: command.BackendScope, Enabled: true}, func(context.Context) (snapshotpublication.Backend, func(), error) {
				return backend, func() {}, nil
			}); e != nil {
				t.Fatal(e)
			}
			if e = c.SetPublicationRuntime(PublicationRuntime{
				Lookup: func(context.Context, string, hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error) {
					mu.Lock()
					defer mu.Unlock()
					if helper == nil {
						return hostruntime.ExportStatus{}, false, nil
					}
					return *helper, true, nil
				},
				Begin: func(_ context.Context, _ string, c hostruntime.ExportCommand, _ executiongrant.Grant) (hostruntime.ExportStatus, error) {
					beginCalls.Add(1)
					mu.Lock()
					defer mu.Unlock()
					status := hostruntime.ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "prepared"}
					helper = &status
					return status, nil
				},
				Reader: func(ctx context.Context, _ string, _ hostruntime.ExportCommand, role string, refresh func(context.Context) (executiongrant.Grant, error)) (io.ReaderAt, error) {
					return publicationTestReader{ctx, []byte(role), refresh, &reads}, nil
				},
				Release: func(_ context.Context, _ string, c hostruntime.ExportCommand, d hostruntime.ExportDecision, _ executiongrant.Grant) (hostruntime.ExportStatus, error) {
					mu.Lock()
					defer mu.Unlock()
					status := hostruntime.ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "released", Decision: &d}
					helper = &status
					return status, nil
				},
			}); e != nil {
				t.Fatal(e)
			}
			// A deferred pass never touches the store. Advance only the retry
			// clock and require a new refusal at each eligible pass.
			wantChunks := map[string]int{"before_first_put": 0, "mid_upload": 1, "at_manifest": 2}[name]
			previousRefusals := 0
			for pass := 0; pass < 3; pass++ {
				if pass > 0 {
					clock = clock.Add(publicationPublishBackoff(pass))
				}
				if e = c.ReconcilePublications(context.Background()); e == nil {
					t.Fatal("publication succeeded during object-store outage", pass)
				}
				backend.mu.Lock()
				refused, chunks := backend.refused, len(backend.objects)
				backend.mu.Unlock()
				if refused <= previousRefusals || chunks != wantChunks || errors.Is(e, errPublicationPublishDeferred) {
					t.Fatalf("pass %d: refusals %d -> %d, stored %d, want %d: %v", pass+1, previousRefusals, refused, chunks, wantChunks, e)
				}
				previousRefusals = refused
				if completeCalls.Load() != 0 || backend.manifestPresent() {
					t.Fatal("durability reported during outage", pass)
				}
				saved, e := readFileState(filepath.Join(dir, "publications", command.PublicationID+".json"))
				var state publicationState
				if e != nil || json.Unmarshal(saved, &state) != nil || !state.Intent || state.Result != nil || state.Completion != nil {
					t.Fatal("journal must retain intent without a result during outage", pass, e)
				}
			}
			backend.restore()
			// The failed passes deferred the next byte retry (SNP-57).
			if e = c.ReconcilePublications(context.Background()); !errors.Is(e, errPublicationPublishDeferred) {
				t.Fatal("retry inside the backoff window", e)
			}
			clock = clock.Add(publicationPublishBackoff(3))
			if e = c.ReconcilePublications(context.Background()); e != nil {
				t.Fatal("resume after outage", e)
			}
			if e = c.ReconcilePublications(context.Background()); e != nil {
				t.Fatal("idle pass after completion", e)
			}
			records, e := c.readPublications(context.Background())
			if e != nil || records[command.PublicationID].Released == nil {
				t.Fatal("terminal journal after recovery", e)
			}
			backend.mu.Lock()
			objects, puts := len(backend.objects), backend.puts
			backend.mu.Unlock()
			if completeCalls.Load() != 1 || beginCalls.Load() != 1 || objects != 3 || puts != 3 || !backend.manifestPresent() {
				t.Fatalf("resume identity: complete=%d begin=%d objects=%d puts=%d", completeCalls.Load(), beginCalls.Load(), objects, puts)
			}
		})
	}
}
