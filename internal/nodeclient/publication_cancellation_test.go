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

type cancellationBlockingBackend struct {
	base  *publicationTestBackend
	block func(context.Context) error
}

func (b *cancellationBlockingBackend) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	return b.base.Open(ctx, key)
}
func (b *cancellationBlockingBackend) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error {
	return b.block(ctx)
}

type cancellationBlockingReader struct {
	ctx   context.Context
	block func(context.Context) error
}

func (r cancellationBlockingReader) ReadAt([]byte, int64) (int, error) { return 0, r.block(r.ctx) }

func TestPublicationCancellationDrainsAndRecovers(t *testing.T) {
	for _, phase := range []string{"before_begin", "blocked_put", "blocked_read", "drain_reply", "helper_reply", "helper_busy", "released_reply", "result_race"} {
		t.Run(phase, func(t *testing.T) {
			command := nodePublicationCommand()
			cancellation := machines.PublicationCancellation{Command: command, CancelOperationID: strings.Repeat("9", 32), RequestedAt: time.Now().UTC()}
			decision := hostruntime.ExportDecision{Version: 1, PublicationID: command.PublicationID, OperationID: command.OperationID, CommandSHA256: command.SHA256(), Outcome: "canceled"}
			raw, err := executiongrant.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			signer, err := executiongrant.NewSigner(raw)
			if err != nil {
				t.Fatal(err)
			}
			var requested, active atomic.Bool
			requested.Store(phase != "blocked_put" && phase != "blocked_read" && phase != "result_race")
			var drains, acks, releases, begins, opens atomic.Int32
			var mu sync.Mutex
			var completion *machines.PublicationCancellationCompletion
			var helper *hostruntime.ExportStatus
			var stateDir string
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/publications/cancellation-next", "/v1/nodes/publications/cancellation-get":
					var value *machines.PublicationCancellation
					if requested.Load() {
						value = &cancellation
					}
					json.NewEncoder(w).Encode(map[string]any{"cancellation": value})
				case "/v1/nodes/publications/next":
					json.NewEncoder(w).Encode(map[string]any{"command": command})
				case "/v1/nodes/publications/authorize":
					var in struct {
						PublicationID string `json:"publication_id"`
						CommandSHA256 string `json:"command_sha256"`
						Scope         string `json:"scope"`
					}
					if json.NewDecoder(r.Body).Decode(&in) != nil || in.PublicationID != command.PublicationID || in.CommandSHA256 != command.SHA256() {
						t.Error("wrong grant binding")
						http.Error(w, "bad", 400)
						return
					}
					hash := command.SHA256()
					if in.Scope == executiongrant.SnapshotExportReleaseScope {
						mu.Lock()
						ready := completion != nil
						mu.Unlock()
						if !ready {
							t.Error("release grant before drain")
							http.Error(w, "bad", 400)
							return
						}
						hash = decision.SHA256()
					}
					grant, e := signer.SignSnapshotExport(in.Scope, hash, command.NodeID, command.NodeGenerationSHA256, command.OperationID, time.Now().UTC())
					if e != nil {
						t.Error(e)
					}
					json.NewEncoder(w).Encode(machines.PublicationAuthorization{Grant: grant})
				case "/v1/nodes/publications/complete":
					if phase != "result_race" {
						t.Error("canceled worker completed")
					}
					requested.Store(true)
					http.Error(w, "cancellation won", 409)
				case "/v1/nodes/publications/drained":
					if active.Load() {
						t.Error("drain before data call joined")
					}
					var in machines.PublicationCancellation
					if json.NewDecoder(r.Body).Decode(&in) != nil || !samePublicationCancellation(&in, &cancellation) {
						t.Error("drain identity changed")
					}
					saved, e := readFileState(filepath.Join(stateDir, "publications", command.PublicationID+".json"))
					var state publicationState
					if e != nil || json.Unmarshal(saved, &state) != nil || !state.Drained || !samePublicationCancellation(state.Cancellation, &cancellation) {
						t.Error("drain not durable before ACK")
					}
					mu.Lock()
					if completion == nil {
						completion = &machines.PublicationCancellationCompletion{Cancellation: cancellation, Decision: decision, State: "drained", DrainedAt: time.Now().UTC()}
					}
					out := *completion
					mu.Unlock()
					if drains.Add(1) == 1 && phase == "drain_reply" {
						http.Error(w, "lost", 503)
						return
					}
					json.NewEncoder(w).Encode(map[string]any{"completion": out, "replayed": false})
				case "/v1/nodes/publications/cancellation-released":
					var in struct {
						Cancellation machines.PublicationCancellation `json:"cancellation"`
						Receipt      hostruntime.ExportStatus         `json:"receipt"`
					}
					if json.NewDecoder(r.Body).Decode(&in) != nil || !samePublicationCancellation(&in.Cancellation, &cancellation) || !in.Receipt.ValidFor(command) || in.Receipt.Decision == nil || in.Receipt.Decision.SHA256() != decision.SHA256() {
						t.Error("invalid cancellation release")
					}
					saved, e := readFileState(filepath.Join(stateDir, "publications", command.PublicationID+".json"))
					var state publicationState
					if e != nil || json.Unmarshal(saved, &state) != nil || state.CancelHelperReleased == nil {
						t.Error("helper release not durable before ACK")
					}
					mu.Lock()
					completion.State = "released"
					if completion.ReleasedAt == nil {
						now := time.Now().UTC()
						completion.ReleasedAt = &now
					}
					out := *completion
					mu.Unlock()
					if acks.Add(1) == 1 && phase == "released_reply" {
						http.Error(w, "lost", 503)
						return
					}
					json.NewEncoder(w).Encode(map[string]any{"completion": out, "replayed": false})
				default:
					t.Error("unexpected route", r.URL.Path)
					http.Error(w, "bad", 400)
				}
			})
			open, dir := commandClientFixture(t, handler)
			stateDir = dir
			entered := make(chan struct{})
			canceled := make(chan struct{})
			leave := make(chan struct{})
			block := func(ctx context.Context) error {
				active.Store(true)
				close(entered)
				<-ctx.Done()
				close(canceled)
				<-leave
				active.Store(false)
				return ctx.Err()
			}
			base := &publicationTestBackend{objects: map[string][]byte{}}
			var backend snapshotpublication.Backend = base
			if phase == "blocked_put" {
				backend = &cancellationBlockingBackend{base: base, block: block}
			}
			configure := func(c *Client, withBackend bool) {
				c.mu.Lock()
				c.cfg.PublicationReconciliation = true
				c.cfg.HelperSocket = "/tmp/publication-helper"
				c.mu.Unlock()
				if withBackend {
					e := c.SetPublicationBackend(machines.PublicationBackend{ID: command.BackendID, ConfigSHA256: command.BackendConfigSHA256, Scope: command.BackendScope, Enabled: true}, func(context.Context) (snapshotpublication.Backend, func(), error) {
						opens.Add(1)
						return backend, func() {
							if active.Load() {
								t.Error("backend closed before data call joined")
							}
						}, nil
					})
					if e != nil {
						t.Fatal(e)
					}
				}
				e := c.SetPublicationRuntime(PublicationRuntime{
					Begin: func(context.Context, string, hostruntime.ExportCommand, executiongrant.Grant) (hostruntime.ExportStatus, error) {
						begins.Add(1)
						s := hostruntime.ExportStatus{Version: 1, Command: command, CommandSHA256: command.SHA256(), State: "prepared"}
						mu.Lock()
						helper = &s
						mu.Unlock()
						return s, nil
					},
					Lookup: func(context.Context, string, hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error) {
						mu.Lock()
						defer mu.Unlock()
						if helper == nil {
							return hostruntime.ExportStatus{}, false, nil
						}
						return *helper, true, nil
					},
					Reader: func(ctx context.Context, _ string, _ hostruntime.ExportCommand, role string, _ func(context.Context) (executiongrant.Grant, error)) (io.ReaderAt, error) {
						if phase == "blocked_read" {
							return cancellationBlockingReader{ctx: ctx, block: block}, nil
						}
						return bytes.NewReader([]byte(role)), nil
					},
					Release: func(_ context.Context, _ string, _ hostruntime.ExportCommand, d hostruntime.ExportDecision, g executiongrant.Grant) (hostruntime.ExportStatus, error) {
						if active.Load() {
							t.Error("helper released before drain")
						}
						if d.SHA256() != decision.SHA256() || executiongrant.VerifySnapshotExportFor(signer.PublicKey(), g, executiongrant.SnapshotExportReleaseScope, decision.SHA256(), command.NodeID, command.NodeGenerationSHA256, command.OperationID, time.Now().UTC()) != nil {
							t.Error("wrong canceled release authority")
						}
						count := releases.Add(1)
						s := hostruntime.ExportStatus{Version: 1, Command: command, CommandSHA256: command.SHA256(), State: "released", Decision: &decision}
						if count == 1 && phase == "helper_busy" {
							s.State = "closing"
						}
						mu.Lock()
						helper = &s
						mu.Unlock()
						if count == 1 && (phase == "helper_reply" || phase == "helper_busy") {
							return hostruntime.ExportStatus{}, errors.New("release incomplete")
						}
						return s, nil
					},
				})
				if e != nil {
					t.Fatal(e)
				}
			}
			c := open()
			configure(c, phase == "blocked_put" || phase == "blocked_read" || phase == "result_race")
			if phase == "blocked_put" || phase == "blocked_read" {
				done := make(chan error, 1)
				go func() { done <- c.ReconcilePublications(context.Background()) }()
				select {
				case <-entered:
				case <-time.After(3 * time.Second):
					t.Fatal("data work not entered")
				}
				requested.Store(true)
				select {
				case <-canceled:
				case <-time.After(3 * time.Second):
					t.Fatal("watcher failed to cancel active work")
				}
				if drains.Load() != 0 {
					t.Fatal("drain posted before work joined")
				}
				close(leave)
				select {
				case err = <-done:
				case <-time.After(3 * time.Second):
					t.Fatal("drain failed to finish")
				}
				if err != nil {
					t.Fatal(err)
				}
			} else {
				err = c.ReconcilePublications(context.Background())
				if phase == "before_begin" {
					if err != nil {
						t.Fatal(err)
					}
				} else {
					if err == nil {
						t.Fatal("injected failure ignored")
					}
				}
			}
			c.Close()
			c = open()
			defer c.Close()
			configure(c, false)
			// Exact cancellation cleanup must not need current storage configuration.
			if err = c.ReconcilePublications(context.Background()); err != nil {
				t.Fatal("recovery", err)
			}
			states, err := c.readPublications(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			state := states[command.PublicationID]
			if state.CancelReleased == nil || !state.Drained || state.Completion != nil || state.HelperReleased != nil {
				t.Fatal("wrong terminal branch")
			}
			if phase == "result_race" && state.Result == nil {
				t.Fatal("verified result was discarded")
			}
			if phase == "before_begin" && (begins.Load() != 0 || opens.Load() != 0) {
				t.Fatal("cancellation started data work")
			}
			wantReleases := int32(1)
			if phase == "helper_busy" {
				wantReleases = 2
			}
			if releases.Load() != wantReleases {
				t.Fatal("release replayed", releases.Load())
			}
		})
	}
}

func TestPublicationCancellationRejectsWrongBindingsAndJournalRegression(t *testing.T) {
	command := nodePublicationCommand()
	cancellation := machines.PublicationCancellation{Command: command, CancelOperationID: strings.Repeat("9", 32), RequestedAt: time.Now().UTC()}
	bad := cancellation
	bad.Command.NodeID = "different-node"
	var callbacks atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/publications/cancellation-next" {
			t.Error("unexpected data call", r.URL.Path)
		}
		json.NewEncoder(w).Encode(map[string]any{"cancellation": bad})
	}))
	c := open()
	defer c.Close()
	c.mu.Lock()
	c.cfg.PublicationReconciliation = true
	c.cfg.HelperSocket = "/tmp/helper"
	c.mu.Unlock()
	c.publicationRuntime.Lookup = func(context.Context, string, hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error) {
		callbacks.Add(1)
		return hostruntime.ExportStatus{}, false, nil
	}
	if err := c.ReconcilePublications(context.Background()); err == nil {
		t.Fatal("foreign-node cancellation accepted")
	}
	if callbacks.Load() != 0 {
		t.Fatal("invalid cancellation invoked helper")
	}
	s := publicationState{Version: 1, Command: command, CommandSHA256: command.SHA256(), Intent: true, Cancellation: &cancellation, Drained: true, Result: &machines.PublicationResult{Command: command, ManifestSHA256: strings.Repeat("2", 64)}}
	if err := c.savePublication(s); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*publicationState){
		func(v *publicationState) { v.Cancellation = nil; v.Drained = false },
		func(v *publicationState) { v.Drained = false },
		func(v *publicationState) { v.Result = nil },
		func(v *publicationState) {
			other := *v.Cancellation
			other.CancelOperationID = strings.Repeat("8", 32)
			v.Cancellation = &other
		},
		func(v *publicationState) {
			v.Completion = &machines.PublicationCompletion{PublicationID: command.PublicationID, OperationID: command.OperationID, CommandSHA256: command.SHA256(), State: "verified", CompletedAt: time.Now().UTC(), Decision: hostruntime.ExportDecision{Version: 1, PublicationID: command.PublicationID, OperationID: command.OperationID, CommandSHA256: command.SHA256(), Outcome: "verified", ManifestSHA256: s.Result.ManifestSHA256}}
		},
	} {
		changed := s
		change(&changed)
		if err := c.savePublication(changed); err == nil {
			t.Fatal("cancellation regression/conflicting completion accepted")
		}
	}
	decision := hostruntime.ExportDecision{Version: 1, PublicationID: command.PublicationID, OperationID: command.OperationID, CommandSHA256: command.SHA256(), Outcome: "canceled"}
	completion := machines.PublicationCancellationCompletion{Cancellation: cancellation, Decision: decision, State: "drained", DrainedAt: time.Now().UTC()}
	if !validPublicationCancellationCompletion(completion, s, false) {
		t.Fatal("valid drain rejected")
	}
	completion.Cancellation.CancelOperationID = strings.Repeat("8", 32)
	if validPublicationCancellationCompletion(completion, s, false) {
		t.Fatal("different cancellation acknowledgement accepted")
	}
}
