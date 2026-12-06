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

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/snapshotpublication"
)

type restoreAbortBackend struct {
	base  *publicationTestBackend
	block func(context.Context) error
}

func (b *restoreAbortBackend) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	if b.block != nil {
		return nil, b.block(ctx)
	}
	return b.base.Open(ctx, key)
}
func (*restoreAbortBackend) PutIfAbsent(context.Context, string, io.Reader, int64) error {
	return errors.New("unexpected upload")
}

type restoreAbortWriter struct {
	ctx   context.Context
	block func(context.Context) error
	raw   []byte
}

func (w restoreAbortWriter) WriteAt(p []byte, off int64) (int, error) {
	if w.block != nil {
		return 0, w.block(w.ctx)
	}
	return copy(w.raw[off:], p), nil
}
func TestPublicationRestoreAbortDrainsAndRecovers(t *testing.T) {
	for _, phase := range []string{"before_begin", "prepared", "blocked_backend", "blocked_write", "drain_reply", "helper_reply", "complete_reply", "seal_race"} {
		t.Run(phase, func(t *testing.T) {
			command, base := publicationRestoreFixture(t)
			spec, _ := command.PublicationRestoreSpec()
			abort := hostruntime.PublicationImportAbort{Spec: spec, AbortOperationID: strings.Repeat("f", 32), RequestedAt: time.Now().UTC()}
			raw, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(raw)
			var requested, active atomic.Bool
			requested.Store(phase != "blocked_backend" && phase != "blocked_write" && phase != "seal_race")
			var drains, completes, aborts, opens atomic.Int32
			var mu sync.Mutex
			record := machines.PublicationRestoreAbort{Command: command, Abort: abort, State: "requested"}
			var helperReceipt *hostruntime.PublicationImportAbortReceipt
			var helperPrepared *hostruntime.PublicationImportStatus
			var dir string
			open, stateDir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if publicationRestoreReportAsOldControlPlane(w, r) {
					return
				}
				switch r.URL.Path {
				case "/v1/nodes/publication-restores/abort-get":
					var value *machines.PublicationRestoreAbort
					mu.Lock()
					if requested.Load() {
						copy := record
						value = &copy
					}
					mu.Unlock()
					json.NewEncoder(w).Encode(map[string]any{"abort": value})
				case "/v1/nodes/publication-restores/authorize":
					var in struct {
						Scope         string `json:"scope"`
						OperationID   string `json:"operation_id"`
						CommandSHA256 string `json:"command_sha256"`
					}
					json.NewDecoder(r.Body).Decode(&in)
					if in.OperationID != command.OperationID || in.CommandSHA256 != command.SHA256() {
						t.Error("wrong import grant identity")
					}
					grant, e := signer.SignPublicationRestore(in.Scope, command.SHA256(), command.NodeID, command.NodeGeneration, command.OperationID, time.Now().UTC())
					if e != nil {
						t.Error(e)
					}
					json.NewEncoder(w).Encode(grant)
				case "/v1/nodes/publication-restores/abort-drain":
					if active.Load() {
						t.Error("drain posted before synchronous calls joined")
					}
					var in struct {
						Abort hostruntime.PublicationImportAbort `json:"abort"`
					}
					json.NewDecoder(r.Body).Decode(&in)
					if in.Abort.SHA256() != abort.SHA256() {
						t.Error("drain identity changed")
					}
					saved, e := readFileState(filepath.Join(dir, "publication-restores", command.OperationID+".json"))
					var journal publicationRestoreState
					if e != nil || json.Unmarshal(saved, &journal) != nil || !journal.Drained || journal.Abort == nil || journal.Abort.SHA256() != abort.SHA256() {
						t.Error("drain not durable before ACK")
					}
					mu.Lock()
					if record.DrainedAt == nil {
						now := time.Now().UTC()
						record.DrainedAt = &now
						record.State = "drained"
					}
					out := record
					mu.Unlock()
					if drains.Add(1) == 1 && phase == "drain_reply" {
						http.Error(w, "lost", 503)
						return
					}
					json.NewEncoder(w).Encode(out)
				case "/v1/nodes/publication-restores/abort-authorize":
					mu.Lock()
					drained := record.DrainedAt != nil
					mu.Unlock()
					if !drained {
						t.Error("abort authorized before drain")
					}
					grant, e := signer.SignPublicationRestoreAbort(abort.SHA256(), command.NodeID, command.NodeGeneration, abort.AbortOperationID, time.Now().UTC())
					if e != nil {
						t.Error(e)
					}
					json.NewEncoder(w).Encode(grant)
				case "/v1/nodes/publication-restores/abort-complete":
					var in struct {
						Receipt hostruntime.PublicationImportAbortReceipt `json:"receipt"`
					}
					json.NewDecoder(r.Body).Decode(&in)
					if !in.Receipt.ValidFor(abort) {
						t.Error("wrong helper receipt")
					}
					saved, e := readFileState(filepath.Join(dir, "publication-restores", command.OperationID+".json"))
					var journal publicationRestoreState
					if e != nil || json.Unmarshal(saved, &journal) != nil || journal.AbortReceipt == nil {
						t.Error("helper receipt not durable before ACK")
					}
					mu.Lock()
					record.Receipt = &in.Receipt
					if record.ReleasedAt == nil {
						now := time.Now().UTC()
						record.ReleasedAt = &now
					}
					record.State = "released"
					out := record
					mu.Unlock()
					if completes.Add(1) == 1 && phase == "complete_reply" {
						http.Error(w, "lost", 503)
						return
					}
					json.NewEncoder(w).Encode(out)
				default:
					t.Error("unexpected route", r.URL.Path)
					http.Error(w, "bad", 400)
				}
			}))
			dir = stateDir
			entered, canceled, leave := make(chan struct{}), make(chan struct{}), make(chan struct{})
			block := func(ctx context.Context) error {
				active.Store(true)
				close(entered)
				<-ctx.Done()
				close(canceled)
				<-leave
				active.Store(false)
				return ctx.Err()
			}
			backend := &restoreAbortBackend{base: base}
			if phase == "blocked_backend" {
				backend.block = block
			}
			configure := func(c *Client, storage bool) {
				c.mu.Lock()
				c.cfg.PublicationReconciliation = true
				c.cfg.HelperSocket = "/tmp/helper"
				c.mu.Unlock()
				if storage {
					if e := c.SetPublicationBackend(machines.PublicationBackend{ID: spec.Source.BackendID, ConfigSHA256: spec.Source.BackendConfigSHA256, Scope: spec.Source.BackendScope, Enabled: true}, func(context.Context) (snapshotpublication.Backend, func(), error) {
						opens.Add(1)
						return backend, func() {
							if active.Load() {
								t.Error("backend closed before read joined")
							}
						}, nil
					}); e != nil {
						t.Fatal(e)
					}
				}
				if e := c.SetPublicationRestoreRuntime(PublicationRestoreRuntime{
					Lookup: func(context.Context, string, machines.Command) (hostruntime.PublicationImportStatus, bool, error) {
						mu.Lock()
						defer mu.Unlock()
						if helperPrepared != nil {
							return *helperPrepared, true, nil
						}
						return hostruntime.PublicationImportStatus{}, false, nil
					},
					Begin: func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
						return hostruntime.PublicationImportStatus{Version: 1, Spec: spec, CommandSHA256: command.SHA256(), State: "receiving"}, nil
					},
					Writer: func(ctx context.Context, _ string, _ machines.Command, _ string, _ func(context.Context) (executiongrant.Grant, error)) (io.WriterAt, error) {
						w := restoreAbortWriter{ctx: ctx, raw: make([]byte, 4)}
						if phase == "blocked_write" {
							w.block = block
						}
						return w, nil
					},
					Seal: func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
						status := hostruntime.PublicationImportStatus{Version: 1, Spec: spec, CommandSHA256: command.SHA256(), State: "prepared"}
						mu.Lock()
						helperPrepared = &status
						mu.Unlock()
						requested.Store(true)
						return status, nil
					},
					AbortLookup: func(context.Context, string, machines.Command, hostruntime.PublicationImportAbort) (hostruntime.PublicationImportAbortReceipt, bool, error) {
						mu.Lock()
						defer mu.Unlock()
						if helperReceipt == nil {
							return hostruntime.PublicationImportAbortReceipt{}, false, nil
						}
						return *helperReceipt, true, nil
					},
					Abort: func(_ context.Context, _ string, _ machines.Command, a hostruntime.PublicationImportAbort, g executiongrant.Grant) (hostruntime.PublicationImportAbortReceipt, error) {
						if active.Load() {
							t.Error("helper abort before drain")
						}
						if a.SHA256() != abort.SHA256() || executiongrant.VerifyPublicationRestoreAbortFor(signer.PublicKey(), g, abort.SHA256(), command.NodeID, command.NodeGeneration, abort.AbortOperationID, time.Now().UTC()) != nil {
							t.Error("wrong abort authority")
						}
						receipt := hostruntime.PublicationImportAbortReceipt{Version: 1, Abort: abort, RemovedAt: time.Now().UTC()}
						mu.Lock()
						helperReceipt = &receipt
						mu.Unlock()
						if aborts.Add(1) == 1 && phase == "helper_reply" {
							return receipt, errors.New("lost helper reply")
						}
						return receipt, nil
					},
				}); e != nil {
					t.Fatal(e)
				}
			}
			c := open()
			configure(c, phase == "blocked_backend" || phase == "blocked_write" || phase == "seal_race")
			seedPublicationRestore(t, c, command)
			if phase == "prepared" {
				status := hostruntime.PublicationImportStatus{Version: 1, Spec: spec, CommandSHA256: command.SHA256(), State: "prepared"}
				helperPrepared = &status
				if e := c.savePublicationRestore(command, publicationRestoreState{Version: 1, Spec: spec, Prepared: &status}); e != nil {
					t.Fatal(e)
				}
			}
			var err error
			if phase == "blocked_backend" || phase == "blocked_write" {
				done := make(chan error, 1)
				go func() { done <- c.ReconcilePublicationRestores(context.Background()) }()
				select {
				case <-entered:
				case <-time.After(3 * time.Second):
					t.Fatal("import not entered")
				}
				requested.Store(true)
				select {
				case <-canceled:
				case <-time.After(3 * time.Second):
					t.Fatal("watcher failed to cancel import")
				}
				if drains.Load() != 0 {
					t.Fatal("drain before work joined")
				}
				close(leave)
				select {
				case err = <-done:
				case <-time.After(3 * time.Second):
					t.Fatal("abort did not finish")
				}
				if err != nil {
					t.Fatal(err)
				}
			} else {
				err = c.ReconcilePublicationRestores(context.Background())
				if phase == "drain_reply" || phase == "helper_reply" || phase == "complete_reply" {
					if err == nil {
						t.Fatal("failure ignored")
					}
				} else if err != nil {
					t.Fatal(err)
				}
			}
			c.Close()
			c = open()
			defer c.Close()
			configure(c, false)
			if err = c.ReconcilePublicationRestores(context.Background()); err != nil {
				t.Fatal("abort recovery", err)
			}
			journal, found, err := c.readPublicationRestore(command)
			if err != nil || !found || journal.AbortReleased == nil {
				t.Fatal("abort not complete", err)
			}
			if (phase == "prepared" || phase == "seal_race") && journal.Prepared == nil {
				t.Fatal("prepared receipt discarded")
			}
			if ready, err := c.publicationRestorePrepared(command); err != nil || ready {
				t.Fatal("aborted import start gate open", err)
			}
			if _, err = c.RuntimeCommand(context.Background(), command.OperationID, "start"); err == nil {
				t.Fatal("aborted import started")
			}
			if aborts.Load() != 1 {
				t.Fatal("helper abort replayed", aborts.Load())
			}
			if phase == "before_begin" && opens.Load() != 0 {
				t.Fatal("abort accessed backend")
			}
			if err = c.ReconcilePublicationRestores(context.Background()); err != nil {
				t.Fatal("terminal replay", err)
			}
			if aborts.Load() != 1 {
				t.Fatal("terminal abort retried")
			}
			changed := journal
			changed.Abort = nil
			changed.Drained = false
			changed.AbortCompletion = nil
			changed.AbortReceipt = nil
			changed.AbortReleased = nil
			if c.savePublicationRestore(command, changed) == nil {
				t.Fatal("abort journal regressed")
			}
		})
	}
}

func TestPublicationRestoreAbortRejectsWrongIdentity(t *testing.T) {
	command, _ := publicationRestoreFixture(t)
	spec, _ := command.PublicationRestoreSpec()
	abort := hostruntime.PublicationImportAbort{Spec: spec, AbortOperationID: strings.Repeat("f", 32), RequestedAt: time.Now().UTC()}
	other := command
	other.OperationID = strings.Repeat("e", 32)
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if publicationRestoreReportAsOldControlPlane(w, r) {
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"abort": machines.PublicationRestoreAbort{Command: other, Abort: abort, State: "requested"}})
	}))
	c := open()
	defer c.Close()
	seedPublicationRestore(t, c, command)
	c.cfg.PublicationReconciliation = true
	if err := c.ReconcilePublicationRestores(context.Background()); err == nil {
		t.Fatal("wrong abort command accepted")
	}
	if _, found, err := c.readPublicationRestore(command); err != nil || found {
		t.Fatal("invalid abort persisted", err)
	}
}

func TestPublicationRestoreAbortSupersededDoesNotCleanOrStarve(t *testing.T) {
	command, _ := publicationRestoreFixture(t)
	spec, _ := command.PublicationRestoreSpec()
	abort := hostruntime.PublicationImportAbort{Spec: spec, AbortOperationID: strings.Repeat("f", 32), RequestedAt: time.Now().UTC()}
	now := time.Now().UTC()
	record := machines.PublicationRestoreAbort{Command: command, Abort: abort, State: "superseded", SupersededAt: &now}
	var calls atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if publicationRestoreReportAsOldControlPlane(w, r) {
			return
		}
		if r.URL.Path != "/v1/nodes/publication-restores/abort-get" {
			t.Error("superseded abort attempted cleanup", r.URL.Path)
			http.Error(w, "bad", 400)
			return
		}
		calls.Add(1)
		json.NewEncoder(w).Encode(map[string]any{"abort": record})
	}))
	c := open()
	defer c.Close()
	seedPublicationRestore(t, c, command)
	c.cfg.PublicationReconciliation = true
	status := hostruntime.PublicationImportStatus{Version: 1, Spec: spec, CommandSHA256: command.SHA256(), State: "prepared"}
	if err := c.savePublicationRestore(command, publicationRestoreState{Version: 1, Spec: spec, Prepared: &status}); err != nil {
		t.Fatal(err)
	}
	if err := c.ReconcilePublicationRestores(context.Background()); err != nil {
		t.Fatal(err)
	}
	s, _, err := c.readPublicationRestore(command)
	if err != nil || s.AbortSuperseded == nil || s.Prepared == nil || s.Drained || s.AbortReceipt != nil || s.AbortReleased != nil {
		t.Fatal("supersession invented cleanup or lost history", err)
	}
	before := calls.Load()
	if err = c.ReconcilePublicationRestores(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != before {
		t.Fatal("terminal superseded operation kept polling")
	}
	s.AbortSuperseded = nil
	if c.savePublicationRestore(command, s) == nil {
		t.Fatal("superseded journal regressed")
	}
}
