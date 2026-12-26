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
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

func publicationRestoreFixture(t *testing.T, version2 ...bool) (machines.Command, *publicationTestBackend) {
	t.Helper()
	_, snapshot := nodeSnapshotFixture()
	m := *snapshot.Manifest
	h := strings.Repeat("a", 64)
	m.Command.InitrdSHA256 = h
	m.Root = hostruntime.SnapshotDisk{Bytes: 4, SHA256: publicationHash([]byte("root"))}
	m.Data = hostruntime.SnapshotDisk{Bytes: 4, SHA256: publicationHash([]byte("data"))}
	source := hostruntime.PublicationRestoreSource{PublicationID: strings.Repeat("7", 32), PublicationManifestSHA256: h, BackendID: "test-store", BackendConfigSHA256: strings.Repeat("8", 64), BackendScope: "local", Snapshot: m}
	backend := &publicationTestBackend{objects: map[string][]byte{}}
	engine, err := snapshotpublication.New(backend)
	if err != nil {
		t.Fatal(err)
	}
	p, err := engine.Publish(context.Background(), source.SourceSpec(), source.PublicationID, bytes.NewReader([]byte("root")), bytes.NewReader([]byte("data")))
	if err != nil {
		t.Fatal(err)
	}
	source.PublicationManifestSHA256 = p.ManifestSHA256
	if len(version2) > 0 && version2[0] {
		source.PublicationFormat = nodeV2Format()
		backend.objects = map[string][]byte{}
		v, e := engine.PublishV2(context.Background(), source.SourceSpec(), source.PublicationID, source.PublicationFormat.EncoderProfile, bytes.NewReader([]byte("root")), bytes.NewReader([]byte("data")))
		if e != nil {
			t.Fatal(e)
		}
		source.PublicationManifestSHA256 = v.ManifestSHA256
	}
	return restoreCommandForSource(t, source), backend
}

func restoreCommandForSource(t *testing.T, source hostruntime.PublicationRestoreSource) machines.Command {
	t.Helper()
	command := testAssignedCommand()
	m := source.Snapshot
	h := m.Command.InitrdSHA256
	command.Version = 4
	command.Action = "machine.restore.publication"
	command.RestoreProjectID = m.Command.ProjectID
	command.SnapshotID = m.Command.SnapshotID
	command.SnapshotManifestSHA256 = m.SHA256()
	command.PublicationRestore = &source
	command.RestoreIdentity = &guestbootstrap.RestoreIdentity{Version: 1, SnapshotID: command.SnapshotID, MachineID: command.MachineID, OperationID: command.OperationID, Nonce: strings.Repeat("9", 64)}
	var artifacts hostruntime.RuntimeArtifacts
	json.Unmarshal(command.Artifacts, &artifacts)
	artifacts.Initrd = h
	artifacts.Kernel = h
	artifacts.RootFS = h
	artifacts.DataDisk = h
	command.Artifacts, _ = json.Marshal(artifacts)
	command.Template.ArtifactPolicyID = m.Command.ArtifactPolicyID
	if !command.Valid() {
		t.Fatal("invalid publication restore fixture")
	}
	return command
}
func seedPublicationRestore(t *testing.T, c *Client, command machines.Command) {
	t.Helper()
	dir := filepath.Join(c.cfg.StateDirectory, "command-inbox")
	if err := c.ensureCommandInbox(dir); err != nil {
		t.Fatal(err)
	}
	raw, err := canonicalCommand(command)
	if err != nil {
		t.Fatal(err)
	}
	if err = writeCommandImmutable(dir, command.OperationID+".command.json", raw); err != nil {
		t.Fatal(err)
	}
	receipt := machines.CommandReceipt{OperationID: command.OperationID, AssignmentID: command.AssignmentID, NodeID: command.NodeID, CommandSHA256: command.SHA256(), ReceivedAt: time.Now().UTC(), Scope: "assignment_received"}
	raw, _ = json.Marshal(receipt)
	if err = writeCommandImmutable(dir, command.OperationID+".receipt.json", raw); err != nil {
		t.Fatal(err)
	}
}

type publicationRestoreTestWriter struct {
	refresh func(context.Context) (executiongrant.Grant, error)
	ctx     context.Context
	writes  *atomic.Int32
	raw     []byte
}

func (w *publicationRestoreTestWriter) WriteAt(p []byte, off int64) (int, error) {
	if _, err := w.refresh(w.ctx); err != nil {
		return 0, err
	}
	w.writes.Add(1)
	return copy(w.raw[off:], p), nil
}
func TestPublicationRestorePinnedImportRecoveryAndStartGate(t *testing.T) {
	for _, phase := range []string{
		"success", "seal_reply", "seal_foreign", "begin_reply", "wrong_manifest", "backend_mismatch", "bad_grant",
		"success_v2", "seal_reply_v2", "seal_foreign_v2", "begin_reply_v2", "wrong_manifest_v2", "backend_mismatch_v2", "bad_grant_v2",
	} {
		t.Run(phase, func(t *testing.T) {
			command, backend := publicationRestoreFixture(t, strings.HasSuffix(phase, "_v2"))
			runPinnedImport(t, phase, command, backend)
		})
	}
}

func runPinnedImport(t *testing.T, phase string, command machines.Command, backend snapshotpublication.Backend) {
	t.Helper()
	phase = strings.TrimSuffix(phase, "_v2")
	if phase == "wrong_manifest" {
		command.PublicationRestore.PublicationManifestSHA256 = strings.Repeat("0", 64)
	}
	spec, err := command.PublicationRestoreSpec()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(raw)
	var grants, begins, seals, writes, opens, lookups atomic.Int32
	lostSeal := errors.New("lost seal reply")
	loseSeal := phase == "seal_reply" || phase == "seal_foreign"
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if publicationRestoreReportAsOldControlPlane(w, r) {
			return
		}
		if r.URL.Path == "/v1/nodes/publication-restores/abort-get" {
			json.NewEncoder(w).Encode(map[string]any{"abort": nil})
			return
		}
		if r.URL.Path != "/v1/nodes/publication-restores/authorize" {
			t.Error("unexpected early runtime request", r.URL.Path)
			http.Error(w, "bad", 400)
			return
		}
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
			Scope         string `json:"scope"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		if in.OperationID != command.OperationID || in.CommandSHA256 != command.SHA256() {
			t.Error("grant identity differs")
		}
		hash := command.SHA256()
		if phase == "bad_grant" {
			hash = strings.Repeat("0", 64)
		}
		grant, e := signer.SignPublicationRestore(in.Scope, hash, command.NodeID, command.NodeGeneration, command.OperationID, time.Now().UTC())
		if e != nil {
			t.Error(e)
		}
		grants.Add(1)
		json.NewEncoder(w).Encode(grant)
	}))
	var helper *hostruntime.PublicationImportStatus
	disks := spec.Source.SourceSpec()
	rootBytes, dataBytes := make([]byte, disks.Root.Bytes), make([]byte, disks.Data.Bytes)
	configure := func(c *Client, withBackend bool) {
		c.mu.Lock()
		c.cfg.PublicationReconciliation = true
		c.cfg.HelperSocket = "/tmp/helper"
		c.mu.Unlock()
		if withBackend {
			identity := machines.PublicationBackend{ID: spec.Source.BackendID, ConfigSHA256: spec.Source.BackendConfigSHA256, Scope: spec.Source.BackendScope, Enabled: true}
			if phase == "backend_mismatch" {
				identity.ConfigSHA256 = strings.Repeat("0", 64)
			}
			if e := c.SetPublicationBackend(identity, func(context.Context) (snapshotpublication.Backend, func(), error) {
				opens.Add(1)
				return backend, func() {}, nil
			}); e != nil {
				t.Fatal(e)
			}
		}
		if e := c.SetPublicationRestoreRuntime(PublicationRestoreRuntime{
			Lookup: func(context.Context, string, machines.Command) (hostruntime.PublicationImportStatus, bool, error) {
				lookups.Add(1)
				if helper == nil {
					return hostruntime.PublicationImportStatus{}, false, nil
				}
				return *helper, true, nil
			},
			Begin: func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
				status := hostruntime.PublicationImportStatus{Version: 1, Spec: spec, CommandSHA256: command.SHA256(), State: "receiving"}
				helper = &status
				if begins.Add(1) == 1 && phase == "begin_reply" {
					return status, errors.New("lost begin reply")
				}
				return status, nil
			},
			Writer: func(ctx context.Context, _ string, _ machines.Command, role string, refresh func(context.Context) (executiongrant.Grant, error)) (io.WriterAt, error) {
				out := rootBytes
				if role == "data" {
					out = dataBytes
				}
				return &publicationRestoreTestWriter{refresh: refresh, ctx: ctx, writes: &writes, raw: out}, nil
			},
			Seal: func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
				if publicationHash(rootBytes) != disks.Root.SHA256 || publicationHash(dataBytes) != disks.Data.SHA256 {
					t.Error("wrong reconstructed bytes")
				}
				status := hostruntime.PublicationImportStatus{Version: 1, Spec: spec, CommandSHA256: command.SHA256(), State: "prepared"}
				helper = &status
				if seals.Add(1) == 1 && loseSeal {
					return status, lostSeal
				}
				return status, nil
			},
		}); e != nil {
			t.Fatal(e)
		}
	}
	c := open()
	configure(c, true)
	seedPublicationRestore(t, c, command)
	if _, err = c.RuntimeCommand(context.Background(), command.OperationID, "start"); err == nil {
		t.Fatal("unprepared restore started")
	}
	if grants.Load() != 0 {
		t.Fatal("start fetched authority before import")
	}
	err = c.ReconcilePublicationRestores(context.Background())
	if phase == "success" {
		if err != nil {
			t.Fatal(err)
		}
	} else if err == nil {
		t.Fatal("injected failure ignored")
	}
	if phase == "wrong_manifest" || phase == "backend_mismatch" || phase == "bad_grant" {
		if writes.Load() != 0 || begins.Load() != 0 {
			t.Fatal("untrusted import touched scratch")
		}
		c.Close()
		return
	}
	if loseSeal && (!errors.Is(err, lostSeal) || begins.Load() != 1 || seals.Load() != 1 || writes.Load() == 0) {
		t.Fatal("expected a sealed pair before acknowledgement loss")
	}
	firstWrites, firstOpens, firstGrants := writes.Load(), opens.Load(), grants.Load()
	if phase == "seal_foreign" {
		checkBlocked := func(c *Client, failure error) {
			t.Helper()
			want := PublicationRestoreFailure{OperationID: command.OperationID, Class: PublicationRestoreHelper, Attempt: 1, RetryAfter: publicationRestoreBackoffBase}
			if got := publicationRestoreFailuresOf(failure); len(got) != 1 || got[0] != want {
				t.Fatalf("unexpected helper failure: %v, %+v", failure, got)
			}
			state, found, err := c.readPublicationRestore(command)
			if err != nil || !found || state.Prepared != nil || state.Abort != nil {
				t.Fatal("expected only the durable import intent", err)
			}
			if _, err := c.RuntimeCommand(t.Context(), command.OperationID, "start"); err == nil || err.Error() != "publication restore import not prepared" {
				t.Fatal("expected start refusal before authorization", err)
			}
		}
		checkBlocked(c, err)
		c.Close()

		// The helper has sealed the correct pair. Only the first lookup
		// after restart reports a different publication manifest.
		prepared := helper
		foreign := *prepared
		foreign.Spec.Source.PublicationManifestSHA256 = strings.Repeat("0", 64)
		if foreign.State != "prepared" || !foreign.ValidFor(foreign.Spec) || foreign.ValidFor(spec) {
			t.Fatal("expected a well-formed status for a different manifest")
		}
		helper = &foreign
		c = open()
		configure(c, false)
		checkBlocked(c, c.ReconcilePublicationRestores(t.Context()))
		if lookups.Load() != 2 {
			t.Fatal("expected one lookup on each open")
		}
		helper = prepared
	}
	c.Close()
	c = open()
	defer c.Close()
	configure(c, phase == "begin_reply")
	if err = c.ReconcilePublicationRestores(context.Background()); err != nil {
		t.Fatal("recovery", err)
	}
	ready, err := c.publicationRestorePrepared(command)
	if err != nil || !ready {
		t.Fatal("not durably prepared", err)
	}
	if phase != "begin_reply" && (writes.Load() != firstWrites || opens.Load() != firstOpens || grants.Load() != firstGrants) {
		t.Fatal("prepared recovery reopened backend or rewrote pair")
	}
	if phase == "seal_foreign" {
		c.Close()
		c = open()
		defer c.Close()
		c.mu.Lock()
		c.cfg.PublicationReconciliation = true
		c.mu.Unlock()
		// No helper or backend on the final restart. Only the repaired
		// journal can supply the prepared receipt.
		if err := c.ReconcilePublicationRestores(t.Context()); err != nil {
			t.Fatal("journal replay", err)
		}
		if lookups.Load() != 3 || begins.Load() != 1 || seals.Load() != 1 || grants.Load() != firstGrants {
			t.Fatal("expected lookup recovery without reimport")
		}
	}
	state, found, err := c.readPublicationRestore(command)
	if err != nil || !found || state.Prepared == nil || !state.Prepared.ValidFor(spec) || state.Abort != nil {
		t.Fatal("expected the matching prepared receipt", err)
	}
	state.Prepared = nil
	if c.savePublicationRestore(command, state) == nil {
		t.Fatal("prepared receipt regressed")
	}
}

type publicationRestoreBlockedBackend struct{ entered, canceled, leave chan struct{} }

func (b *publicationRestoreBlockedBackend) Open(ctx context.Context, _ string) (io.ReadCloser, error) {
	close(b.entered)
	<-ctx.Done()
	close(b.canceled)
	<-b.leave
	return nil, ctx.Err()
}
func (*publicationRestoreBlockedBackend) PutIfAbsent(context.Context, string, io.Reader, int64) error {
	return errors.New("restore must never upload")
}
func TestPublicationRestoreWorkerDoesNotHoldClientMutexAndJoinsCancellation(t *testing.T) {
	command, _ := publicationRestoreFixture(t)
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if publicationRestoreReportAsOldControlPlane(w, r) {
			return
		}
		if r.URL.Path == "/v1/nodes/publication-restores/abort-get" {
			json.NewEncoder(w).Encode(map[string]any{"abort": nil})
			return
		}
		t.Error("download fetched authority before manifest")
		http.Error(w, "bad", 400)
	}))
	c := open()
	defer c.Close()
	seedPublicationRestore(t, c, command)
	c.mu.Lock()
	c.cfg.PublicationReconciliation = true
	c.cfg.HelperSocket = "/tmp/helper"
	c.mu.Unlock()
	blocked := &publicationRestoreBlockedBackend{entered: make(chan struct{}), canceled: make(chan struct{}), leave: make(chan struct{})}
	var closed atomic.Bool
	source := command.PublicationRestore
	if err := c.SetPublicationBackend(machines.PublicationBackend{ID: source.BackendID, ConfigSHA256: source.BackendConfigSHA256, Scope: source.BackendScope, Enabled: true}, func(context.Context) (snapshotpublication.Backend, func(), error) {
		return blocked, func() { closed.Store(true) }, nil
	}); err != nil {
		t.Fatal(err)
	}
	c.publicationRestoreRuntime = PublicationRestoreRuntime{
		Lookup: func(context.Context, string, machines.Command) (hostruntime.PublicationImportStatus, bool, error) {
			return hostruntime.PublicationImportStatus{}, false, nil
		},
		Begin: func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
			t.Error("unexpected begin")
			return hostruntime.PublicationImportStatus{}, errors.New("unexpected")
		},
		Writer: func(context.Context, string, machines.Command, string, func(context.Context) (executiongrant.Grant, error)) (io.WriterAt, error) {
			t.Error("unexpected write")
			return nil, errors.New("unexpected")
		},
		Seal: func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
			t.Error("unexpected seal")
			return hostruntime.PublicationImportStatus{}, errors.New("unexpected")
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.ReconcilePublicationRestores(ctx) }()
	select {
	case <-blocked.entered:
	case <-time.After(time.Second):
		t.Fatal("backend not entered")
	}
	unlocked := make(chan struct{})
	go func() { c.mu.Lock(); c.mu.Unlock(); close(unlocked) }()
	select {
	case <-unlocked:
	case <-time.After(time.Second):
		t.Fatal("download held client mutex")
	}
	cancel()
	<-blocked.canceled
	select {
	case <-done:
		t.Fatal("worker returned before backend call joined")
	default:
	}
	if closed.Load() {
		t.Fatal("backend closed while read active")
	}
	// A canceled restore still owns the slot until the read returns and
	// its backend closes. An idle collector may time out in that window.
	collector := &collectingTestBackend{publicationTestBackend: &publicationTestBackend{}}
	settings := publicationBackendSettings{Role: machines.PublicationRoleCollector, Open: func(context.Context) (snapshotpublication.Backend, func(), error) {
		if !closed.Load() {
			t.Error("collector overlapped restore cleanup")
		}
		return collector, func() {}, nil
	}}
	wait, stop := context.WithTimeout(t.Context(), 10*time.Millisecond)
	waitErr := c.sweepPublicationMultipart(wait, settings)
	stop()
	close(blocked.leave)
	if err := <-done; err == nil {
		t.Fatal("cancellation ignored")
	}
	if !closed.Load() {
		t.Fatal("backend not closed")
	}
	if !errors.Is(waitErr, context.DeadlineExceeded) || collector.multipart.Load() != 0 {
		t.Fatal("queued collector did not wait for the full restore", waitErr)
	}
	retry, stopRetry := context.WithTimeout(t.Context(), time.Second)
	defer stopRetry()
	if err := c.sweepPublicationMultipart(retry, settings); err != nil || collector.multipart.Load() != 1 {
		t.Fatal("collector could not retry after restore cleanup", err)
	}
	if ready, err := c.publicationRestorePrepared(command); err != nil || ready {
		t.Fatal("canceled download became prepared", err)
	}
}
func TestPublicationRestoreColdRestartNeverImports(t *testing.T) {
	command, _ := publicationRestoreFixture(t)
	previous := command.OperationID
	hash := command.SHA256()
	command.Version = 2
	command.Action = "machine.start"
	command.Generation = 2
	command.OperationID = strings.Repeat("6", 32)
	command.PreviousOperationID = previous
	command.PreviousCommandSHA256 = hash
	command.DiskOwnerOperationID = previous
	if !command.Valid() {
		t.Fatal("invalid cold restart fixture")
	}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if publicationRestoreReportAsOldControlPlane(w, r) {
			return
		}
		t.Error("cold restart imported publication")
		http.Error(w, "bad", 400)
	}))
	c := open()
	defer c.Close()
	seedPublicationRestore(t, c, command)
	c.mu.Lock()
	c.cfg.PublicationReconciliation = true
	c.mu.Unlock()
	if err := c.ReconcilePublicationRestores(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ready, err := c.publicationRestorePrepared(command); err != nil || !ready {
		t.Fatal("cold restart gated on publication import", err)
	}
}

func TestPublicationRestoreColdRestartV2NeverImports(t *testing.T) {
	command, _ := publicationRestoreFixture(t, true)
	previous := command.OperationID
	hash := command.SHA256()
	command.Version = 2
	command.Action = "machine.start"
	command.Generation = 2
	command.OperationID = strings.Repeat("6", 32)
	command.PreviousOperationID = previous
	command.PreviousCommandSHA256 = hash
	command.DiskOwnerOperationID = previous
	if !command.Valid() {
		t.Fatal("invalid cold restart fixture")
	}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if publicationRestoreReportAsOldControlPlane(w, r) {
			return
		}
		t.Error("cold restart imported publication")
		http.Error(w, "bad", 400)
	}))
	c := open()
	defer c.Close()
	seedPublicationRestore(t, c, command)
	c.mu.Lock()
	c.cfg.PublicationReconciliation = true
	c.mu.Unlock()
	if err := c.ReconcilePublicationRestores(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ready, err := c.publicationRestorePrepared(command); err != nil || !ready {
		t.Fatal("cold restart gated on publication import", err)
	}
}
