package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Each tiny disk fits one extent. Observe the actual decoded write and reject
// a partial or repeated transfer before projecting a helper acknowledgement.
type decoderExtent struct {
	want   []byte
	sum    string
	accept func([]byte, string) error
}

func (d *decoderExtent) WriteAt(p []byte, off int64) (int, error) {
	if off != 0 || d.sum != "" || !bytes.Equal(p, d.want) {
		return 0, io.ErrShortWrite
	}
	d.sum = publicationHash(p)
	if err := d.accept(p, d.sum); err != nil {
		return 0, err
	}
	return len(p), nil
}

// DecoderWire connects a real writer and a one-pass runtime observer.
// The helper fixture still checks the decoded bytes before Seal.
type DecoderWire struct {
	Writer         func(context.Context, machines.Command, string, func(context.Context) (executiongrant.Grant, error), io.WriterAt) (io.WriterAt, error)
	Wrap           func(PublicationRestoreRuntime) (PublicationRestoreRuntime, func(error) error, error)
	WriteErr       error
	ObservationErr error
}

// DecoderEvidenceFixture supplies validated worker records and the decoded
// root write to the external test, which can import the local helper wire type.
func DecoderEvidenceFixture(t *testing.T, worker bool, onLostSeal func(),
	observe func(pins map[string]any, command machines.Command, boundary string, receipt any) error,
	wire *DecoderWire,
) (map[string]any, string, int64, string) {
	t.Helper()
	root := decoderExtent{want: bytes.Repeat([]byte("root"), 1024)}
	data := decoderExtent{want: []byte("data")}
	_, snap := nodeSnapshotFixture()
	m := *snap.Manifest
	m.Command.InitrdSHA256 = m.Command.KernelSHA256
	m.Root = hostruntime.SnapshotDisk{Bytes: int64(len(root.want)), SHA256: publicationHash(root.want)}
	m.Data = hostruntime.SnapshotDisk{Bytes: int64(len(data.want)), SHA256: publicationHash(data.want)}
	export := nodePublicationCommand()
	export.Version, export.PublicationFormat = 2, nodeV2Format()
	export.OperationID = strings.Repeat("6", 32)
	export.SnapshotID, export.SnapshotManifestSHA256 = m.Command.SnapshotID, m.SHA256()
	export.NodeGenerationSHA256, export.QualifiedProfileSHA256 = m.Command.SourceNodeGenerationSHA256, m.Command.QualifiedProfileSHA256
	source := hostruntime.PublicationRestoreSource{
		PublicationID: export.PublicationID, PublicationFormat: export.PublicationFormat, Snapshot: m,
		BackendID: export.BackendID, BackendConfigSHA256: export.BackendConfigSHA256, BackendScope: export.BackendScope,
	}
	export.Source = source.SourceSpec()
	if !export.Valid() {
		t.Fatal("invalid mixed export")
	}
	backend := &publicationTestBackend{objects: map[string][]byte{}}
	engine, err := snapshotpublication.New(backend)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := engine.PublishV2(t.Context(), export.Source, export.PublicationID, export.PublicationFormat.EncoderProfile, bytes.NewReader(root.want), bytes.NewReader(data.want))
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := pub.Manifest.Canonical()
	if err != nil || publicationHash(manifest) != pub.ManifestSHA256 || pub.Manifest.Root.Extents[0].Encoding != "gzip" || pub.Manifest.Data.Extents[0].Encoding != "raw" {
		t.Fatal("expected pinned mixed manifest", err)
	}
	source.PublicationManifestSHA256 = pub.ManifestSHA256
	now := time.Now().UTC()
	release := machines.PublicationCompletion{PublicationID: export.PublicationID, OperationID: export.OperationID, CommandSHA256: export.SHA256(), State: "released", CompletedAt: now, ReleasedAt: &now,
		Decision: hostruntime.ExportDecision{Version: 1, PublicationID: export.PublicationID, OperationID: export.OperationID, CommandSHA256: export.SHA256(), Outcome: "verified", ManifestSHA256: pub.ManifestSHA256}}
	if !release.ValidFor(export) {
		t.Fatal("invalid released publication")
	}
	command := restoreCommandForSource(t, source)
	spec, err := command.PublicationRestoreSpec()
	if err != nil {
		t.Fatal(err)
	}
	policy := resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 256 << 20, TransferSlots: 1},
		Host: resourcepolicy.HostAllocation{SystemReserveBytes: 2 << 30, HelperReserveBytes: 256 << 20, NodeReserveBytes: 256 << 20, RuntimeBudgetBytes: 2 << 30}}
	if err := policy.ValidateStructure(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	pins := map[string]any{"node_id": command.NodeID, "node_generation_sha256": command.NodeGeneration, "node_executable_sha256": strings.Repeat("9", 64),
		"command_sha256": command.SHA256(), "publication_manifest_sha256": pub.ManifestSHA256, "export_operation_id": export.OperationID, "export_command_sha256": export.SHA256(),
		"resource_policy_sha256": publicationHash(raw), "policy_json": raw}

	setup := func(stateDir string) {
		t.Helper()
		absolute, err := filepath.Abs(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		state, err := filepath.EvalSymlinks(absolute)
		if err != nil {
			t.Fatal(err)
		}
		if err := observe(pins, command, "setup", map[string]any{"manifest": manifest, "release": release, "state_dir": state}); err != nil {
			t.Fatal("observer setup", err)
		}
	}
	if !worker {
		// Exercise the same synchronous pipe with portable, projected receipts.
		state := filepath.Join(t.TempDir(), "state")
		dir := filepath.Join(state, "publication-restores")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		setup(state)
		begin := hostruntime.PublicationImportStatus{Version: 1, Spec: spec, CommandSHA256: command.SHA256(), State: "receiving"}
		if !begin.ValidFor(spec) {
			t.Fatal("invalid import status")
		}
		if err := observe(pins, command, "begin", begin); err != nil {
			t.Fatal(err)
		}
		root.accept = func(p []byte, digest string) error {
			return observe(pins, command, "write", map[string]any{"command_sha256": command.SHA256(), "role": "root", "index": 0, "bytes": len(p), "sha256": digest})
		}
		data.accept = func([]byte, string) error { return nil }
		_, err = engine.RestoreVersionedPinnedToScratch(t.Context(), export.Source, export.PublicationID, export.Version, pub.ManifestSHA256, &root, &data)
		if err != nil || root.sum != m.Root.SHA256 || data.sum != m.Data.SHA256 {
			t.Fatal("pinned reconstruction", err)
		}
		seal := begin
		seal.State = "prepared"
		journal := publicationRestoreState{Version: 1, Spec: spec, Prepared: &seal}
		if !journal.valid() {
			t.Fatal("invalid journal")
		}
		if err := observe(pins, command, "seal", seal); err != nil {
			t.Fatal(err)
		}
		if onLostSeal != nil {
			journal.Prepared = nil
		}
		record, err := json.Marshal(journal)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, command.OperationID+".json"), record, 0600); err != nil {
			t.Fatal(err)
		}
		if onLostSeal != nil {
			onLostSeal()
		}
		return map[string]any{"manifest": manifest, "command": command, "release": release, "journal": journal, "begin": begin, "seal": seal, "pins": pins}, command.SHA256(), m.Root.Bytes, root.sum
	}
	// Keep the worker, inbox, grant exchange and journal on the production path.
	// The pair harness uses two four-byte disks. Give its helper the actual
	// extent sizes and capture only successful synchronous replies.
	c, helper := newPublicationRestorePairHarness(t, backend, command)
	runtime := c.publicationRestoreRuntime
	start, finish := runtime.Begin, runtime.Seal
	var begin, seal hostruntime.PublicationImportStatus
	var finishObservation func(error) error
	id := command.OperationID
	runtime.Begin = func(ctx context.Context, socket string, cmd machines.Command, grant executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
		status, err := start(ctx, socket, cmd, grant)
		if err != nil {
			return status, err
		}
		if !status.ValidFor(spec) || status.State != "receiving" {
			return status, errors.New("invalid begin receipt")
		}
		helper.mu.Lock()
		helper.written[id] = make([]byte, len(root.want)+len(data.want))
		helper.mu.Unlock()
		begin = status
		if wire != nil {
			return status, nil
		}
		return status, observe(pins, cmd, "begin", status)
	}
	runtime.Writer = func(ctx context.Context, _ string, cmd machines.Command, role string, refresh func(context.Context) (executiongrant.Grant, error)) (io.WriterAt, error) {
		disk, offset := &root, 0
		if role == "data" {
			disk, offset = &data, len(root.want)
		} else if role != "root" {
			return nil, errors.New("unknown disk")
		}
		disk.accept = func(p []byte, digest string) error {
			if wire == nil {
				if _, err := refresh(ctx); err != nil {
					return err
				}
			}
			helper.mu.Lock()
			n := copy(helper.written[id][offset:], p)
			helper.mu.Unlock()
			if n != len(p) {
				return io.ErrShortWrite
			}
			if wire == nil && role == "root" {
				return observe(pins, cmd, "write", map[string]any{"command_sha256": cmd.SHA256(), "role": role, "index": 0, "bytes": n, "sha256": digest})
			}
			return nil
		}
		if wire != nil {
			return wire.Writer(ctx, cmd, role, refresh, disk)
		}
		return disk, nil
	}
	lostSeal := errors.New("lost seal reply")
	runtime.Seal = func(ctx context.Context, socket string, cmd machines.Command, grant executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
		if root.sum != m.Root.SHA256 || data.sum != m.Data.SHA256 {
			return hostruntime.PublicationImportStatus{}, errors.New("incomplete reconstruction")
		}
		status, err := finish(ctx, socket, cmd, grant)
		if err != nil {
			return status, err
		}
		if !status.ValidFor(spec) || status.State != "prepared" || !bytes.Equal(helper.sealed[id], bytes.Join([][]byte{root.want, data.want}, nil)) {
			return status, errors.New("invalid sealed pair")
		}
		seal = status
		if wire != nil {
			return status, nil
		}
		if err := observe(pins, cmd, "seal", status); err != nil {
			return status, err
		}
		if onLostSeal != nil {
			return hostruntime.PublicationImportStatus{}, lostSeal
		}
		return status, nil
	}
	// Pin the real journal directory before the worker creates its first record.
	dir, err := c.ensureCommandJournal("publication-restores")
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.Close(); err != nil {
		t.Fatal(err)
	}
	setup(c.cfg.StateDirectory)
	if wire != nil {
		runtime, finishObservation, err = wire.Wrap(runtime)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := c.SetPublicationRestoreRuntime(runtime); err != nil {
		t.Fatal(err)
	}
	err = c.ReconcilePublicationRestores(t.Context())
	var writeErr error
	if wire != nil {
		wire.ObservationErr = finishObservation(err)
		writeErr = wire.WriteErr
	}
	if writeErr != nil || onLostSeal != nil {
		cause := writeErr
		if cause == nil {
			cause = lostSeal
		}
		want := PublicationRestoreFailure{OperationID: id, Class: PublicationRestoreHelper, Attempt: 1, RetryAfter: publicationRestoreBackoffBase}
		if failures := publicationRestoreFailuresOf(err); !errors.Is(err, cause) || len(failures) != 1 || failures[0] != want {
			t.Fatalf("unexpected helper failure: %v, %+v", err, failures)
		}
		intent, found, readErr := c.readPublicationRestore(command)
		if readErr != nil || !found || intent.Prepared != nil || intent.Abort != nil {
			t.Fatal("expected intent without a prepared receipt", readErr)
		}
		if writeErr != nil {
			if helper.begins[id] != 1 || helper.seals[id] != 0 {
				t.Fatal("expected a single unsealed import after write refusal")
			}
			return nil, "", 0, ""
		}
		// Finish the observation before Lookup can repair the real journal.
		onLostSeal()
		opens := helper.opens.Load()
		helper.advance(publicationRestoreBackoffBase)
		err = c.ReconcilePublicationRestores(t.Context())
		if helper.opens.Load() != opens || len(c.publicationRestoreFailures) != 0 {
			t.Fatal("prepared lookup retried transfer or left a failure")
		}
	}
	if err != nil {
		t.Fatal("restore worker", err)
	}
	journal, found, err := c.readPublicationRestore(command)
	if err != nil || !found || journal.Prepared == nil || !journal.Prepared.ValidFor(spec) || journal.Prepared.State != seal.State || helper.begins[id] != 1 || helper.seals[id] != 1 {
		t.Fatal("missing prepared worker journal", err)
	}
	return map[string]any{
		"manifest": manifest, "command": command, "release": release, "journal": journal, "begin": begin, "seal": seal, "pins": pins,
	}, command.SHA256(), m.Root.Bytes, root.sum
}
