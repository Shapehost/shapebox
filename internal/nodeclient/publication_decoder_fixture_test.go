package nodeclient

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Each tiny disk fits one extent. Observe the actual decoded write and reject
// a partial or repeated transfer before projecting a helper acknowledgement.
type decoderExtent struct {
	want []byte
	sum  string
}

func (d *decoderExtent) WriteAt(p []byte, off int64) (int, error) {
	if off != 0 || d.sum != "" || !bytes.Equal(p, d.want) {
		return 0, io.ErrShortWrite
	}
	d.sum = publicationHash(p)
	return len(p), nil
}

// DecoderEvidenceFixture supplies validated worker records and the decoded
// root write to the external test, which can import the local helper wire type.
func DecoderEvidenceFixture(t *testing.T) (map[string]any, string, int64, string) {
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
	engine, err := snapshotpublication.New(&publicationTestBackend{objects: map[string][]byte{}})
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
	begin := hostruntime.PublicationImportStatus{Version: 1, Spec: spec, CommandSHA256: command.SHA256(), State: "receiving"}
	_, err = engine.RestoreVersionedPinnedToScratch(t.Context(), export.Source, export.PublicationID, export.Version, pub.ManifestSHA256, &root, &data)
	if err != nil || root.sum != m.Root.SHA256 || data.sum != m.Data.SHA256 {
		t.Fatal("pinned reconstruction", err)
	}
	seal := begin
	seal.State = "prepared"
	journal := publicationRestoreState{Version: 1, Spec: spec, Prepared: &seal}
	if !begin.ValidFor(spec) || !journal.valid() {
		t.Fatal("invalid import status or journal")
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
	return map[string]any{
		"manifest": manifest, "command": command, "release": release, "journal": journal, "begin": begin, "seal": seal,
		"pins": map[string]any{"node_id": command.NodeID, "node_generation_sha256": command.NodeGeneration, "node_executable_sha256": strings.Repeat("9", 64),
			"command_sha256": command.SHA256(), "publication_manifest_sha256": pub.ManifestSHA256, "export_operation_id": export.OperationID, "export_command_sha256": export.SHA256(),
			"resource_policy_sha256": publicationHash(raw), "policy_json": raw},
	}, command.SHA256(), m.Root.Bytes, root.sum
}
