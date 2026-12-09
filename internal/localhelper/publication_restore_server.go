package localhelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

const publicationRestorePrefix = "/v1/linux-runtime/publication-restore/"

type runtimePublicationImporter interface {
	BeginPublicationRestore(context.Context, hostruntime.PublicationRestoreSpec) (hostruntime.PublicationImportStatus, error)
	LookupPublicationRestore(context.Context, hostruntime.PublicationRestoreSpec) (hostruntime.PublicationImportStatus, bool, error)
	WritePublicationRestoreChunk(context.Context, hostruntime.PublicationRestoreSpec, string, int64, []byte) error
	SealPublicationRestore(context.Context, hostruntime.PublicationRestoreSpec) (hostruntime.PublicationImportStatus, error)
	StartPublicationRestore(context.Context, hostruntime.PublicationRestoreSpec) (hostruntime.PersistentStatus, error)
}

func (h *runtimeHandler) publicationRestoreAuthority(ctx context.Context, c machines.Command, g executiongrant.Grant, scope string) error {
	if !c.Valid() || c.Version != 4 || c.NodeID != h.trust.NodeID || !c.Template.QualifiedRuntimeProfile() {
		return errors.New("invalid restore identity")
	}
	verify := func() error {
		return executiongrant.VerifyPublicationRestoreFor(h.trust.verifierFor(g), g, scope, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now().UTC())
	}
	if err := verify(); err != nil {
		return err
	}
	if h.generation == nil {
		return errors.New("restore generation unavailable")
	}
	generation, err := h.generation(ctx)
	var artifacts hostruntime.RuntimeArtifacts
	if err != nil || !generation.Valid() || generation.SHA256 != c.NodeGeneration || json.Unmarshal(c.Artifacts, &artifacts) != nil || generation.Generation.Artifacts == nil || artifacts != *generation.Generation.Artifacts {
		return errors.New("restore generation changed")
	}
	if generation.Generation.RuntimeProfile != nil && c.Template.RuntimeProfile == nil || c.Template.EffectiveRuntimeProfile() != generation.Generation.EffectiveRuntimeProfile() {
		return errors.New("restore runtime profile changed")
	}
	return verify()
}

func (h *runtimeHandler) servePublicationRestore(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == publicationRestorePrefix+"abort" || r.URL.Path == publicationRestorePrefix+"abort-lookup" {
		h.servePublicationRestoreAbort(w, r, r.URL.Path == publicationRestorePrefix+"abort-lookup")
		return
	}
	manager, ok := h.manager.(runtimePublicationImporter)
	if !ok {
		http.Error(w, "publication import unavailable", 404)
		return
	}
	action := strings.TrimPrefix(r.URL.Path, publicationRestorePrefix)
	if action == "write" {
		h.servePublicationRestoreWrite(w, r, manager)
		return
	}
	if action == "lookup" {
		var in struct {
			Command machines.Command `json:"command"`
		}
		if !publicationRestoreDecode(w, r, &in) {
			return
		}
		c := in.Command
		spec, err := c.PublicationRestoreSpec()
		if err != nil {
			http.Error(w, "invalid import command", 400)
			return
		}
		if c.NodeID != h.trust.NodeID {
			http.Error(w, "import node mismatch", 403)
			return
		}
		status, found, err := manager.LookupPublicationRestore(r.Context(), spec)
		if err != nil || found && !status.ValidFor(spec) {
			http.Error(w, "import ownership uncertain", 409)
			return
		}
		reply := map[string]any{"version": 1, "operation_id": c.OperationID, "command_sha256": c.SHA256(), "found": found}
		if found {
			reply["status"] = status
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(reply)
		return
	}
	scope := ""
	switch action {
	case "begin":
		scope = executiongrant.PublicationRestoreBeginScope
	case "seal":
		scope = executiongrant.PublicationRestoreSealScope
	default:
		http.Error(w, "unknown import action", 404)
		return
	}
	var in RuntimePublicationRestoreRequest
	if !publicationRestoreDecode(w, r, &in) {
		return
	}
	spec, err := in.Command.PublicationRestoreSpec()
	if err != nil {
		http.Error(w, "invalid import command", 400)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	if h.publicationRestoreAuthority(ctx, in.Command, in.Grant, scope) != nil {
		http.Error(w, "import authority unavailable", 403)
		return
	}
	var status hostruntime.PublicationImportStatus
	if action == "begin" {
		status, err = manager.BeginPublicationRestore(ctx, spec)
	} else {
		status, err = manager.SealPublicationRestore(ctx, spec)
	}
	if err != nil || !status.ValidFor(spec) {
		http.Error(w, "import incomplete; ownership retained", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(status)
}

func (h *runtimeHandler) servePublicationRestoreWrite(w http.ResponseWriter, r *http.Request, manager runtimePublicationImporter) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/octet-stream" || len(r.TransferEncoding) != 0 || r.ContentLength < 5 || r.ContentLength > 4+65536+snapshotexport.ChunkBytes {
		http.Error(w, "invalid import framing", 400)
		return
	}
	if http.NewResponseController(w).SetReadDeadline(time.Now().Add(10*time.Second)) != nil {
		http.Error(w, "import read deadline unavailable", 503)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4+65536+snapshotexport.ChunkBytes)
	var frame [4]byte
	if _, err = io.ReadFull(r.Body, frame[:]); err != nil {
		http.Error(w, "short import metadata", 400)
		return
	}
	metadataLength := int64(binary.BigEndian.Uint32(frame[:]))
	if metadataLength < 1 || metadataLength > 65536 || r.ContentLength <= 4+metadataLength {
		http.Error(w, "invalid import metadata size", 400)
		return
	}
	metadata := make([]byte, int(metadataLength))
	if _, err = io.ReadFull(r.Body, metadata); err != nil {
		http.Error(w, "short import metadata", 400)
		return
	}
	var in RuntimePublicationRestoreWriteRequest
	decoder := json.NewDecoder(bytes.NewReader(metadata))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&in) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "invalid import metadata", 400)
		return
	}
	spec, err := in.Command.PublicationRestoreSpec()
	if err != nil || in.Command.NodeID != h.trust.NodeID || in.Index < 0 || in.Bytes < 1 || in.Bytes > snapshotexport.ChunkBytes || r.ContentLength != 4+metadataLength+in.Bytes {
		http.Error(w, "invalid import chunk binding", 400)
		return
	}
	source := spec.Source.SourceSpec()
	size := int64(0)
	switch in.Role {
	case "root":
		size = source.Root.Bytes
	case "data":
		size = source.Data.Bytes
	default:
		http.Error(w, "invalid import role", 400)
		return
	}
	if in.Index > (size-1)/snapshotexport.ChunkBytes || in.Bytes != min(snapshotexport.ChunkBytes, size-in.Index*snapshotexport.ChunkBytes) {
		http.Error(w, "invalid import extent", 400)
		return
	}
	decoded, err := hex.DecodeString(in.SHA256)
	if err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != in.SHA256 {
		http.Error(w, "invalid import digest", 400)
		return
	}
	if executiongrant.VerifyPublicationRestoreFor(h.trust.verifierFor(in.Grant), in.Grant, executiongrant.PublicationRestoreWriteScope, in.Command.SHA256(), in.Command.NodeID, in.Command.NodeGeneration, in.Command.OperationID, time.Now().UTC()) != nil {
		http.Error(w, "invalid import write grant", 403)
		return
	}
	payload := make([]byte, int(in.Bytes))
	if _, err = io.ReadFull(r.Body, payload); err != nil {
		http.Error(w, "short import chunk", 400)
		return
	}
	extra, err := io.ReadAll(io.LimitReader(r.Body, 1))
	sum := sha256.Sum256(payload)
	if err != nil || len(extra) != 0 || hex.EncodeToString(sum[:]) != in.SHA256 {
		http.Error(w, "import chunk integrity differs", 400)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	if h.publicationRestoreAuthority(ctx, in.Command, in.Grant, executiongrant.PublicationRestoreWriteScope) != nil {
		http.Error(w, "import authority unavailable", 403)
		return
	}
	if err = manager.WritePublicationRestoreChunk(ctx, spec, in.Role, in.Index, payload); err != nil {
		http.Error(w, "import write incomplete; ownership retained", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"command_sha256": in.Command.SHA256(), "role": in.Role, "index": in.Index, "bytes": in.Bytes, "sha256": in.SHA256})
}
