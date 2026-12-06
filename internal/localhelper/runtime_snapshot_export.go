package localhelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/snapshotexport"
)

const snapshotExportPrefix = "/v1/linux-runtime/snapshot-export/"
const snapshotExportReadTimeout = 10 * time.Second

type RuntimeSnapshotExportRequest struct {
	Command hostruntime.ExportCommand `json:"command"`
	Grant   executiongrant.Grant      `json:"grant"`
}
type RuntimeSnapshotExportReadRequest struct {
	Command hostruntime.ExportCommand `json:"command"`
	Grant   executiongrant.Grant      `json:"grant"`
	Role    string                    `json:"role"`
	Index   int64                     `json:"index"`
}
type RuntimeSnapshotExportReleaseRequest struct {
	Command  hostruntime.ExportCommand  `json:"command"`
	Decision hostruntime.ExportDecision `json:"decision"`
	Grant    executiongrant.Grant       `json:"grant"`
}
type snapshotExportLookupResponse struct {
	Version       int                       `json:"version"`
	PublicationID string                    `json:"publication_id"`
	OperationID   string                    `json:"operation_id"`
	CommandSHA256 string                    `json:"command_sha256"`
	Found         bool                      `json:"found"`
	Status        *hostruntime.ExportStatus `json:"status,omitempty"`
}
type runtimeSnapshotExporter interface {
	BeginSnapshotExport(context.Context, hostruntime.ExportCommand) (hostruntime.ExportStatus, error)
	LookupSnapshotExport(context.Context, hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error)
	AcquireSnapshotExportChunk(context.Context, hostruntime.ExportCommand, string, int64) (*hostruntime.ExportChunk, error)
	ReleaseSnapshotExport(context.Context, hostruntime.ExportCommand, hostruntime.ExportDecision) (hostruntime.ExportStatus, error)
}

func snapshotExportDecode(w http.ResponseWriter, r *http.Request, out any) bool {
	return strictEnvelopeDecode(w, r, out, "invalid snapshot export request")
}

// publicationRestoreDecode is snapshotExportDecode for the publication restore
// and abort routes, which refuse with their own message.
func publicationRestoreDecode(w http.ResponseWriter, r *http.Request, out any) bool {
	return strictEnvelopeDecode(w, r, out, "invalid publication restore request")
}

func strictEnvelopeDecode(w http.ResponseWriter, r *http.Request, out any, refusal string) bool {
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || e != nil || media != "application/json" {
		http.Error(w, refusal, 400)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(&struct{}{}) != io.EOF {
		http.Error(w, refusal, 400)
		return false
	}
	return true
}
func (h *runtimeHandler) exportAuthority(ctx context.Context, c hostruntime.ExportCommand, g executiongrant.Grant, scope, hash string, fresh bool) error {
	if !c.Valid() || c.NodeID != h.trust.NodeID {
		return errors.New("snapshot export node mismatch")
	}
	verify := func() error {
		return executiongrant.VerifySnapshotExportFor(h.trust.verifierFor(g), g, scope, hash, c.NodeID, c.NodeGenerationSHA256, c.OperationID, time.Now().UTC())
	}
	if e := verify(); e != nil {
		return e
	}
	if fresh {
		if h.generation == nil {
			return errors.New("snapshot export generation unavailable")
		}
		generation, e := h.generation(ctx)
		if e != nil || !generation.Valid() || generation.SHA256 != c.NodeGenerationSHA256 || generation.Generation.ProfileSHA256 != c.QualifiedProfileSHA256 {
			return errors.New("snapshot export generation changed")
		}
	}
	return verify()
}
func snapshotExportChunkLength(c hostruntime.ExportCommand, role string, index int64) (int, error) {
	if !c.Valid() || index < 0 {
		return 0, errors.New("invalid snapshot export chunk")
	}
	var size int64
	switch role {
	case "root":
		size = c.Source.Root.Bytes
	case "data":
		size = c.Source.Data.Bytes
	default:
		return 0, errors.New("invalid snapshot export role")
	}
	count := (size-1)/snapshotexport.ChunkBytes + 1
	if index >= count {
		return 0, errors.New("snapshot export chunk outside source")
	}
	length := size - index*snapshotexport.ChunkBytes
	if length > snapshotexport.ChunkBytes {
		length = snapshotexport.ChunkBytes
	}
	return int(length), nil
}
func snapshotExportHeaders(c hostruntime.ExportCommand, role string, index int64) map[string]string {
	return map[string]string{
		"X-Agents-Publication-Id": c.PublicationID, "X-Agents-Operation-Id": c.OperationID, "X-Agents-Command-Sha256": c.SHA256(), "X-Agents-Snapshot-Manifest-Sha256": c.SnapshotManifestSHA256, "X-Agents-Role": role, "X-Agents-Chunk-Index": strconv.FormatInt(index, 10),
	}
}
func (h *runtimeHandler) serveSnapshotExport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	manager, ok := h.manager.(runtimeSnapshotExporter)
	if !ok {
		http.Error(w, "snapshot export unavailable", 404)
		return
	}
	action := strings.TrimPrefix(r.URL.Path, snapshotExportPrefix)
	switch action {
	case "lookup":
		var c hostruntime.ExportCommand
		if !snapshotExportDecode(w, r, &c) {
			return
		}
		if !c.Valid() {
			http.Error(w, "invalid snapshot export command", 400)
			return
		}
		if c.NodeID != h.trust.NodeID {
			http.Error(w, "snapshot export node mismatch", 403)
			return
		}
		status, found, e := manager.LookupSnapshotExport(r.Context(), c)
		if e != nil || (found && !status.ValidFor(c)) {
			http.Error(w, "snapshot export ownership uncertain", 409)
			return
		}
		reply := snapshotExportLookupResponse{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Found: found}
		if found {
			reply.Status = &status
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(reply)
	case "begin":
		var in RuntimeSnapshotExportRequest
		if !snapshotExportDecode(w, r, &in) {
			return
		}
		c := in.Command
		if !c.Valid() {
			http.Error(w, "invalid snapshot export command", 400)
			return
		}
		if h.exportAuthority(r.Context(), c, in.Grant, executiongrant.SnapshotExportBeginScope, c.SHA256(), true) != nil {
			http.Error(w, "snapshot export authority rejected", 403)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
		defer cancel()
		status, e := manager.BeginSnapshotExport(ctx, c)
		if e != nil || !status.ValidFor(c) || (status.State != "preparing" && status.State != "prepared") {
			http.Error(w, "snapshot export begin unavailable", 409)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(status)
	case "release":
		var in RuntimeSnapshotExportReleaseRequest
		if !snapshotExportDecode(w, r, &in) {
			return
		}
		c := in.Command
		if !c.Valid() || !in.Decision.ValidFor(c) {
			http.Error(w, "invalid snapshot export terminal decision", 400)
			return
		}
		if h.exportAuthority(r.Context(), c, in.Grant, executiongrant.SnapshotExportReleaseScope, in.Decision.SHA256(), false) != nil {
			http.Error(w, "snapshot export release authority rejected", 403)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
		defer cancel()
		status, e := manager.ReleaseSnapshotExport(ctx, c, in.Decision)
		if e != nil || !status.ValidFor(c) || status.State != "released" || status.Decision == nil || status.Decision.SHA256() != in.Decision.SHA256() {
			http.Error(w, "snapshot export release incomplete", 409)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(status)
	case "read":
		var in RuntimeSnapshotExportReadRequest
		if !snapshotExportDecode(w, r, &in) {
			return
		}
		c := in.Command
		length, e := snapshotExportChunkLength(c, in.Role, in.Index)
		if e != nil {
			http.Error(w, "invalid snapshot export chunk", 400)
			return
		}
		if h.exportAuthority(r.Context(), c, in.Grant, executiongrant.SnapshotExportReadScope, c.SHA256(), true) != nil {
			http.Error(w, "snapshot export read authority rejected", 403)
			return
		}
		deadline := time.Now().Add(snapshotExportReadTimeout)
		if in.Grant.Payload.ExpiresAt.Before(deadline) {
			deadline = in.Grant.Payload.ExpiresAt
		}
		// An unsupported writer cannot provide the bounded lease lifetime required
		// by release. The normal Unix HTTP server supports this controller method.
		if http.NewResponseController(w).SetWriteDeadline(deadline) != nil {
			http.Error(w, "snapshot export write deadline unavailable", 409)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), deadline)
		defer cancel()
		chunk, e := manager.AcquireSnapshotExportChunk(ctx, c, in.Role, in.Index)
		if e != nil || chunk == nil {
			if chunk != nil {
				chunk.Close()
			}
			http.Error(w, "snapshot export chunk unavailable", 409)
			return
		}
		defer chunk.Close()
		sum := sha256.Sum256(chunk.Bytes)
		if len(chunk.Bytes) != length || hex.EncodeToString(sum[:]) != chunk.SHA256 || ctx.Err() != nil || executiongrant.VerifySnapshotExportFor(h.trust.verifierFor(in.Grant), in.Grant, executiongrant.SnapshotExportReadScope, c.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, time.Now().UTC()) != nil {
			http.Error(w, "snapshot export chunk binding invalid", 409)
			return
		}
		for key, value := range snapshotExportHeaders(c, in.Role, in.Index) {
			w.Header().Set(key, value)
		}
		w.Header().Set("X-Agents-Chunk-Sha256", chunk.SHA256)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(length))
		w.WriteHeader(http.StatusOK)
		w.Write(chunk.Bytes)
	default:
		http.Error(w, "unknown snapshot export operation", 404)
	}
}
func RuntimeSnapshotExportBegin(ctx context.Context, socket string, in RuntimeSnapshotExportRequest) (hostruntime.ExportStatus, error) {
	var status hostruntime.ExportStatus
	if !in.Command.Valid() {
		return status, errors.New("invalid snapshot export command")
	}
	raw, e := json.Marshal(in)
	if e != nil {
		return status, e
	}
	if e = helperRequest(ctx, socket, 0, 95*time.Second, http.MethodPost, snapshotExportPrefix+"begin", bytes.NewReader(raw), &status); e != nil {
		return status, e
	}
	if !status.ValidFor(in.Command) || (status.State != "preparing" && status.State != "prepared") {
		return hostruntime.ExportStatus{}, errors.New("invalid snapshot export begin receipt")
	}
	return status, nil
}
func RuntimeSnapshotExportLookup(ctx context.Context, socket string, c hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error) {
	var reply snapshotExportLookupResponse
	var zero hostruntime.ExportStatus
	if !c.Valid() {
		return zero, false, errors.New("invalid snapshot export command")
	}
	raw, e := json.Marshal(c)
	if e != nil {
		return zero, false, e
	}
	if e = helperRequest(ctx, socket, 0, 15*time.Second, http.MethodPost, snapshotExportPrefix+"lookup", bytes.NewReader(raw), &reply); e != nil {
		return zero, false, e
	}
	if reply.Version != 1 || reply.PublicationID != c.PublicationID || reply.OperationID != c.OperationID || reply.CommandSHA256 != c.SHA256() || (reply.Found != (reply.Status != nil)) || (reply.Found && !reply.Status.ValidFor(c)) {
		return zero, false, errors.New("invalid snapshot export lookup receipt")
	}
	if !reply.Found {
		return zero, false, nil
	}
	return *reply.Status, true, nil
}
func RuntimeSnapshotExportRelease(ctx context.Context, socket string, in RuntimeSnapshotExportReleaseRequest) (hostruntime.ExportStatus, error) {
	var status hostruntime.ExportStatus
	if !in.Command.Valid() || !in.Decision.ValidFor(in.Command) {
		return status, errors.New("invalid snapshot export release")
	}
	raw, e := json.Marshal(in)
	if e != nil {
		return status, e
	}
	if e = helperRequest(ctx, socket, 0, 95*time.Second, http.MethodPost, snapshotExportPrefix+"release", bytes.NewReader(raw), &status); e != nil {
		return status, e
	}
	if !status.ValidFor(in.Command) || status.State != "released" || status.Decision == nil || status.Decision.SHA256() != in.Decision.SHA256() {
		return hostruntime.ExportStatus{}, errors.New("invalid snapshot export release receipt")
	}
	return status, nil
}
func RuntimeSnapshotExportRead(ctx context.Context, socket string, in RuntimeSnapshotExportReadRequest) ([]byte, error) {
	length, e := snapshotExportChunkLength(in.Command, in.Role, in.Index)
	if e != nil {
		return nil, e
	}
	out := make([]byte, length)
	if e = runtimeSnapshotExportReadInto(ctx, socket, 0, in, out); e != nil {
		return nil, e
	}
	return out, nil
}
func runtimeSnapshotExportReadInto(ctx context.Context, socket string, expectedUID uint32, in RuntimeSnapshotExportReadRequest, out []byte) error {
	length, e := snapshotExportChunkLength(in.Command, in.Role, in.Index)
	if e != nil || len(out) != length {
		return errors.New("invalid snapshot export read buffer")
	}
	raw, e := json.Marshal(in)
	if e != nil {
		return e
	}
	return snapshotExportBinaryRequest(ctx, socket, expectedUID, snapshotExportReadTimeout+2*time.Second, raw, snapshotExportHeaders(in.Command, in.Role, in.Index), out)
}
