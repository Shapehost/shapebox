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
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

type RuntimePublicationRestoreRequest struct {
	Command machines.Command     `json:"command"`
	Grant   executiongrant.Grant `json:"grant"`
}
type RuntimePublicationRestoreWriteRequest struct {
	Command machines.Command     `json:"command"`
	Grant   executiongrant.Grant `json:"grant"`
	Role    string               `json:"role"`
	Index   int64                `json:"index"`
	Bytes   int64                `json:"bytes"`
	SHA256  string               `json:"sha256"`
}
type RuntimePublicationRestoreWriteAck struct {
	CommandSHA256 string `json:"command_sha256"`
	Role          string `json:"role"`
	Index         int64  `json:"index"`
	Bytes         int64  `json:"bytes"`
	SHA256        string `json:"sha256"`
}

func runtimePublicationRestore(ctx context.Context, socket, action string, in RuntimePublicationRestoreRequest) (hostruntime.PublicationImportStatus, error) {
	var status hostruntime.PublicationImportStatus
	spec, err := in.Command.PublicationRestoreSpec()
	if err != nil {
		return status, err
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return status, err
	}
	if err = helperRequest(ctx, socket, 0, 30*time.Second, http.MethodPost, "/v1/linux-runtime/publication-restore/"+action, bytes.NewReader(raw), &status); err != nil {
		return status, err
	}
	if !status.ValidFor(spec) || (action == "seal" && status.State != "prepared") {
		return hostruntime.PublicationImportStatus{}, errors.New("invalid publication import receipt")
	}
	return status, nil
}
func RuntimePublicationRestoreBegin(ctx context.Context, socket string, in RuntimePublicationRestoreRequest) (hostruntime.PublicationImportStatus, error) {
	return runtimePublicationRestore(ctx, socket, "begin", in)
}
func RuntimePublicationRestoreSeal(ctx context.Context, socket string, in RuntimePublicationRestoreRequest) (hostruntime.PublicationImportStatus, error) {
	return runtimePublicationRestore(ctx, socket, "seal", in)
}
func RuntimePublicationRestoreLookup(ctx context.Context, socket string, command machines.Command) (hostruntime.PublicationImportStatus, bool, error) {
	var zero hostruntime.PublicationImportStatus
	spec, err := command.PublicationRestoreSpec()
	if err != nil {
		return zero, false, err
	}
	raw, err := json.Marshal(struct {
		Command machines.Command `json:"command"`
	}{command})
	if err != nil {
		return zero, false, err
	}
	var reply struct {
		Version       int                                  `json:"version"`
		OperationID   string                               `json:"operation_id"`
		CommandSHA256 string                               `json:"command_sha256"`
		Found         bool                                 `json:"found"`
		Status        *hostruntime.PublicationImportStatus `json:"status,omitempty"`
	}
	if err = helperRequest(ctx, socket, 0, 30*time.Second, http.MethodPost, "/v1/linux-runtime/publication-restore/lookup", bytes.NewReader(raw), &reply); err != nil {
		return zero, false, err
	}
	if reply.Version != 1 || reply.OperationID != command.OperationID || reply.CommandSHA256 != command.SHA256() || reply.Found != (reply.Status != nil) {
		return zero, false, errors.New("invalid publication import lookup")
	}
	if !reply.Found {
		return zero, false, nil
	}
	if !reply.Status.ValidFor(spec) {
		return zero, false, errors.New("invalid publication import lookup binding")
	}
	return *reply.Status, true, nil
}

type PublicationRestoreWriter struct {
	ctx         context.Context
	socket      string
	command     machines.Command
	role        string
	size        int64
	refresh     func(context.Context) (executiongrant.Grant, error)
	writing     atomic.Bool
	expectedUID uint32
}

func NewPublicationRestoreWriter(ctx context.Context, socket string, command machines.Command, role string, refresh func(context.Context) (executiongrant.Grant, error)) (*PublicationRestoreWriter, error) {
	spec, err := command.PublicationRestoreSpec()
	if err != nil {
		return nil, err
	}
	if ctx == nil || refresh == nil || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return nil, errors.New("invalid publication restore writer")
	}
	source := spec.Source.SourceSpec()
	size := source.Root.Bytes
	if role == "data" {
		size = source.Data.Bytes
	} else if role != "root" {
		return nil, errors.New("invalid publication restore role")
	}
	return &PublicationRestoreWriter{ctx: ctx, socket: socket, command: command, role: role, size: size, refresh: refresh}, nil
}
func (w *PublicationRestoreWriter) WriteAt(p []byte, offset int64) (int, error) {
	n, _, err := w.WriteAtWithAck(p, offset)
	return n, err
}

// WriteAtWithAck returns only the fields verified against the helper's
// reply for this extent. A failed write never supplies a receipt, even
// when the helper might already have accepted the data.
func (w *PublicationRestoreWriter) WriteAtWithAck(p []byte, offset int64) (int, RuntimePublicationRestoreWriteAck, error) {
	var zero RuntimePublicationRestoreWriteAck
	if w == nil || w.ctx == nil {
		return 0, zero, errors.New("invalid publication restore writer")
	}
	if err := w.ctx.Err(); err != nil {
		return 0, zero, err
	}
	if offset < 0 || offset >= w.size || offset%snapshotexport.ChunkBytes != 0 {
		return 0, zero, errors.New("invalid publication restore range")
	}
	length := w.size - offset
	if length > snapshotexport.ChunkBytes {
		length = snapshotexport.ChunkBytes
	}
	if int64(len(p)) != length {
		return 0, zero, errors.New("invalid publication restore length")
	}
	if !w.writing.CompareAndSwap(false, true) {
		return 0, zero, errors.New("publication restore write already active")
	}
	defer w.writing.Store(false)
	grant, err := w.refresh(w.ctx)
	if err != nil {
		return 0, zero, err
	}
	sum := sha256.Sum256(p)
	in := RuntimePublicationRestoreWriteRequest{Command: w.command, Grant: grant, Role: w.role, Index: offset / snapshotexport.ChunkBytes, Bytes: int64(len(p)), SHA256: hex.EncodeToString(sum[:])}
	ack, err := runtimePublicationRestoreWrite(w.ctx, w.socket, w.expectedUID, in, p)
	if err != nil {
		return 0, zero, err
	}
	return len(p), ack, nil
}

func runtimePublicationRestoreWrite(ctx context.Context, socket string, expectedUID uint32, in RuntimePublicationRestoreWriteRequest, payload []byte) (RuntimePublicationRestoreWriteAck, error) {
	var zero RuntimePublicationRestoreWriteAck
	if _, err := in.Command.PublicationRestoreSpec(); err != nil {
		return zero, err
	}
	if ctx == nil || int64(len(payload)) != in.Bytes || in.Bytes < 1 || in.Bytes > snapshotexport.ChunkBytes || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return zero, errors.New("invalid publication restore transport")
	}
	metadata, err := json.Marshal(in)
	if err != nil || len(metadata) < 1 || len(metadata) > 65536 {
		return zero, errors.New("publication restore metadata exceeds bound")
	}
	sum := sha256.Sum256(payload)
	if in.SHA256 != hex.EncodeToString(sum[:]) {
		return zero, errors.New("publication restore payload differs")
	}
	parent, err := os.Lstat(filepath.Dir(socket))
	if err != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 || parent.Mode().Perm()&0022 != 0 {
		return zero, errors.New("unsafe publication restore socket parent")
	}
	info, err := os.Lstat(socket)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 {
		return zero, errors.New("unsafe publication restore socket")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	transport := &http.Transport{Proxy: nil, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10, DisableKeepAlives: true, MaxConnsPerHost: 1, ResponseHeaderTimeout: 30 * time.Second, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "helper.invalid:80" {
			return nil, errors.New("unexpected publication restore destination")
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
		if err != nil {
			return nil, errors.New("publication restore connection failed")
		}
		uid, err := clientPeerUID(conn)
		if err != nil || uid != expectedUID {
			conn.Close()
			return nil, errors.New("publication restore peer rejected")
		}
		return conn, nil
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("publication restore redirect rejected") }}
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(metadata)))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://helper.invalid/v1/linux-runtime/publication-restore/write", io.MultiReader(bytes.NewReader(length[:]), bytes.NewReader(metadata), bytes.NewReader(payload)))
	if err != nil {
		return zero, err
	}
	req.ContentLength = int64(4 + len(metadata) + len(payload))
	req.Header.Set("Content-Type", "application/octet-stream")
	response, err := client.Do(req)
	if err != nil {
		return zero, errors.New("publication restore write unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return zero, errors.New("publication restore write rejected")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if err != nil || len(raw) > 65536 {
		return zero, errors.New("publication restore acknowledgement exceeds bound")
	}
	want := RuntimePublicationRestoreWriteAck{
		CommandSHA256: in.Command.SHA256(), Role: in.Role, Index: in.Index, Bytes: in.Bytes, SHA256: in.SHA256,
	}
	if !publicationWriteAckMatches(raw, want) {
		return zero, errors.New("publication restore acknowledgement differs")
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	return want, nil
}

// Match each scalar exactly once. Decoding into a struct would allow a
// missing or null index to look like the first extent and fold key case.
func publicationWriteAckMatches(raw []byte, want RuntimePublicationRestoreWriteAck) bool {
	remaining := map[string]any{
		"command_sha256": want.CommandSHA256, "role": want.Role,
		"index":  json.Number(strconv.FormatInt(want.Index, 10)),
		"bytes":  json.Number(strconv.FormatInt(want.Bytes, 10)),
		"sha256": want.SHA256,
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return false
		}
		expected, found := remaining[name]
		if !found {
			return false
		}
		if value, err := d.Token(); err != nil || value != expected {
			return false
		}
		delete(remaining, name)
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') || len(remaining) != 0 {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}
