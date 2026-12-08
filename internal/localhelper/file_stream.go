package localhelper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestfilestream"
)

const fileStreamPrefix = "/v1/linux-runtime/file-stream/"
const fileStreamUpgrade = "agents-cloud-file-stream-v2"

type fileStreamRequest struct {
	Operation  string                      `json:"operation,omitempty"`
	Discovery  *guestfilestream.Discovery  `json:"discovery,omitempty"`
	Command    *guestfilestream.Command    `json:"command,omitempty"`
	Descriptor *guestfilestream.Descriptor `json:"descriptor,omitempty"`
	Grant      executiongrant.Grant        `json:"grant"`
}
type fileStreamExecutor interface {
	FileStreamDiscover(context.Context, guestfilestream.Discovery, executiongrant.Grant, string) (guestfilestream.DiscoveryResult, error)
	FileStreamControl(context.Context, string, guestfilestream.Command, *guestfilestream.Descriptor, executiongrant.Grant, string) (guestfilestream.Status, error)
	FileStreamOpen(context.Context, string, guestfilestream.Command, guestfilestream.Descriptor, executiongrant.Grant, string) (net.Conn, error)
	FileStreamRenew(context.Context, string, guestfilestream.Command, guestfilestream.Descriptor, executiongrant.Grant, string) error
}

func fileStreamScope(operation string) string {
	switch operation {
	case "prepare":
		return executiongrant.FileStreamPrepareScope
	case "write":
		return executiongrant.FileStreamWriteScope
	case "commit":
		return executiongrant.FileStreamCommitScope
	case "read":
		return executiongrant.FileStreamReadScope
	case "lookup":
		return executiongrant.FileStreamLookupScope
	case "release":
		return executiongrant.FileStreamReleaseScope
	}
	return ""
}
func (h *runtimeHandler) serveFileStream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "invalid transfer request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, guestfilestream.MaxMetadataBytes)
	defer r.Body.Close()
	var q fileStreamRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&q) != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid transfer request", 400)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, fileStreamPrefix)
	var node, generation string
	var verify func() error
	if path == "discover" && q.Discovery != nil && q.Command == nil && q.Descriptor == nil && q.Operation == "" {
		node, generation = q.Discovery.NodeID, q.Discovery.NodeGenerationSHA256
		verify = func() error {
			return executiongrant.VerifyFileStreamDiscovery(h.trust.verifierFor(q.Grant), q.Grant, *q.Discovery, time.Now().UTC())
		}
	} else if q.Discovery == nil && q.Command != nil {
		valid := path == "control" && (q.Operation == "prepare" || q.Operation == "commit" || q.Operation == "lookup" || q.Operation == "release") || (path == "open" || path == "renew") && (q.Operation == "write" || q.Operation == "read")
		if valid {
			node, generation = q.Command.NodeID, q.Command.NodeGenerationSHA256
			verify = func() error {
				return executiongrant.VerifyFileStreamFor(h.trust.verifierFor(q.Grant), q.Grant, fileStreamScope(q.Operation), *q.Command, q.Descriptor, time.Now().UTC())
			}
		}
	}
	if verify == nil || node != h.trust.NodeID || verify() != nil {
		http.Error(w, "invalid transfer authority", 403)
		return
	}
	executor, ok := h.manager.(fileStreamExecutor)
	historical := path == "control" && (q.Operation == "lookup" || q.Operation == "release")
	if !ok || (!historical && h.generation == nil) {
		http.Error(w, "transfer unavailable", 409)
		return
	}
	if !historical {
		observed, err := h.generation(r.Context())
		if err != nil || !observed.Valid() || observed.SHA256 != generation {
			http.Error(w, "transfer generation changed", 409)
			return
		}
	}
	// Historical cleanup still requires a fresh scope-specific signature and
	// the manager's exact runtime ownership; it grants no new data access.
	if verify() != nil {
		http.Error(w, "transfer authority expired", 403)
		return
	}
	if path == "open" && (q.Descriptor == nil || r.Header.Get("Upgrade") != fileStreamUpgrade || !strings.EqualFold(r.Header.Get("Connection"), "upgrade")) {
		http.Error(w, "transfer upgrade required", 400)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), q.Grant.Payload.ExpiresAt)
	defer cancel()
	switch path {
	case "discover":
		result, err := executor.FileStreamDiscover(ctx, *q.Discovery, q.Grant, h.trust.verifierFor(q.Grant))
		if err != nil || !result.ValidFor(*q.Discovery) {
			http.Error(w, "transfer discovery unavailable", 409)
			return
		}
		writeFileStreamJSON(w, result)
	case "control":
		result, err := executor.FileStreamControl(ctx, q.Operation, *q.Command, q.Descriptor, q.Grant, h.trust.verifierFor(q.Grant))
		if err != nil || !result.ValidFor(*q.Command) {
			http.Error(w, "transfer operation unavailable", 409)
			return
		}
		writeFileStreamJSON(w, result)
	case "renew":
		if q.Descriptor == nil || executor.FileStreamRenew(ctx, q.Operation, *q.Command, *q.Descriptor, q.Grant, h.trust.verifierFor(q.Grant)) != nil {
			http.Error(w, "transfer renewal unavailable", 409)
			return
		}
		writeFileStreamJSON(w, map[string]any{"version": guestfilestream.Version, "request_sha256": q.Grant.Payload.CommandSHA256})
	case "open":
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "transfer upgrade unavailable", 409)
			return
		}
		stream, err := executor.FileStreamOpen(ctx, q.Operation, *q.Command, *q.Descriptor, q.Grant, h.trust.verifierFor(q.Grant))
		if err != nil {
			http.Error(w, "transfer stream unavailable", 409)
			return
		}
		defer stream.Close()
		closed, ok := stream.(interface{ Done() <-chan struct{} })
		if !ok {
			http.Error(w, "transfer lifecycle unavailable", 409)
			return
		}
		client, rw, err := hijacker.Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		client.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + fileStreamUpgrade + "\r\nX-File-Stream-Request-SHA256: " + q.Grant.Payload.CommandSHA256 + "\r\n\r\n")
		if err != nil || rw.Flush() != nil {
			return
		}
		client.SetDeadline(time.Time{})
		stop := context.AfterFunc(r.Context(), func() { client.Close(); stream.Close() })
		defer stop()
		done := make(chan struct{}, 2)
		go func() { fileStreamCopy(stream, rw); done <- struct{}{} }()
		go func() { fileStreamCopy(client, stream); done <- struct{}{} }()
		finished := 0
		select {
		case <-done:
			finished = 1
		case <-closed.Done():
		case <-r.Context().Done():
		}
		client.Close()
		stream.Close()
		for finished < 2 {
			<-done
			finished++
		}
	}
}
func writeFileStreamJSON(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil || len(b) > guestfilestream.MaxMetadataBytes {
		http.Error(w, "invalid transfer response", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(b)
}
func fileStreamCopy(dst io.Writer, src io.Reader) {
	var b [guestfilestream.MaxChunkBytes]byte
	io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, b[:])
}
func FileStreamDiscover(ctx context.Context, socket string, q guestfilestream.Discovery, g executiongrant.Grant) (guestfilestream.DiscoveryResult, error) {
	var out guestfilestream.DiscoveryResult
	b, _ := json.Marshal(fileStreamRequest{Discovery: &q, Grant: g})
	err := helperRequest(ctx, socket, 0, 35*time.Second, "POST", fileStreamPrefix+"discover", bytes.NewReader(b), &out)
	if err == nil && !out.ValidFor(q) {
		err = guestfilestream.ErrInvalid
	}
	return out, err
}
func FileStreamControl(ctx context.Context, socket, operation string, c guestfilestream.Command, d *guestfilestream.Descriptor, g executiongrant.Grant) (guestfilestream.Status, error) {
	var out guestfilestream.Status
	if operation != "prepare" && operation != "commit" && operation != "lookup" && operation != "release" {
		return out, guestfilestream.ErrInvalid
	}
	if _, err := executiongrant.FileStreamRequestSHA256(fileStreamScope(operation), c, d, g.Payload.ExpiresAt); err != nil {
		return out, err
	}
	b, _ := json.Marshal(fileStreamRequest{Operation: operation, Command: &c, Descriptor: d, Grant: g})
	err := helperRequest(ctx, socket, 0, 35*time.Second, "POST", fileStreamPrefix+"control", bytes.NewReader(b), &out)
	if err == nil && !out.ValidFor(c) {
		err = guestfilestream.ErrInvalid
	}
	return out, err
}
func FileStreamRenew(ctx context.Context, socket, operation string, c guestfilestream.Command, d guestfilestream.Descriptor, g executiongrant.Grant) error {
	if operation != "read" && operation != "write" {
		return guestfilestream.ErrInvalid
	}
	hash, err := executiongrant.FileStreamRequestSHA256(fileStreamScope(operation), c, &d, g.Payload.ExpiresAt)
	if err != nil {
		return err
	}
	var out struct {
		Version int    `json:"version"`
		SHA     string `json:"request_sha256"`
	}
	b, _ := json.Marshal(fileStreamRequest{Operation: operation, Command: &c, Descriptor: &d, Grant: g})
	if err = helperRequest(ctx, socket, 0, 35*time.Second, "POST", fileStreamPrefix+"renew", bytes.NewReader(b), &out); err != nil {
		return err
	}
	if out.Version != guestfilestream.Version || out.SHA != hash {
		return guestfilestream.ErrInvalid
	}
	return nil
}
func FileStreamOpen(ctx context.Context, socket, operation string, c guestfilestream.Command, d guestfilestream.Descriptor, g executiongrant.Grant) (net.Conn, error) {
	if operation != "read" && operation != "write" {
		return nil, guestfilestream.ErrInvalid
	}
	hash, err := executiongrant.FileStreamRequestSHA256(fileStreamScope(operation), c, &d, g.Payload.ExpiresAt)
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return nil, guestfilestream.ErrInvalid
	}
	parent, err := os.Lstat(filepath.Dir(socket))
	if err != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 || parent.Mode().Perm()&0022 != 0 {
		return nil, guestfilestream.ErrInvalid
	}
	info, err := os.Lstat(socket)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return nil, guestfilestream.ErrInvalid
	}
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			conn.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer func() {
		if !success {
			stop()
		}
	}()
	uid, err := clientPeerUID(conn)
	if err != nil || uid != 0 {
		return nil, errors.New("helper peer rejected")
	}
	deadline := time.Now().Add(35 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	conn.SetDeadline(deadline)
	b, _ := json.Marshal(fileStreamRequest{Operation: operation, Command: &c, Descriptor: &d, Grant: g})
	req, _ := http.NewRequest("POST", "http://helper.invalid"+fileStreamPrefix+"open", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", fileStreamUpgrade)
	if err = req.Write(conn); err != nil {
		return nil, err
	}
	limited := &fileStreamHeaderReader{Reader: conn, remaining: 16 << 10}
	reader := bufio.NewReaderSize(limited, 4096)
	response, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, err
	}
	limited.unlimited = true
	if response.StatusCode != 101 || response.Header.Get("Upgrade") != fileStreamUpgrade || !strings.EqualFold(response.Header.Get("Connection"), "upgrade") || response.Header.Get("X-File-Stream-Request-SHA256") != hash {
		return nil, errors.New("transfer upgrade refused")
	}
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	success = true
	return &fileStreamClientConn{Conn: conn, reader: reader, stop: stop}, nil
}

type fileStreamClientConn struct {
	net.Conn
	reader *bufio.Reader
	stop   func() bool
}

func (c *fileStreamClientConn) Read(b []byte) (int, error) { return c.reader.Read(b) }
func (c *fileStreamClientConn) Close() error               { c.stop(); return c.Conn.Close() }

type fileStreamHeaderReader struct {
	io.Reader
	remaining int
	unlimited bool
}

func (r *fileStreamHeaderReader) Read(b []byte) (int, error) {
	if !r.unlimited {
		if r.remaining <= 0 {
			return 0, guestfilestream.ErrInvalid
		}
		if len(b) > r.remaining {
			b = b[:r.remaining]
		}
	}
	n, e := r.Reader.Read(b)
	if !r.unlimited {
		r.remaining -= n
	}
	return n, e
}
