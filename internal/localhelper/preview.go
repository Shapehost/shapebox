package localhelper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const previewPrefix = "/v1/linux-runtime/preview/"
const previewUpgrade = "agents-cloud-preview-v1"

type previewRequest struct {
	Discovery *guestpreview.Discovery `json:"discovery,omitempty"`
	Open      *guestpreview.Open      `json:"open,omitempty"`
	Renew     *guestpreview.Renew     `json:"renew,omitempty"`
	Grant     executiongrant.Grant    `json:"grant"`
}
type previewExecutor interface {
	PreviewDiscover(context.Context, guestpreview.Discovery, executiongrant.Grant, string) (guestpreview.DiscoveryResult, error)
	PreviewOpen(context.Context, guestpreview.Open, executiongrant.Grant, string) (net.Conn, error)
	PreviewRenew(context.Context, guestpreview.Renew, executiongrant.Grant, string) error
}

func (h *runtimeHandler) servePreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "invalid preview request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, guestpreview.MaxEnvelopeBytes)
	var in previewRequest
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "invalid preview request", 400)
		return
	}
	count := 0
	for _, present := range []bool{in.Discovery != nil, in.Open != nil, in.Renew != nil} {
		if present {
			count++
		}
	}
	if count != 1 {
		http.Error(w, "invalid preview request", 400)
		return
	}
	var node, generation, hash string
	var verify func() error
	switch r.URL.Path {
	case previewPrefix + "discover":
		if in.Discovery != nil {
			q := *in.Discovery
			node, generation = q.NodeID, q.NodeGenerationSHA256
			hash, _ = q.SHA256()
			verify = func() error {
				return executiongrant.VerifyPreviewDiscovery(h.trust.verifierFor(in.Grant), in.Grant, q, time.Now().UTC())
			}
		}
	case previewPrefix + "open":
		if in.Open != nil {
			q := *in.Open
			node, generation = q.Identity.NodeID, q.Identity.NodeGenerationSHA256
			hash, _ = q.SHA256()
			verify = func() error {
				return executiongrant.VerifyPreviewOpen(h.trust.verifierFor(in.Grant), in.Grant, q, time.Now().UTC())
			}
		}
	case previewPrefix + "renew":
		if in.Renew != nil {
			q := *in.Renew
			node, generation = q.Identity.NodeID, q.Identity.NodeGenerationSHA256
			hash, _ = q.SHA256()
			verify = func() error {
				return executiongrant.VerifyPreviewRenew(h.trust.verifierFor(in.Grant), in.Grant, q, time.Now().UTC())
			}
		}
	}
	if verify == nil || hash == "" || node != h.trust.NodeID || verify() != nil {
		log.Print("preview_helper stage=authority class=refused")
		http.Error(w, "invalid preview authority", 403)
		return
	}
	executor, ok := h.manager.(previewExecutor)
	if !ok || h.generation == nil {
		log.Print("preview_helper stage=executor class=unavailable")
		http.Error(w, "preview unavailable", 409)
		return
	}
	observed, e := h.generation(r.Context())
	if e != nil || !observed.Valid() || observed.SHA256 != generation {
		log.Printf("preview_helper stage=generation class=%s", previewErrorClass(e))
		http.Error(w, "preview generation changed", 409)
		return
	}
	if verify() != nil {
		log.Print("preview_helper stage=authority_after_generation class=refused")
		http.Error(w, "preview authority expired", 403)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	if in.Discovery != nil {
		result, e := executor.PreviewDiscover(ctx, *in.Discovery, in.Grant, h.trust.verifierFor(in.Grant))
		if e != nil || !result.ValidFor(*in.Discovery) {
			http.Error(w, "preview discovery unavailable", 409)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(result)
		return
	}
	if in.Renew != nil {
		if executor.PreviewRenew(ctx, *in.Renew, in.Grant, h.trust.verifierFor(in.Grant)) != nil {
			http.Error(w, "preview renewal unavailable", 409)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"version": 1, "request_sha256": hash})
		return
	}
	if r.Header.Get("Upgrade") != previewUpgrade || !strings.EqualFold(r.Header.Get("Connection"), "upgrade") {
		http.Error(w, "preview upgrade required", 400)
		return
	}
	transport, e := executor.PreviewOpen(ctx, *in.Open, in.Grant, h.trust.verifierFor(in.Grant))
	if e != nil {
		log.Printf("preview_helper stage=open class=%s", previewErrorClass(e))
		http.Error(w, "preview open unavailable", 409)
		return
	}
	defer transport.Close()
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "preview upgrade unavailable", 500)
		return
	}
	client, rw, e := hijacker.Hijack()
	if e != nil {
		return
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, e = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + previewUpgrade + "\r\nX-Preview-Request-SHA256: " + hash + "\r\n\r\n"); e != nil {
		return
	}
	if rw.Flush() != nil {
		return
	}
	client.SetDeadline(time.Time{})
	// The open grant expires but renewed owner leases are enforced by hostruntime.
	// Request context remains tied to helper shutdown; do not use initial ctx here.
	stop := context.AfterFunc(r.Context(), func() { client.Close(); transport.Close() })
	defer stop()
	done := make(chan struct{}, 2)
	go func() { previewCopy(transport, rw); done <- struct{}{} }()
	go func() { previewCopy(client, transport); done <- struct{}{} }()
	closed, ok := transport.(interface{ Done() <-chan struct{} })
	if !ok {
		client.Close()
		transport.Close()
		<-done
		<-done
		return
	}
	finished := 0
	select {
	case <-done:
		finished = 1
	case <-closed.Done():
	case <-r.Context().Done():
	}
	client.Close()
	transport.Close()
	for finished < 2 {
		<-done
		finished++
	}
}
func previewCopy(dst io.Writer, src io.Reader) {
	var b [32 << 10]byte
	io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, b[:])
}
func PreviewDiscover(ctx context.Context, socket string, q guestpreview.Discovery, g executiongrant.Grant) (guestpreview.DiscoveryResult, error) {
	var out guestpreview.DiscoveryResult
	b, _ := json.Marshal(previewRequest{Discovery: &q, Grant: g})
	e := helperRequest(ctx, socket, 0, 35*time.Second, "POST", previewPrefix+"discover", bytes.NewReader(b), &out)
	if e == nil && !out.ValidFor(q) {
		e = errors.New("invalid preview discovery")
	}
	return out, e
}
func PreviewRenew(ctx context.Context, socket string, q guestpreview.Renew, g executiongrant.Grant) error {
	var out struct {
		Version int    `json:"version"`
		SHA     string `json:"request_sha256"`
	}
	b, _ := json.Marshal(previewRequest{Renew: &q, Grant: g})
	if e := helperRequest(ctx, socket, 0, 35*time.Second, "POST", previewPrefix+"renew", bytes.NewReader(b), &out); e != nil {
		return e
	}
	hash, e := q.SHA256()
	if e != nil || out.Version != 1 || out.SHA != hash {
		return errors.New("invalid preview renewal")
	}
	return nil
}

type previewClientConn struct {
	net.Conn
	r    *bufio.Reader
	stop func() bool
}

func (c *previewClientConn) Close() error {
	if c.stop != nil {
		c.stop()
	}
	return c.Conn.Close()
}
func (c *previewClientConn) Read(b []byte) (int, error) { return c.r.Read(b) }
func PreviewOpen(ctx context.Context, socket string, q guestpreview.Open, g executiongrant.Grant) (net.Conn, error) {
	hash, e := q.SHA256()
	if e != nil {
		return nil, e
	}
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return nil, guestpreview.ErrInvalid
	}
	parent, e := os.Lstat(filepath.Dir(socket))
	if e != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 || parent.Mode().Perm()&0022 != 0 {
		return nil, guestpreview.ErrInvalid
	}
	info, e := os.Lstat(socket)
	if e != nil || info.Mode()&os.ModeSocket == 0 {
		return nil, guestpreview.ErrInvalid
	}
	c, e := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", socket)
	if e != nil {
		return nil, e
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer func() {
		if !ok {
			stop()
		}
	}()
	uid, e := clientPeerUID(c)
	if e != nil || uid != 0 {
		return nil, errors.New("helper peer rejected")
	}
	deadline := time.Now().Add(35 * time.Second)
	if d, yes := ctx.Deadline(); yes && d.Before(deadline) {
		deadline = d
	}
	c.SetDeadline(deadline)
	b, _ := json.Marshal(previewRequest{Open: &q, Grant: g})
	req, _ := http.NewRequest("POST", "http://helper.invalid"+previewPrefix+"open", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", previewUpgrade)
	if e = req.Write(c); e != nil {
		return nil, e
	}
	limited := &previewHeaderReader{Reader: c, remaining: 16 << 10}
	reader := bufio.NewReaderSize(limited, 4096)
	response, e := http.ReadResponse(reader, req)
	if e != nil {
		return nil, e
	}
	limited.unlimited = true
	if response.StatusCode != 101 || response.Header.Get("Upgrade") != previewUpgrade || response.Header.Get("X-Preview-Request-SHA256") != hash {
		return nil, errors.New("preview upgrade refused")
	}
	if e = c.SetDeadline(time.Time{}); e != nil {
		return nil, e
	}
	ok = true
	return &previewClientConn{c, reader, stop}, nil
}

type previewHeaderReader struct {
	io.Reader
	remaining int
	unlimited bool
}

func (r *previewHeaderReader) Read(b []byte) (int, error) {
	if !r.unlimited {
		if r.remaining <= 0 {
			return 0, guestpreview.ErrInvalid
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

// Only fixed classifications reach logs; wrapped errors may contain private data.
func previewErrorClass(err error) string {
	if err == nil {
		return "identity_mismatch"
	}
	for _, entry := range []struct {
		err   error
		label string
	}{
		{context.Canceled, "canceled"}, {context.DeadlineExceeded, "deadline"},
		{hostruntime.ErrInvalid, "invalid"}, {hostruntime.ErrBusy, "busy"},
		{hostruntime.ErrRecoveryRequired, "recovery_required"},
		{hostruntime.ErrGenerationConflict, "generation_conflict"},
		{hostruntime.ErrProfileConflict, "profile_conflict"},
		{hostruntime.ErrFenced, "fenced"}, {hostruntime.ErrNotFound, "not_found"},
	} {
		if errors.Is(err, entry.err) {
			return entry.label
		}
	}
	return "unavailable"
}
