package localhelper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestdesktop"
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

const desktopPrefix = "/v1/linux-runtime/desktop/"
const desktopUpgrade = "agents-cloud-desktop-v1"

type desktopRequest struct {
	Discovery *guestdesktop.Discovery `json:"discovery,omitempty"`
	Open      *guestdesktop.Open      `json:"open,omitempty"`
	Renew     *guestdesktop.Renew     `json:"renew,omitempty"`
	Grant     executiongrant.Grant    `json:"grant"`
}
type desktopExecutor interface {
	DesktopDiscover(context.Context, guestdesktop.Discovery, executiongrant.Grant, string) (guestdesktop.DiscoveryResult, error)
	DesktopOpen(context.Context, guestdesktop.Open, executiongrant.Grant, string) (net.Conn, error)
	DesktopRenew(context.Context, guestdesktop.Renew, executiongrant.Grant, string) error
}

func (h *runtimeHandler) serveDesktop(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "invalid desktop request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, guestdesktop.MaxEnvelopeBytes)
	var in desktopRequest
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "invalid desktop request", 400)
		return
	}
	count := 0
	for _, present := range []bool{in.Discovery != nil, in.Open != nil, in.Renew != nil} {
		if present {
			count++
		}
	}
	if count != 1 {
		http.Error(w, "invalid desktop request", 400)
		return
	}
	var node, generation, hash string
	var verify func() error
	switch r.URL.Path {
	case desktopPrefix + "discover":
		if in.Discovery != nil {
			q := *in.Discovery
			node, generation = q.NodeID, q.NodeGenerationSHA256
			hash, _ = q.SHA256()
			verify = func() error {
				return executiongrant.VerifyDesktopDiscovery(h.trust.verifierFor(in.Grant), in.Grant, q, time.Now().UTC())
			}
		}
	case desktopPrefix + "open":
		if in.Open != nil {
			q := *in.Open
			node, generation = q.Identity.NodeID, q.Identity.NodeGenerationSHA256
			hash, _ = q.SHA256()
			verify = func() error {
				return executiongrant.VerifyDesktopOpen(h.trust.verifierFor(in.Grant), in.Grant, q, time.Now().UTC())
			}
		}
	case desktopPrefix + "renew":
		if in.Renew != nil {
			q := *in.Renew
			node, generation = q.Identity.NodeID, q.Identity.NodeGenerationSHA256
			hash, _ = q.SHA256()
			verify = func() error {
				return executiongrant.VerifyDesktopRenew(h.trust.verifierFor(in.Grant), in.Grant, q, time.Now().UTC())
			}
		}
	}
	if verify == nil || hash == "" || node != h.trust.NodeID || verify() != nil {
		log.Print("desktop_helper stage=authority class=refused")
		http.Error(w, "invalid desktop authority", 403)
		return
	}
	executor, ok := h.manager.(desktopExecutor)
	if !ok || h.generation == nil {
		log.Print("desktop_helper stage=executor class=unavailable")
		http.Error(w, "desktop unavailable", 409)
		return
	}
	observed, e := h.generation(r.Context())
	if e != nil || !observed.Valid() || observed.SHA256 != generation {
		log.Printf("desktop_helper stage=generation class=%s", desktopErrorClass(e))
		http.Error(w, "desktop generation changed", 409)
		return
	}
	if verify() != nil {
		log.Print("desktop_helper stage=authority_after_generation class=refused")
		http.Error(w, "desktop authority expired", 403)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	if in.Discovery != nil {
		result, e := executor.DesktopDiscover(ctx, *in.Discovery, in.Grant, h.trust.verifierFor(in.Grant))
		if e != nil || !result.ValidFor(*in.Discovery) {
			http.Error(w, "desktop discovery unavailable", 409)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(result)
		return
	}
	if in.Renew != nil {
		if executor.DesktopRenew(ctx, *in.Renew, in.Grant, h.trust.verifierFor(in.Grant)) != nil {
			http.Error(w, "desktop renewal unavailable", 409)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"version": 1, "request_sha256": hash})
		return
	}
	if r.Header.Get("Upgrade") != desktopUpgrade || !strings.EqualFold(r.Header.Get("Connection"), "upgrade") {
		http.Error(w, "desktop upgrade required", 400)
		return
	}
	transport, e := executor.DesktopOpen(ctx, *in.Open, in.Grant, h.trust.verifierFor(in.Grant))
	if e != nil {
		log.Printf("desktop_helper stage=open class=%s", desktopErrorClass(e))
		http.Error(w, "desktop open unavailable", 409)
		return
	}
	defer transport.Close()
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "desktop upgrade unavailable", 500)
		return
	}
	client, rw, e := hijacker.Hijack()
	if e != nil {
		return
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, e = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + desktopUpgrade + "\r\nX-Desktop-Request-SHA256: " + hash + "\r\n\r\n"); e != nil {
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
	go func() { desktopCopy(transport, rw); done <- struct{}{} }()
	go func() { desktopCopy(client, transport); done <- struct{}{} }()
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
func desktopCopy(dst io.Writer, src io.Reader) {
	var b [32 << 10]byte
	io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, b[:])
}
func DesktopDiscover(ctx context.Context, socket string, q guestdesktop.Discovery, g executiongrant.Grant) (guestdesktop.DiscoveryResult, error) {
	var out guestdesktop.DiscoveryResult
	b, _ := json.Marshal(desktopRequest{Discovery: &q, Grant: g})
	e := helperRequest(ctx, socket, 0, 35*time.Second, "POST", desktopPrefix+"discover", bytes.NewReader(b), &out)
	if e == nil && !out.ValidFor(q) {
		e = errors.New("invalid desktop discovery")
	}
	return out, e
}
func DesktopRenew(ctx context.Context, socket string, q guestdesktop.Renew, g executiongrant.Grant) error {
	var out struct {
		Version int    `json:"version"`
		SHA     string `json:"request_sha256"`
	}
	b, _ := json.Marshal(desktopRequest{Renew: &q, Grant: g})
	if e := helperRequest(ctx, socket, 0, 35*time.Second, "POST", desktopPrefix+"renew", bytes.NewReader(b), &out); e != nil {
		return e
	}
	hash, e := q.SHA256()
	if e != nil || out.Version != 1 || out.SHA != hash {
		return errors.New("invalid desktop renewal")
	}
	return nil
}

type desktopClientConn struct {
	net.Conn
	r    *bufio.Reader
	stop func() bool
}

func (c *desktopClientConn) Close() error {
	if c.stop != nil {
		c.stop()
	}
	return c.Conn.Close()
}
func (c *desktopClientConn) Read(b []byte) (int, error) { return c.r.Read(b) }
func DesktopOpen(ctx context.Context, socket string, q guestdesktop.Open, g executiongrant.Grant) (net.Conn, error) {
	hash, e := q.SHA256()
	if e != nil {
		return nil, e
	}
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return nil, guestdesktop.ErrInvalid
	}
	parent, e := os.Lstat(filepath.Dir(socket))
	if e != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 || parent.Mode().Perm()&0022 != 0 {
		return nil, guestdesktop.ErrInvalid
	}
	info, e := os.Lstat(socket)
	if e != nil || info.Mode()&os.ModeSocket == 0 {
		return nil, guestdesktop.ErrInvalid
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
	b, _ := json.Marshal(desktopRequest{Open: &q, Grant: g})
	req, _ := http.NewRequest("POST", "http://helper.invalid"+desktopPrefix+"open", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", desktopUpgrade)
	if e = req.Write(c); e != nil {
		return nil, e
	}
	limited := &desktopHeaderReader{Reader: c, remaining: 16 << 10}
	reader := bufio.NewReaderSize(limited, 4096)
	response, e := http.ReadResponse(reader, req)
	if e != nil {
		return nil, e
	}
	limited.unlimited = true
	if response.StatusCode != 101 || response.Header.Get("Upgrade") != desktopUpgrade || response.Header.Get("X-Desktop-Request-SHA256") != hash {
		return nil, errors.New("desktop upgrade refused")
	}
	if e = c.SetDeadline(time.Time{}); e != nil {
		return nil, e
	}
	ok = true
	return &desktopClientConn{c, reader, stop}, nil
}

type desktopHeaderReader struct {
	io.Reader
	remaining int
	unlimited bool
}

func (r *desktopHeaderReader) Read(b []byte) (int, error) {
	if !r.unlimited {
		if r.remaining <= 0 {
			return 0, guestdesktop.ErrInvalid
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
func desktopErrorClass(err error) string {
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
