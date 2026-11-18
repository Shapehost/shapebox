//go:build integration

package httpapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// whitespaceBody is an endless stream of JSON whitespace. Without a byte bound a
// JSON decoder would read it forever; with one, it fails after the bound.
type whitespaceBody struct {
	read  atomic.Int64
	limit int64
}

func (b *whitespaceBody) Read(p []byte) (int, error) {
	if b.read.Load() >= b.limit {
		return 0, io.EOF
	}
	for i := range p {
		p[i] = ' '
	}
	if remaining := b.limit - b.read.Load(); int64(len(p)) > remaining {
		p = p[:remaining]
	}
	b.read.Add(int64(len(p)))
	return len(p), nil
}
func (b *whitespaceBody) Close() error { return nil }

// largestHandlerBodyBound is the largest MaxBytesReader limit on the control
// plane (checkpoint transition decoding); TestEveryRequestBodyReadIsBounded
// lists every bounded reader.
const largestHandlerBodyBound = 1 << 20

// bodyBoundFor returns the MaxBytesReader limit a route is allowed to consume.
// Reboot-retirement routes deliberately accept up to rebootBodyLimit (8 MiB)
// so a registration near hostruntime.MaxRebootContractBytes can be decoded;
// every other handler stays within largestHandlerBodyBound.
func bodyBoundFor(path string) int64 {
	p := strings.Split(strings.TrimPrefix(path, "/v1/projects/"), "/")
	if path == "/v1/recovery/roots" || isNodeRebootRoute(path) ||
		(strings.HasPrefix(path, "/v1/projects/") && len(p) == 4 && p[1] == "machines" && p[3] == "reboot-retire") {
		return rebootBodyLimit
	}
	return largestHandlerBodyBound
}

// M7-03 request-body exhaustion at runtime: every browser mutation (as the
// authorized owner with a valid CSRF token) and every node POST route (with a
// verified node certificate) is sent a 64 MiB body. No handler may consume more
// than its bound plus decoder buffering, a handler that reads the body must
// refuse it, and the database must be unchanged.
func TestOversizedBodiesNeverReadPastBound(t *testing.T) {
	f := newAuthzFixture(t)
	const offered = 64 << 20
	slack := int64(64 << 10) // json.Decoder/bufio read-ahead
	// send reports the status, the bytes the handler consumed and whether any
	// table changed. A refusal of an oversized body must not change any table;
	// routes that never read their body (a DELETE) are ordinary authorized
	// requests and are excluded by read == 0.
	send := func(t *testing.T, q authzRequest) (status int, read int64, changed bool) {
		t.Helper()
		before := f.digest(t)
		defer func() {
			after := f.digest(t)
			for table, sum := range before {
				changed = changed || (after[table] != sum && table != "auth_sessions")
			}
		}()
		body := &whitespaceBody{limit: offered}
		r := httptest.NewRequest(q.method, authzOrigin+q.path, nil)
		r.Body = body
		r.ContentLength = -1
		if q.clientCert != nil {
			r.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{q.clientCert}, VerifiedChains: [][]*x509.Certificate{{q.clientCert}}}
		}
		ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
		defer cancel()
		r = r.WithContext(ctx)
		if q.session != "" {
			r.AddCookie(&http.Cookie{Name: authzCookie, Value: q.session})
		}
		if q.origin != "" {
			r.Header.Set("Origin", q.origin)
		}
		if q.csrf != "" {
			r.Header.Set("X-CSRF-Token", q.csrf)
		}
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.h.ServeHTTP(w, r)
		return w.Code, body.read.Load(), false
	}
	readers := 0
	check := func(t *testing.T, name, path string, status int, read int64, changed bool) {
		t.Helper()
		if read > 0 && changed {
			t.Errorf("%s refused an oversized body but changed the database", name)
		}
		if read == 0 && status < 300 {
			t.Logf("%s ignores its body and answered %d", name, status)
		}
		if read > bodyBoundFor(path)+slack {
			t.Errorf("%s consumed %d bytes of an oversized body", name, read)
		}
		if read > 0 {
			readers++
			if status != 400 && status != 413 {
				t.Errorf("%s read an oversized body and answered %d", name, status)
			}
		}
		if status >= 200 && status < 300 && read > 0 {
			t.Errorf("%s accepted an oversized body", name)
		}
	}
	t.Run("browser-mutations", func(t *testing.T) {
		for _, route := range authzRoutes {
			if !route.mutation() || route.Socket != "" || route.NoOwnerProbe {
				continue
			}
			session := f.owner.token
			if route.Class == authzAdmin || route.AdminMember {
				session = f.admin.token
			}
			q := f.request(route, f.real(route, authzHex(t)), session)
			if route.Class == authzPublic {
				q.session, q.csrf = "", ""
			}
			status, read, changed := send(t, q)
			check(t, route.name(), q.path, status, read, changed)
		}
	})
	t.Run("node-routes", func(t *testing.T) {
		for _, path := range authzNodePaths(t) {
			if _, socket := authzNodeSockets[path]; socket {
				continue
			}
			status, read, changed := send(t, authzRequest{method: "POST", path: path, clientCert: f.nodeCert})
			check(t, "POST "+path, path, status, read, changed)
		}
	})
	if readers < 50 {
		t.Fatalf("only %d routes read the body; the fixture no longer reaches handlers", readers)
	}
	t.Logf("%d routes read and refused a 64 MiB body within their bound", readers)
}
