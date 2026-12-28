//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodeclient/cleanupwire"
)

func (id *processIdentity) enroll(t *testing.T, db *sql.DB, ctx context.Context, node string) *x509.Certificate {
	t.Helper()
	*id = enrollProcessIdentity(t, db, ctx, node)
	clear(id.caKey)
	id.caKey = nil
	return id.pair.Leaf
}

// Only this test registers the three paths. Both clients have valid TLS
// chains and active database identities, but only one owns the suspension.
func testCleanupInspectionTLS(t *testing.T, ctx context.Context, db *sql.DB, s *Store, owner, other processIdentity, target hostruntime.CleanupDamageTarget, loseGrant bool, checkHold func(), checkReport func(string, string)) {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(owner.ca) || !roots.AppendCertsFromPEM(other.ca) {
		t.Fatal("client roots")
	}
	dropPath := "/report"
	if loseGrant {
		dropPath = "/grant"
	}
	var dropped atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		leaf := r.TLS.PeerCertificates[0]
		limit := cleanupRequestLimit
		if r.URL.Path == "/report" {
			limit = cleanupReportLimit
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(limit)))
		if err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		var reply []byte
		switch r.URL.Path {
		case "/progress":
			reply, err = s.cleanupProgressReply(r.Context(), leaf, raw)
		case "/grant":
			reply, err = s.cleanupInspectionReply(r.Context(), leaf, raw)
		case "/report":
			err = s.acceptCleanupReport(r.Context(), leaf, raw)
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// Abort only the first successful response, after the store commits.
		if err == nil && r.URL.Path == dropPath && dropped.CompareAndSwap(false, true) {
			panic(http.ErrAbortHandler)
		}
		switch {
		case errors.Is(err, ErrUnauthorized):
			w.WriteHeader(http.StatusForbidden)
		case errors.Is(err, ErrConflict):
			w.WriteHeader(http.StatusConflict)
		case errors.Is(err, ErrInvalid):
			w.WriteHeader(http.StatusBadRequest)
		case err != nil:
			t.Errorf("inspection: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
		case reply == nil:
			w.WriteHeader(http.StatusNoContent)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Write(reply)
		}
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	client := func(id processIdentity) *http.Client {
		tr := server.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.Certificates = []tls.Certificate{id.pair}
		tr.TLSClientConfig.MinVersion = tls.VersionTLS13
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 5 * time.Second}
	}
	assigned, foreign := client(owner), client(other)
	wire, err := cleanupwire.New(server.URL, assigned.Transport.(*http.Transport).TLSClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer wire.CloseIdleConnections()
	post := func(call context.Context, c *http.Client, path string, raw []byte) (*http.Response, error) {
		r, err := http.NewRequestWithContext(call, http.MethodPost, server.URL+path, bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		r.Header.Set("Content-Type", "application/json")
		return c.Do(r)
	}
	expect := func(c *http.Client, path string, raw []byte, status int) net.Conn {
		t.Helper()
		var conn net.Conn
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { conn = info.Conn }}
		resp, err := post(httptrace.WithClientTrace(ctx, trace), c, path, raw)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1))
		if err != nil || len(body) != 0 || resp.StatusCode != status {
			t.Fatalf("%s expected empty %d, got %d (%v)", path, status, resp.StatusCode, err)
		}
		return conn
	}
	encode := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	req := cleanupInspectionRequest{target.Suspended.Manifest.CheckpointID, target.Cleanup.SHA256(), strings.Repeat("cd", 16), ""}
	raw := encode(req)
	lookup := cleanupLookup{req.CheckpointID, req.CommandSHA256, req.Challenge}
	query := encode(lookup)
	expect(assigned, "/progress", query, http.StatusConflict)
	expect(assigned, "/progress", append(query, ' '), http.StatusBadRequest)
	checkProgress := func(state string) {
		t.Helper()
		expect(foreign, "/progress", query, http.StatusForbidden)
		wrong := lookup
		wrong.FirstChallenge = strings.Repeat("ab", 16)
		expect(assigned, "/progress", encode(wrong), http.StatusConflict)
		latest, got, due, err := hostruntime.ReceiveCleanupProgressFixture(ctx, target, lookup.FirstChallenge, func(call context.Context, body []byte) (io.ReadCloser, error) {
			return wire.Post(call, "/progress", body)
		})
		if err != nil || latest != lookup.FirstChallenge || got != state || due {
			t.Fatal("unexpected progress", got, due, err)
		}
	}
	expect(foreign, "/grant", raw, http.StatusForbidden)
	expect(assigned, "/grant", append([]byte(`{"challenge":"bad",`), raw[1:]...), http.StatusBadRequest)
	expect(assigned, "/grant", bytes.Repeat([]byte(" "), cleanupRequestLimit+1), http.StatusRequestEntityTooLarge)
	q, err := hostruntime.ReceiveCleanupInspectionFixture(ctx, target, s.signer.PublicKey(), req.Challenge, req.Challenge, "", func(call context.Context, challenge string) (io.ReadCloser, error) {
		body, err := hostruntime.CleanupGrantRequestFixture(target, challenge, challenge, "")
		if err != nil || !bytes.Equal(body, raw) {
			t.Fatal("grant request mismatch", err)
		}
		return wire.Post(call, "/grant", body)
	})
	if loseGrant {
		if err == nil || !dropped.Load() || q.Challenge != "" || q.SHA256() != "" {
			t.Fatal("lost grant returned an inspection", err)
		}
		checkHold()
		checkReport("pending", "")
		checkProgress("pending")
		expect(assigned, "/grant", raw, http.StatusConflict)
		req.Challenge = strings.Repeat("ef", 16)
		expect(assigned, "/grant", encode(req), http.StatusConflict)
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	expect(assigned, "/grant", raw, http.StatusConflict)
	d := damageDiagnosisKind(t, target.Suspended.Manifest, checkpoint.DamageTriggerCleanup, q.IssuedAt, "journal")
	report := cleanupInspectionReport{req, q.SHA256(), q.IssuedAt, q.ExpiresAt, encode(d)}
	raw, err = hostruntime.CleanupReportMessageFixture(q, d)
	if err != nil || !bytes.Equal(raw, encode(report)) {
		t.Fatal("report encoding", err)
	}
	expect(foreign, "/report", raw, http.StatusForbidden)
	wrong := report
	wrong.InspectionSHA256 = strings.Repeat("a", 64)
	expect(assigned, "/report", encode(wrong), http.StatusConflict)
	expect(assigned, "/report", bytes.Replace(raw, []byte(`"diagnosis":{`), []byte(`"diagnosis":{"extra":0,`), 1), http.StatusBadRequest)
	resp, err := wire.Post(ctx, "/report", raw)
	if resp != nil || err == nil || !dropped.Load() {
		t.Fatal("expected a lost recording acknowledgement", err)
	}
	checkReport("journal_hold", d.Class)
	checkProgress("journal_hold")
	if _, err = wire.Post(ctx, "/report", raw); err != nil {
		t.Fatal("exact report retry", err)
	}
	changed := d
	changed.ObservedAt = changed.ObservedAt.Add(time.Microsecond)
	report.Diagnosis = encode(changed)
	expect(assigned, "/report", encode(report), http.StatusConflict)
	checkHold()
	// Reuse the authenticated TLS connection across credential retirement.
	// The store must recheck enrollment even on an exact retry.
	before := expect(assigned, "/report", raw, http.StatusNoContent)
	if _, err := db.ExecContext(ctx, "UPDATE node_certificates SET status='retired',overlap_until=NULL WHERE node_id=$1", target.Cleanup.NodeID); err != nil {
		t.Fatal(err)
	}
	expect(assigned, "/progress", query, http.StatusForbidden)
	after := expect(assigned, "/report", raw, http.StatusForbidden)
	if before == nil || before != after {
		t.Fatal("did not reuse the authenticated connection")
	}
	expect(assigned, "/grant", encode(req), http.StatusForbidden)
	checkReport("journal_hold", d.Class)
}
