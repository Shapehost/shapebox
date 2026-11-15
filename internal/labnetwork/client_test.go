package labnetwork

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func clientTestConfig(t *testing.T) ClientConfig {
	t.Helper()
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	credential := filepath.Join(dir, "credential")
	if e = os.WriteFile(credential, []byte(strings.Repeat("12", 32)+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	return ClientConfig{CredentialFile: credential, RunID: strings.Repeat("a", 32), RootLedger: filepath.Join(dir, "root.jsonl"), DataLedger: filepath.Join(dir, "data.jsonl"), PayloadBytes: 1024, MaxRequests: 2, Interval: 10 * time.Millisecond, RequestTimeout: time.Second, RetryWindow: time.Second, MaxDuration: 5 * time.Second, LocalContractOnly: true}
}
func clientTestWitness(t *testing.T, c ClientConfig) *Server {
	t.Helper()
	dir := filepath.Join(filepath.Dir(c.CredentialFile), "server")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	s, e := NewServer(Config{StateDirectory: dir, CredentialFile: c.CredentialFile, RunID: c.RunID, PayloadBytes: c.PayloadBytes, MaxSequence: c.MaxRequests, MaxConcurrency: 1})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestClientDroppedReplyReplaysExactBodyAndFsyncsBothLedgers(t *testing.T) {
	c := clientTestConfig(t)
	witness := clientTestWitness(t, c)
	var calls atomic.Int64
	var first []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, e := io.ReadAll(r.Body)
		if e != nil {
			t.Error(e)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		n := calls.Add(1)
		if strings.Contains(r.Header.Get("Authorization"), strings.Repeat("12", 32)) {
			t.Error("credential sent over transport")
		}
		if n == 1 {
			first = append([]byte(nil), body...)
			record := httptest.NewRecorder()
			witness.ServeHTTP(record, r)
			if record.Code != 200 {
				t.Errorf("witness commit=%d", record.Code)
			}
			conn, _, e := w.(http.Hijacker).Hijack()
			if e != nil {
				t.Error(e)
				return
			}
			conn.Close()
			return
		}
		if n == 2 && !bytes.Equal(first, body) {
			t.Error("uncertain exchange was not replayed exactly")
		}
		witness.ServeHTTP(w, r)
	}))
	defer server.Close()
	c.Endpoint = server.URL
	var observations []uint64
	c.OnProgress = func(p ClientProgress) error { observations = append(observations, p.Sequence); return nil }
	p, e := RunClient(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	if !p.Completed || p.Sequence != 2 || p.Retries != 1 || p.Attempts != 3 || calls.Load() != 3 || p.VerifiedRequestPayloadBytes != 2048 || p.VerifiedResponsePayloadBytes != 2048 || p.DifferentFilesystems || !p.LocalContractOnly || p.ConnectionsOpened < 2 {
		t.Fatalf("incorrect evidence %#v", p)
	}
	root, e := os.ReadFile(c.RootLedger)
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(c.DataLedger)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(root, data) || bytes.Count(root, []byte{'\n'}) != 2 || uint64(len(root)) != p.AcknowledgedBytesPerLedger || bytes.Contains(root, []byte(`"response":`)) {
		t.Fatal("dual compact acknowledgment ledger differs")
	}
	if len(observations) != 4 || observations[0] != 0 || observations[1] != 1 || observations[2] != 2 || observations[3] != 2 {
		t.Fatal("progress order", observations)
	}
	before := calls.Load()
	if _, e = RunClient(context.Background(), c); !errors.Is(e, ErrClientIdentity) || calls.Load() != before {
		t.Fatal("existing ledger allowed process restart", e)
	}
}

func TestClientRejectsForgedCorruptWrongSequenceAndOversizedResponses(t *testing.T) {
	for _, kind := range []string{"mac", "payload", "sequence", "oversized", "unauthorized", "redirect"} {
		t.Run(kind, func(t *testing.T) {
			c := clientTestConfig(t)
			c.MaxRequests = 1
			witness := clientTestWitness(t, c)
			secret, _ := readClientCredential(c.CredentialFile)
			var calls atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if kind == "unauthorized" {
					w.WriteHeader(401)
					return
				}
				if kind == "redirect" {
					w.Header().Set("Location", "http://127.0.0.1:1/leak")
					w.WriteHeader(307)
					return
				}
				if kind == "oversized" {
					w.Write(bytes.Repeat([]byte{'x'}, MaxPayloadBytes*2+4097))
					return
				}
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				var q ExchangeRequest
				json.Unmarshal(body, &q)
				recorder := httptest.NewRecorder()
				witness.ServeHTTP(recorder, r)
				var response ExchangeResponse
				json.Unmarshal(recorder.Body.Bytes(), &response)
				switch kind {
				case "mac":
					response.MAC = strings.Repeat("0", 64)
				case "payload":
					response.Response[0] ^= 1
					sum := sha256.Sum256(response.Response)
					response.ResponseSHA256 = hex.EncodeToString(sum[:])
					response.MAC, _ = responseMAC(q, response, secret)
				case "sequence":
					response.Sequence++
					response.MAC, _ = responseMAC(q, response, secret)
				}
				json.NewEncoder(w).Encode(response)
			}))
			defer server.Close()
			c.Endpoint = server.URL
			p, e := RunClient(context.Background(), c)
			if !errors.Is(e, ErrClientProtocol) || p.Sequence != 0 || p.Completed || calls.Load() != 1 {
				t.Fatal("bad response credited or retried", p.Sequence, e, calls.Load())
			}
			root, _ := os.ReadFile(c.RootLedger)
			data, _ := os.ReadFile(c.DataLedger)
			if len(root)+len(data) != 0 {
				t.Fatal("unverified response reached ledger")
			}
		})
	}
}

type clientMemoryLedger struct {
	bytes.Buffer
	syncs  int
	fail   bool
	closed bool
}

func (l *clientMemoryLedger) Sync() error {
	l.syncs++
	if l.fail {
		return errors.New("injected disk failure")
	}
	return nil
}
func (l *clientMemoryLedger) Close() error { l.closed = true; return nil }
func TestClientPartialSecondLedgerFailureNeverAdvancesOrRetries(t *testing.T) {
	c := clientTestConfig(t)
	witness := clientTestWitness(t, c)
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); witness.ServeHTTP(w, r) }))
	defer server.Close()
	c.Endpoint = server.URL
	root, data := &clientMemoryLedger{}, &clientMemoryLedger{fail: true}
	deps := defaultClientDeps()
	deps.openLedger = func(path string) (syncLedger, uint64, error) {
		if path == c.RootLedger {
			return root, 1, nil
		}
		return data, 2, nil
	}
	p, e := runClient(context.Background(), c, deps)
	if !errors.Is(e, ErrClientLedger) || p.Sequence != 0 || p.Completed || p.VerifiedRequestPayloadBytes != 0 || calls.Load() != 1 || root.syncs != 1 || data.syncs != 1 || !bytes.Equal(root.Bytes(), data.Bytes()) || !root.closed || !data.closed {
		t.Fatal("partial fsync was credited or retried", p.Sequence, e, calls.Load())
	}
}

func TestClientEndpointPublicPinningAndLocalScope(t *testing.T) {
	resolve := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	for _, raw := range []string{"http://witness.example", "https://witness.example:443"} {
		u, p, e := clientEndpoint(context.Background(), raw, false, resolve)
		if e != nil || p.String() != "8.8.8.8" || u.Path != ExchangePath {
			t.Fatal(raw, p, e)
		}
	}
	for _, raw := range []string{"http://127.0.0.1", "http://10.0.0.1", "http://100.64.0.1", "http://192.0.2.1", "http://198.18.0.1", "http://224.0.0.1", "http://[::1]", "https://witness.example:444", "http://witness.example:443", "https://u:p@witness.example", "https://witness.example/path", "https://witness.example?x=y", "https://witness.example#fragment"} {
		if _, _, e := clientEndpoint(context.Background(), raw, false, resolve); e == nil {
			t.Fatal("unsafe public origin", raw)
		}
	}
	mixed := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("127.0.0.1")}, nil
	}
	if _, _, e := clientEndpoint(context.Background(), "http://witness.example", false, mixed); e == nil {
		t.Fatal("mixed DNS answer accepted")
	}
	if _, _, e := clientEndpoint(context.Background(), "http://8.8.8.8:8181", true, resolve); e == nil {
		t.Fatal("local contract allowed public target")
	}
}

func TestClientResolvesOnceIgnoresProxyAndUsesPinnedAddress(t *testing.T) {
	c := clientTestConfig(t)
	c.MaxRequests = 1
	witness := clientTestWitness(t, c)
	server := httptest.NewServer(witness)
	defer server.Close()
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	c.Endpoint = "http://witness.invalid:" + port
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")
	calls := 0
	deps := defaultClientDeps()
	deps.resolve = func(context.Context, string) ([]netip.Addr, error) {
		calls++
		if calls != 1 {
			t.Fatal("endpoint resolved after pin")
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	p, e := runClient(context.Background(), c, deps)
	if e != nil || !p.Completed || p.PinnedIPv4 != "127.0.0.1" || calls != 1 {
		t.Fatal("pin ignored", p, e)
	}
}

func TestClientTLSVerificationWithExplicitCA(t *testing.T) {
	c := clientTestConfig(t)
	c.MaxRequests = 1
	witness := clientTestWitness(t, c)
	server := httptest.NewTLSServer(witness)
	defer server.Close()
	c.Endpoint = server.URL
	c.CAFile = filepath.Join(filepath.Dir(c.CredentialFile), "ca.pem")
	if e := os.WriteFile(c.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0644); e != nil {
		t.Fatal(e)
	}
	p, e := RunClient(context.Background(), c)
	if e != nil || !p.Completed || !p.TLS {
		t.Fatal("trusted TLS failed", e)
	}
	c.RootLedger += "-untrusted"
	c.DataLedger += "-untrusted"
	c.CAFile = ""
	p, e = RunClient(context.Background(), c)
	if !errors.Is(e, ErrClientRetry) || p.Sequence != 0 || p.Completed {
		t.Fatal("untrusted TLS accepted", e)
	}
}

func TestClientCredentialAndCAInputsAreBoundedPrivateRegularFiles(t *testing.T) {
	c := clientTestConfig(t)
	if e := os.Chmod(c.CredentialFile, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := readClientCredential(c.CredentialFile); e == nil {
		t.Fatal("public credential accepted")
	}
	if e := os.Chmod(c.CredentialFile, 0600); e != nil {
		t.Fatal(e)
	}
	symlink := c.CredentialFile + "-link"
	if e := os.Symlink(c.CredentialFile, symlink); e != nil {
		t.Fatal(e)
	}
	if _, e := readClientCredential(symlink); e == nil {
		t.Fatal("credential symlink accepted")
	}
	oversized := filepath.Join(filepath.Dir(c.CredentialFile), "large-ca")
	f, e := os.Create(oversized)
	if e != nil {
		t.Fatal(e)
	}
	f.Truncate((1 << 20) + 1)
	f.Close()
	if _, e = readClientCA(oversized); e == nil {
		t.Fatal("oversized CA accepted")
	}
	if _, e = readClientCA(filepath.Dir(c.CredentialFile)); e == nil {
		t.Fatal("CA directory accepted")
	}
}
