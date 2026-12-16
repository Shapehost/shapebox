package snapshotstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

func credentials() aws.CredentialsProvider {
	return aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: "test-access", SecretAccessKey: "test-secret", Source: "test-only"}, nil
	})
}
func config(endpoint string) Config {
	return Config{Bucket: "snapshot-test", Prefix: "lab/snapshots", Region: "us-east-1", Endpoint: endpoint, AllowLoopbackHTTP: true}
}
func hash(raw []byte) string { s := sha256.Sum256(raw); return hex.EncodeToString(s[:]) }
func key(raw []byte) string  { return "projects/project-a/chunks/raw/" + hash(raw) }
func errorXML(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, "<Error><Code>%s</Code><Message>fixture</Message></Error>", code)
}

type fixture struct {
	mu         sync.Mutex
	objects    map[string][]byte
	puts, gets int
	badHeaders []string
}

func (f *fixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=test-access/") {
		f.badHeaders = append(f.badHeaders, "signature")
	}
	if !strings.HasPrefix(r.URL.Path, "/snapshot-test/lab/snapshots/projects/") {
		f.badHeaders = append(f.badHeaders, "namespace")
	}
	switch r.Method {
	case "PUT":
		f.puts++
		raw, e := io.ReadAll(io.LimitReader(r.Body, snapshotexport.MaxJSONBytes+1))
		if e != nil {
			errorXML(w, 500, "InternalError")
			return
		}
		sum := sha256.Sum256(raw)
		if r.ContentLength != int64(len(raw)) {
			f.badHeaders = append(f.badHeaders, "content-length")
		}
		if r.Header.Get("X-Amz-Checksum-Sha256") != base64.StdEncoding.EncodeToString(sum[:]) {
			f.badHeaders = append(f.badHeaders, "checksum")
		}
		if r.Header.Get("If-None-Match") != "*" {
			f.badHeaders = append(f.badHeaders, "conditional")
		}
		if _, ok := f.objects[r.URL.Path]; ok {
			errorXML(w, 412, "PreconditionFailed")
			return
		}
		f.objects[r.URL.Path] = raw
		w.WriteHeader(200)
	case "GET":
		f.gets++
		raw, ok := f.objects[r.URL.Path]
		if !ok {
			errorXML(w, 404, "NoSuchKey")
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
		w.Write(raw)
	default:
		errorXML(w, 405, "MethodNotAllowed")
	}
}
func newFixture(t *testing.T) (*Store, *fixture) {
	t.Helper()
	f := &fixture{objects: map[string][]byte{}}
	server := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(server.Close)
	s, e := New(config(server.URL), credentials())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Close)
	return s, f
}
func TestSDKImmutablePutReadbackAndNotFound(t *testing.T) {
	s, f := newFixture(t)
	ctx := context.Background()
	raw := []byte("immutable-object")
	if e := s.PutIfAbsent(ctx, key(raw), bytes.NewReader(raw), int64(len(raw))); e != nil {
		t.Fatal(e)
	}
	if e := s.PutIfAbsent(ctx, key(raw), bytes.NewReader(raw), int64(len(raw))); !errors.Is(e, snapshotpublication.ErrConflict) {
		t.Fatal("conditional retry", e)
	}
	r, e := s.Open(ctx, key(raw))
	if e != nil {
		t.Fatal(e)
	}
	got, e := io.ReadAll(r)
	r.Close()
	if e != nil || !bytes.Equal(got, raw) {
		t.Fatal("readback", e, string(got))
	}
	if _, e = s.Open(ctx, key([]byte("missing"))); !errors.Is(e, snapshotpublication.ErrNotFound) {
		t.Fatal("missing", e)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.puts != 2 || len(f.objects) != 1 || len(f.badHeaders) != 0 {
		t.Fatal(f.puts, len(f.objects), f.badHeaders)
	}
}
func TestSDKManifestConflictNeverOverwrites(t *testing.T) {
	s, f := newFixture(t)
	k := "projects/project-a/publications/" + strings.Repeat("a", 32) + "/manifest-v1.json"
	first := []byte("first")
	second := []byte("second")
	if e := s.PutIfAbsent(context.Background(), k, bytes.NewReader(first), int64(len(first))); e != nil {
		t.Fatal(e)
	}
	if e := s.PutIfAbsent(context.Background(), k, bytes.NewReader(second), int64(len(second))); !errors.Is(e, snapshotpublication.ErrConflict) {
		t.Fatal(e)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, raw := range f.objects {
		if !bytes.Equal(raw, first) {
			t.Fatal("overwritten")
		}
	}
}
func TestSDKNoRedirectAndNoAutomaticRetry(t *testing.T) {
	var targetCalls, sourceCalls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { targetCalls.Add(1) }))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sourceCalls.Add(1)
		http.Redirect(w, r, target.URL+"/credentials", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	s, e := New(config(server.URL), credentials())
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	raw := []byte("x")
	if e = s.PutIfAbsent(context.Background(), key(raw), bytes.NewReader(raw), 1); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	if targetCalls.Load() != 0 || sourceCalls.Load() != 1 {
		t.Fatal("redirect or retry", targetCalls.Load(), sourceCalls.Load())
	}
}
func TestSDKServiceErrorSanitizedAndBounded(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); errorXML(w, 503, "SlowDown") }))
	defer server.Close()
	s, e := New(config(server.URL), credentials())
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if _, e = s.Open(context.Background(), key([]byte("x"))); e != ErrUnavailable {
		t.Fatal(e)
	}
	if calls.Load() != 1 {
		t.Fatal("SDK retried", calls.Load())
	}
}
func TestConfigRejectsUntrustedAddressing(t *testing.T) {
	cases := []func(*Config){func(c *Config) { c.Endpoint = "http://example.com" }, func(c *Config) { c.Endpoint = "http://localhost:1234" }, func(c *Config) { c.AllowLoopbackHTTP = false }, func(c *Config) { c.Endpoint = "https://user:secret@example.com" }, func(c *Config) { c.Endpoint = "https://example.com/?token=secret" }, func(c *Config) { c.Endpoint = "https://example.com/?" }, func(c *Config) { c.Endpoint = "https://example.com/#fragment" }, func(c *Config) { c.Endpoint = "https://example.com/path" }, func(c *Config) { c.Endpoint = "https://example.com/%2f" }, func(c *Config) { c.Bucket = "arn:aws:s3:bucket" }, func(c *Config) { c.Bucket = "127.0.0.1" }, func(c *Config) { c.Bucket = "bad..name" }, func(c *Config) { c.Bucket = "bucket--x-s3" }, func(c *Config) { c.Bucket = "bucket--ol-s3" }, func(c *Config) { c.Bucket = "bucket.mrap" }, func(c *Config) { c.Prefix = "../other" }, func(c *Config) { c.Prefix = "/root" }, func(c *Config) { c.Prefix = "a//b" }, func(c *Config) { c.Prefix = "" }, func(c *Config) { c.Region = "" }, func(c *Config) { c.RequestTimeout = time.Hour }}
	for i, change := range cases {
		c := config("http://127.0.0.1:1234")
		change(&c)
		if s, e := New(c, credentials()); e != ErrInvalid {
			if s != nil {
				s.Close()
			}
			t.Fatal(i, e)
		}
	}
	if _, e := New(config("http://127.0.0.1:1234"), nil); e != ErrInvalid {
		t.Fatal(e)
	}
	if _, e := New(config("http://127.0.0.1:1234"), &aws.AnonymousCredentials{}); e != ErrInvalid {
		t.Fatal(e)
	}
	c := config("https://s3.example.com")
	s, e := New(c, credentials())
	if e != nil {
		t.Fatal(e)
	}
	s.Close()
}
func TestInvalidRequestsNeverReachSDK(t *testing.T) {
	s, f := newFixture(t)
	ctx := context.Background()
	raw := []byte("x")
	for _, k := range []string{"../x", "projects/p/chunks/raw/" + strings.Repeat("A", 64), "projects/p/../p/chunks/raw/" + hash(raw), "projects/p/publications/other/manifest-v1.json", "https://elsewhere/x"} {
		if e := s.PutIfAbsent(ctx, k, bytes.NewReader(raw), 1); e != ErrInvalid {
			t.Fatal(k, e)
		}
		if _, e := s.Open(ctx, k); e != ErrInvalid {
			t.Fatal(k, e)
		}
	}
	for _, size := range []int64{0, 2, snapshotexport.ChunkBytes + 1} {
		if e := s.PutIfAbsent(ctx, key(raw), bytes.NewReader(raw), size); e != ErrInvalid {
			t.Fatal(size, e)
		}
	}
	if e := s.PutIfAbsent(ctx, key(raw), bytes.NewBuffer(raw), 1); e != ErrInvalid {
		t.Fatal("unseekable", e)
	}
	if e := s.PutIfAbsent(ctx, key([]byte("y")), bytes.NewReader(raw), 1); e != ErrInvalid {
		t.Fatal("wrong content key", e)
	}
	var body *bytes.Reader
	if e := s.PutIfAbsent(ctx, key(raw), body, 1); e != ErrInvalid {
		t.Fatal("nil body", e)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, e := s.Open(canceled, key(raw)); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gets != 0 || f.puts != 0 {
		t.Fatal("invalid input reached network")
	}
}

type fakeAPI struct {
	body  io.ReadCloser
	size  *int64
	calls int
}

func (f *fakeAPI) PutObject(context.Context, *s3.PutObjectInput, ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	f.calls++
	return &s3.PutObjectOutput{}, nil
}
func (f *fakeAPI) GetObject(context.Context, *s3.GetObjectInput, ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	f.calls++
	return &s3.GetObjectOutput{Body: f.body, ContentLength: f.size}, nil
}

type trackedBody struct {
	io.Reader
	closed bool
}

func (b *trackedBody) Close() error { b.closed = true; return nil }
func TestOpenBoundsLengthAndClosesFailures(t *testing.T) {
	for _, size := range []*int64{nil, aws.Int64(0), aws.Int64(snapshotexport.ChunkBytes + 1)} {
		b := &trackedBody{Reader: strings.NewReader("x")}
		s := &Store{api: &fakeAPI{body: b, size: size}}
		if _, e := s.Open(context.Background(), key([]byte("x"))); e != ErrUnavailable || !b.closed {
			t.Fatal("oversize not closed", e, b.closed)
		}
	}
	for _, test := range []struct {
		raw  string
		size int64
	}{{"short", 10}, {"overlong", 3}} {
		b := &trackedBody{Reader: strings.NewReader(test.raw)}
		s := &Store{api: &fakeAPI{body: b, size: aws.Int64(test.size)}}
		r, e := s.Open(context.Background(), key([]byte("x")))
		if e != nil {
			t.Fatal(e)
		}
		_, e = io.ReadAll(r)
		if e == nil || !b.closed {
			t.Fatal("bad body accepted", e, b.closed)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &trackedBody{Reader: strings.NewReader("x")}
	s := &Store{api: &fakeAPI{body: b, size: aws.Int64(1)}}
	r, e := s.Open(ctx, key([]byte("x")))
	if e != nil {
		t.Fatal(e)
	}
	cancel()
	if _, e = r.Read(make([]byte, 1)); !errors.Is(e, context.Canceled) || !b.closed {
		t.Fatal("canceled body", e, b.closed)
	}
}

func TestSDKRequestDeadline(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer server.Close()
	c := config(server.URL)
	c.RequestTimeout = 100 * time.Millisecond
	s, e := New(c, credentials())
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	started := time.Now()
	_, e = s.Open(context.Background(), key([]byte("x")))
	if !errors.Is(e, context.DeadlineExceeded) || time.Since(started) > 2*time.Second {
		t.Fatal("request not bounded", e, time.Since(started))
	}
}

type responseTransportFunc func(*http.Request) (*http.Response, error)

func (f responseTransportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type countedResponseBody struct {
	remaining int64
	read      int64
	closed    bool
	failure   error
}

func (b *countedResponseBody) Read(p []byte) (int, error) {
	if b.failure != nil {
		return 0, b.failure
	}
	if b.remaining == 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > b.remaining {
		n = int(b.remaining)
	}
	marker := []byte("private-server-error-content")
	for i := 0; i < n; i++ {
		p[i] = marker[i%len(marker)]
	}
	b.remaining -= int64(n)
	b.read += int64(n)
	return n, nil
}
func (b *countedResponseBody) Close() error { b.closed = true; return nil }

func TestSDKControlResponsesBoundedBeforeDeserialization(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		for _, status := range []int{404, 503, 200} {
			if method == http.MethodGet && status == 200 {
				continue
			}
			for _, length := range []int64{-1, maxControlResponseBytes + 100} {
				t.Run(fmt.Sprintf("%s-%d-length-%d", method, status, length), func(t *testing.T) {
					body := &countedResponseBody{remaining: maxControlResponseBytes + 100}
					calls := 0
					transport := boundedResponseTransport{next: responseTransportFunc(func(r *http.Request) (*http.Response, error) {
						calls++
						return &http.Response{StatusCode: status, Header: make(http.Header), ContentLength: length, Body: body, Request: r}, nil
					})}
					client := s3.New(s3.Options{Region: "us-east-1", Credentials: credentials(), BaseEndpoint: aws.String("https://snapshot.example.invalid"), UsePathStyle: true, HTTPClient: &http.Client{Transport: transport}, RetryMaxAttempts: 1, RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired, ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired})
					store := &Store{api: client, bucket: "snapshot-test", prefix: "lab/"}
					var err error
					if method == http.MethodGet {
						_, err = store.Open(context.Background(), key([]byte("x")))
					} else {
						err = store.PutIfAbsent(context.Background(), key([]byte("x")), bytes.NewReader([]byte("x")), 1)
					}
					if err != ErrUnavailable || errors.Is(err, snapshotpublication.ErrNotFound) || strings.Contains(err.Error(), "private-server") {
						t.Fatal("unsafe SDK error", err)
					}
					if body.read != maxControlResponseBytes+1 || !body.closed || calls != 1 {
						t.Fatal("unbounded SDK control response", body.read, body.closed, calls)
					}
				})
			}
		}
	}
}
func TestControlResponseTransportPreservesStreamingGET(t *testing.T) {
	body := &countedResponseBody{remaining: snapshotexport.ChunkBytes}
	transport := boundedResponseTransport{next: responseTransportFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), ContentLength: snapshotexport.ChunkBytes, Body: body, Request: r}, nil
	})}
	request, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.invalid/object", nil)
	response, err := transport.RoundTrip(request)
	if err != nil || response.Body != body || body.read != 0 || body.closed {
		t.Fatal("GET payload buffered", err, body.read, body.closed)
	}
	response.Body.Close()
}

func TestObjectGETRejectsPartialStatusWithoutReadingBody(t *testing.T) {
	body := &countedResponseBody{remaining: snapshotexport.ChunkBytes}
	transport := boundedResponseTransport{next: responseTransportFunc(func(r *http.Request) (*http.Response, error) {
		// A malformed 206 without Content-Range is still a partial response.
		return &http.Response{StatusCode: http.StatusPartialContent, Body: body, Request: r}, nil
	})}
	request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.invalid/object", nil)
	response, err := transport.RoundTrip(request)
	if !errors.Is(err, ErrUnavailable) || response != nil || body.read != 0 || !body.closed {
		t.Fatal("partial GET was not closed immediately", err, body.read, body.closed)
	}
}

func TestControlResponseReadFailureClosesAndSanitizes(t *testing.T) {
	body := &countedResponseBody{failure: errors.New("private-server-error-content")}
	transport := boundedResponseTransport{next: responseTransportFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 404, Header: make(http.Header), Body: body, Request: r}, nil
	})}
	request, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.invalid/object", nil)
	response, err := transport.RoundTrip(request)
	if response != nil || err != ErrUnavailable || !body.closed {
		t.Fatal("unsanitized read failure", err, body.closed)
	}
}
func TestControlResponseBoundOverActualHTTP(t *testing.T) {
	for _, declared := range []bool{false, true} {
		t.Run(fmt.Sprint(declared), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if declared {
					w.Header().Set("Content-Length", fmt.Sprint(maxControlResponseBytes+100))
				}
				w.WriteHeader(http.StatusNotFound)
				if !declared {
					w.(http.Flusher).Flush()
				}
				_, _ = io.CopyN(w, strings.NewReader(strings.Repeat("x", int(maxControlResponseBytes+100))), maxControlResponseBytes+100)
			}))
			defer server.Close()
			store, err := New(config(server.URL), credentials())
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			if _, err = store.Open(context.Background(), key([]byte("missing"))); err != ErrUnavailable {
				t.Fatal("oversized HTTP404 misclassified", err)
			}
			if calls.Load() != 1 {
				t.Fatal("unexpected retry", calls.Load())
			}
		})
	}
}

func TestSDKOnlyNoSuchKeyConfirmsObjectAbsence(t *testing.T) {
	for _, code := range []string{"NoSuchKey", "NoSuchBucket", "NoSuchUpload", ""} {
		t.Run(code, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if code == "" {
					http.NotFound(w, r)
					return
				}
				errorXML(w, http.StatusNotFound, code)
			}))
			defer server.Close()
			s, err := New(config(server.URL), credentials())
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			ctx := context.Background()
			raw := []byte("object")
			k := key(raw)
			wantOpen, wantDelete := ErrUnavailable, ErrUnavailable
			if code == "NoSuchKey" {
				wantOpen, wantDelete = snapshotpublication.ErrNotFound, nil
			}
			if _, err := s.Open(ctx, k); !errors.Is(err, wantOpen) {
				t.Errorf("Open returned %v, want %v", err, wantOpen)
			}
			if err := s.Delete(ctx, k); !errors.Is(err, wantDelete) {
				t.Errorf("Delete returned %v, want %v", err, wantDelete)
			}
			if err := s.PutIfAbsent(ctx, k, bytes.NewReader(raw), int64(len(raw))); !errors.Is(err, ErrUnavailable) {
				t.Errorf("PUT returned %v, want unavailable", err)
			}
		})
	}
}

func TestSDKExplicitWriteCapacity(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
		want   error
	}{
		{507, "XMinioStorageFull", ErrStorageFull},
		{507, "InsufficientStorage", ErrStorageFull},
		{500, "InternalError", ErrUnavailable},
		{400, "IncompleteBody", ErrUnavailable},
		{503, "SlowDown", ErrUnavailable},
		{400, "XMinioStorageFull", ErrUnavailable},
	} {
		t.Run(fmt.Sprintf("%d-%s", tc.status, tc.code), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				errorXML(w, tc.status, tc.code)
			}))
			defer server.Close()
			s, err := New(config(server.URL), credentials())
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			raw := []byte("object")
			err = s.PutIfAbsent(t.Context(), key(raw), bytes.NewReader(raw), int64(len(raw)))
			if err != tc.want || !errors.Is(err, ErrUnavailable) || calls.Load() != 1 {
				t.Fatalf("PUT: %v calls=%d", err, calls.Load())
			}
			if _, err := s.Open(t.Context(), key(raw)); err != ErrUnavailable {
				t.Errorf("GET: %v", err)
			}
			if err := s.Delete(t.Context(), key(raw)); err != ErrUnavailable {
				t.Errorf("DELETE: %v", err)
			}
		})
	}
}
