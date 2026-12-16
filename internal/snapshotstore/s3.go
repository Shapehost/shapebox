// Package snapshotstore adapts a trusted S3 namespace to immutable publication
// objects. Provider contract tests and independent-storage qualification remain
// separate from this adapter's byte-verification callers.
package snapshotstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

var (
	ErrInvalid     = errors.New("invalid snapshot object-store configuration or request")
	ErrUnavailable = errors.New("snapshot object store unavailable")
	// ErrStorageFull records an explicit HTTP 507 on a write. It identifies
	// the service response, not the device, quota or underlying cause.
	ErrStorageFull = fmt.Errorf("%w: insufficient storage for write", ErrUnavailable)
)

// expectContinueTimeout bounds the wait for a provider's 100 Continue before
// a large PUT body is sent anyway (SNP-57).
const expectContinueTimeout = time.Second

var bucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
var segmentPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
var regionPattern = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)
var chunkPattern = regexp.MustCompile(`^projects/[A-Za-z0-9_-]{1,128}/chunks/(?:raw|gzip)/([0-9a-f]{64})$`)
var manifestPattern = regexp.MustCompile(`^projects/[A-Za-z0-9_-]{1,128}/publications/[0-9a-f]{32}/manifest-v1\.json$`)

// MaxStoreConns is the largest Config.MaxConns.
const MaxStoreConns = 64

// Config comes from trusted operator configuration, never a tenant request.
// Credentials are supplied separately; no environment or metadata discovery runs.
type Config struct {
	Bucket            string
	Prefix            string
	Region            string
	Endpoint          string
	AllowLoopbackHTTP bool
	RequestTimeout    time.Duration
	// MaxConns bounds concurrent connections to the endpoint: 0 means 2, at
	// most MaxStoreConns. A request waiting for a connection counts against
	// its RequestTimeout, so callers that issue more concurrent requests than
	// this (bounded artifact verification) should raise it to match.
	MaxConns int
	// RootCAPEM, when present, pins the HTTPS trust anchors for this endpoint and
	// replaces system roots. It is trust configuration, not destination identity.
	RootCAPEM []byte
}
type s3API interface {
	PutObject(context.Context, *s3.PutObjectInput, ...func(*s3.Options)) (*s3.PutObjectOutput, error)
	GetObject(context.Context, *s3.GetObjectInput, ...func(*s3.Options)) (*s3.GetObjectOutput, error)
}
type Store struct {
	api              s3API
	bucket, prefix   string
	endpoint, region string
	transport        *http.Transport
	now              func() time.Time // nil means time.Now; package tests only
}

var _ snapshotpublication.Backend = (*Store)(nil)

func nilValue(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func:
		return r.IsNil()
	}
	return false
}

func New(c Config, credentials aws.CredentialsProvider) (*Store, error) {
	if !bucketPattern.MatchString(c.Bucket) || strings.Contains(c.Bucket, "..") || strings.Contains(c.Bucket, ".-") || strings.Contains(c.Bucket, "-.") || strings.HasSuffix(c.Bucket, "--x-s3") || strings.HasSuffix(c.Bucket, "-s3alias") || strings.HasSuffix(c.Bucket, "--ol-s3") || strings.HasSuffix(c.Bucket, ".mrap") || net.ParseIP(c.Bucket) != nil || !regionPattern.MatchString(c.Region) || len(c.Prefix) > 256 || c.Prefix == "" || nilValue(credentials) {
		return nil, ErrInvalid
	}
	if _, ok := credentials.(*aws.AnonymousCredentials); ok {
		return nil, ErrInvalid
	}
	for _, part := range strings.Split(c.Prefix, "/") {
		if !segmentPattern.MatchString(part) {
			return nil, ErrInvalid
		}
	}
	u, e := url.Parse(c.Endpoint)
	if e != nil || u.Scheme == "" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || u.Opaque != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") {
		return nil, ErrInvalid
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || !c.AllowLoopbackHTTP || ip == nil || !ip.IsLoopback() {
			return nil, ErrInvalid
		}
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(c.RootCAPEM) != 0 {
		if u.Scheme != "https" {
			return nil, ErrInvalid
		}
		pool, e := parseRootCAs(c.RootCAPEM)
		if e != nil {
			return nil, e
		}
		tlsConfig.RootCAs = pool
	}
	if c.RequestTimeout == 0 {
		c.RequestTimeout = 30 * time.Second
	}
	if c.RequestTimeout < 100*time.Millisecond || c.RequestTimeout > 2*time.Minute {
		return nil, ErrInvalid
	}
	if c.MaxConns == 0 {
		c.MaxConns = 2
	}
	if c.MaxConns < 1 || c.MaxConns > MaxStoreConns {
		return nil, ErrInvalid
	}
	// The SDK sends "Expect: 100-continue" on PUTs over 2 MB. Waiting for the
	// provider's answer before the body lets a PUT it refuses without reading
	// the body (and closes the connection on) cost no body upload (SNP-57). A
	// provider that never sends 100 Continue only delays such a PUT by
	// ExpectContinueTimeout. See boundedResponseTransport for the request proto.
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext, TLSClientConfig: tlsConfig, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second, ExpectContinueTimeout: expectContinueTimeout, IdleConnTimeout: 30 * time.Second, MaxIdleConns: c.MaxConns, MaxIdleConnsPerHost: c.MaxConns, MaxConnsPerHost: c.MaxConns, ForceAttemptHTTP2: true}
	client := &http.Client{Transport: boundedResponseTransport{next: transport}, Timeout: c.RequestTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrUnavailable }}
	api := s3.New(s3.Options{Region: c.Region, Credentials: credentials, BaseEndpoint: aws.String(strings.TrimSuffix(c.Endpoint, "/")), UsePathStyle: true, HTTPClient: client, RetryMaxAttempts: 1, RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired, ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired})
	return &Store{api: api, endpoint: c.Endpoint, region: c.Region, bucket: c.Bucket, prefix: c.Prefix + "/", transport: transport}, nil
}
func (s *Store) Close() {
	if s != nil && s.transport != nil {
		s.transport.CloseIdleConnections()
	}
}
func objectLimit(key string) (int64, string, error) {
	if m := chunkPattern.FindStringSubmatch(key); m != nil {
		return snapshotexport.ChunkBytes, m[1], nil
	}
	if manifestPattern.MatchString(key) {
		return snapshotexport.MaxJSONBytes, "", nil
	}
	return 0, "", ErrInvalid
}
func (s *Store) request(ctx context.Context, key string) (int64, string, error) {
	if s == nil || nilValue(s.api) || ctx == nil {
		return 0, "", ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return 0, "", e
	}
	return objectLimit(key)
}
func cleanError(ctx context.Context, err error) error {
	return cleanErrorFor(ctx, err, "")
}

// Only a matching S3 error can establish absence. A missing bucket or
// a proxy 404 must never let collection treat a manifest as deleted.
func cleanErrorFor(ctx context.Context, err error, missingCode string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var response *smithyhttp.ResponseError
	if errors.As(err, &response) {
		switch response.HTTPStatusCode() {
		case http.StatusNotFound:
			var api smithy.APIError
			if missingCode != "" && errors.As(err, &api) && api.ErrorCode() == missingCode {
				return snapshotpublication.ErrNotFound
			}
		case 409, 412:
			return snapshotpublication.ErrConflict
		}
	}
	return ErrUnavailable
}

// PutIfAbsent requires a seekable body beginning at offset zero, as supplied by
// the publication engine. Hashing uses a fixed 32 KiB buffer. The SDK receives
// the same seeker, explicit length/checksum and If-None-Match: *; no multipart,
// overwrite fallback or automatic retry is permitted.
func (s *Store) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error {
	limit, want, e := s.request(ctx, key)
	if e != nil {
		return e
	}
	return s.putValidated(ctx, key, body, size, limit, want)
}

func (s *Store) putValidated(ctx context.Context, key string, body io.Reader, size, limit int64, want string) error {
	if size <= 0 || size > limit || nilValue(body) {
		return ErrInvalid
	}
	seeker, ok := body.(io.ReadSeeker)
	if !ok || nilValue(seeker) {
		return ErrInvalid
	}
	position, e := seeker.Seek(0, io.SeekCurrent)
	if e != nil || position != 0 {
		return ErrInvalid
	}
	end, e := seeker.Seek(0, io.SeekEnd)
	if e != nil || end != size {
		return ErrInvalid
	}
	if _, e = seeker.Seek(0, io.SeekStart); e != nil {
		return ErrInvalid
	}
	h := sha256.New()
	var buffer [32768]byte
	remaining := size
	empty := 0
	for remaining > 0 {
		if e = ctx.Err(); e != nil {
			return e
		}
		part := buffer[:]
		if int64(len(part)) > remaining {
			part = part[:remaining]
		}
		n, readErr := seeker.Read(part)
		if n < 0 || n > len(part) {
			return ErrInvalid
		}
		if n > 0 {
			h.Write(part[:n])
			remaining -= int64(n)
			empty = 0
		} else {
			empty++
			if empty >= 100 {
				return io.ErrNoProgress
			}
		}
		if readErr != nil {
			if readErr != io.EOF || remaining != 0 {
				return ErrInvalid
			}
			break
		}
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	sum := h.Sum(nil)
	if want != "" && hex.EncodeToString(sum) != want {
		return ErrInvalid
	}
	if _, e = seeker.Seek(0, io.SeekStart); e != nil {
		return ErrInvalid
	}
	_, e = s.api.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key), Body: seeker, ContentLength: aws.Int64(size), ChecksumSHA256: aws.String(base64.StdEncoding.EncodeToString(sum)), IfNoneMatch: aws.String("*"), ContentType: aws.String("application/octet-stream")})
	if e != nil {
		clean := cleanError(ctx, e)
		// Preserve cancellation and conflict precedence. A generic 500 or
		// incomplete upload is not evidence that the store ran out of space.
		var response *smithyhttp.ResponseError
		if clean == ErrUnavailable && errors.As(e, &response) && response.HTTPStatusCode() == http.StatusInsufficientStorage {
			return ErrStorageFull
		}
		return clean
	}
	return ctx.Err()
}

func (s *Store) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	limit, _, e := s.request(ctx, key)
	if e != nil {
		return nil, e
	}
	return s.openValidated(ctx, key, limit)
}

func (s *Store) openValidated(ctx context.Context, key string, limit int64) (io.ReadCloser, error) {
	out, e := s.api.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key)})
	if e != nil {
		if out != nil && out.Body != nil {
			out.Body.Close()
		}
		return nil, cleanErrorFor(ctx, e, "NoSuchKey")
	}
	if out == nil || nilValue(out.Body) || out.ContentLength == nil || *out.ContentLength <= 0 || *out.ContentLength > limit {
		if out != nil && out.Body != nil {
			out.Body.Close()
		}
		return nil, ErrUnavailable
	}
	if e = ctx.Err(); e != nil {
		out.Body.Close()
		return nil, e
	}
	return &boundedBody{ctx: ctx, body: out.Body, remaining: *out.ContentLength}, nil
}

type boundedBody struct {
	ctx       context.Context
	body      io.ReadCloser
	remaining int64
	closed    atomic.Bool
}

func (b *boundedBody) Close() error {
	if !b.closed.CompareAndSwap(false, true) {
		return nil
	}
	return b.body.Close()
}
func (b *boundedBody) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if b.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	if e := b.ctx.Err(); e != nil {
		b.Close()
		return 0, e
	}
	if b.remaining == 0 {
		var extra [1]byte
		n, e := b.body.Read(extra[:])
		if canceled := b.ctx.Err(); canceled != nil {
			b.Close()
			return 0, canceled
		}
		if n != 0 {
			b.Close()
			return 0, ErrUnavailable
		}
		if e != nil {
			b.Close()
			if e == io.EOF {
				return 0, io.EOF
			}
			return 0, cleanError(b.ctx, e)
		}
		return 0, nil
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, e := b.body.Read(p)
	if n < 0 || n > len(p) {
		b.Close()
		return 0, ErrUnavailable
	}
	b.remaining -= int64(n)
	if canceled := b.ctx.Err(); canceled != nil {
		b.Close()
		return n, canceled
	}
	if e != nil {
		b.Close()
		if e == io.EOF && b.remaining == 0 {
			return n, io.EOF
		}
		return n, ErrUnavailable
	}
	return n, nil
}

// SDK error deserializers buffer response bodies before Store.Open can inspect
// them. Bound those bodies at the transport boundary, and also bound PUT success
// responses so SDK cleanup cannot drain an arbitrary body. Successful GET data
// remains streaming and is bounded separately by Open and the publication engine.
const maxControlResponseBytes int64 = 64 << 10

type boundedResponseTransport struct{ next http.RoundTripper }

func (t boundedResponseTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	// smithy builds requests without Proto, and net/http's HTTP/1.1 client
	// waits for 100 Continue only when ProtoAtLeast(1, 1): without this the
	// SDK's Expect header is sent but the body follows at once (SNP-57).
	if request.ProtoMajor == 0 && request.Header.Get("Expect") != "" {
		request = request.Clone(request.Context())
		request.Proto, request.ProtoMajor, request.ProtoMinor = "HTTP/1.1", 1, 1
	}
	response, err := t.next.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	if response == nil || response.Body == nil {
		return nil, ErrUnavailable
	}
	limit := maxControlResponseBytes
	var bucketRoot string
	success := response.StatusCode >= 200 && response.StatusCode < 300
	// All GETs require complete responses, including listings, bucket
	// controls and error bodies used to establish object absence.
	if request.Method == http.MethodGet && (len(response.Header.Values("Content-Range")) != 0 || (success && response.StatusCode != http.StatusOK)) {
		response.Body.Close()
		return nil, ErrUnavailable
	}
	if request.Method == http.MethodGet && success {
		switch {
		case bucketConfigRequest(request):
			bucketRoot = "ObjectLockConfiguration"
			if request.URL.Query().Has("versioning") {
				bucketRoot = "VersioningConfiguration"
			}
		case listingRequest(request):
			limit = maxListingResponseLen
		default:
			return response, nil
		}
	}
	original := response.Body
	raw, readErr := io.ReadAll(io.LimitReader(original, limit+1))
	closeErr := original.Close()
	if canceled := request.Context().Err(); canceled != nil {
		return nil, canceled
	}
	if readErr != nil || closeErr != nil || int64(len(raw)) > limit {
		return nil, ErrUnavailable
	}
	if bucketRoot != "" && !standardBucketResponse(raw, bucketRoot) {
		return nil, ErrUnavailable
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	response.ContentLength = int64(len(raw))
	return response, nil
}
