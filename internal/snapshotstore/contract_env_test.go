package snapshotstore

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// Environment for the opt-in S3 contract suites (contract_*_integration_test.go
// and protection_integration_test.go). Two modes, documented in
// docs/testing/s3-contract-suite.md:
//
//   - loopback (default): AGENTS_CLOUD_TEST_S3_ENDPOINT=http://127.0.0.1:<port>
//     with _BUCKET, _ACCESS_KEY_ID and _SECRET_ACCESS_KEY. Unchanged from the
//     original suite: a disposable local provider.
//   - TLS: AGENTS_CLOUD_TEST_S3_TLS=1 with an https:// endpoint, _REGION,
//     _CREDENTIALS_FILE (owner-only file; credentials never come from the
//     environment in this mode) and optional _CA_FILE (replaces system roots).
//     Certificates are always verified; there is no option to skip that. The
//     bucket must start with contractBucketMarker and must hold nothing except
//     earlier contract-run keys.
//
// Errors name variables only; they never echo endpoint, file contents or keys.
const (
	envEndpoint        = "AGENTS_CLOUD_TEST_S3_ENDPOINT"
	envBucket          = "AGENTS_CLOUD_TEST_S3_BUCKET"
	envAccessKey       = "AGENTS_CLOUD_TEST_S3_ACCESS_KEY_ID"
	envSecretKey       = "AGENTS_CLOUD_TEST_S3_SECRET_ACCESS_KEY"
	envTLS             = "AGENTS_CLOUD_TEST_S3_TLS"
	envRegion          = "AGENTS_CLOUD_TEST_S3_REGION"
	envCredentialsFile = "AGENTS_CLOUD_TEST_S3_CREDENTIALS_FILE"
	envCAFile          = "AGENTS_CLOUD_TEST_S3_CA_FILE"

	// contractBucketMarker is the documented test marker. In TLS mode the
	// contract refuses any bucket (named or self-created) without it.
	contractBucketMarker = "agents-cloud-test-"
	// contractRetentionRoot is the namespace the retention contract writes
	// under; a TLS bucket may hold nothing else.
	contractRetentionRoot = "m4-retention-contract/"

	maxCredentialsFile = 4096
	maxCAFile          = 65536
	maxDedicatedPages  = 20
)

var errContractNotConfigured = errors.New(envEndpoint + " not set; S3 contract not exercised")

// contractCredentials formats as a fixed redacted string under every verb, so
// a stray t.Log(settings) cannot leak a key.
type contractCredentials struct{ access, secret, session string }

func (contractCredentials) String() string   { return "contractCredentials{redacted}" }
func (contractCredentials) GoString() string { return "contractCredentials{redacted}" }
func (c contractCredentials) Format(f fmt.State, _ rune) {
	io.WriteString(f, c.String())
}

type contractSettings struct {
	endpoint, bucket, region string
	tls                      bool
	rootCAPEM                []byte
	// Creds is exported only so fmt honours its redacting Formatter when a
	// contractSettings value is printed (fmt cannot call methods through
	// unexported fields).
	Creds contractCredentials
}

func (s contractSettings) provider() aws.CredentialsProvider {
	creds := s.Creds
	return aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: creds.access, SecretAccessKey: creds.secret, SessionToken: creds.session, Source: "contract-test"}, nil
	})
}

// storeConfig is the production Store configuration for this environment:
// loopback HTTP only in loopback mode, pinned roots only in TLS mode.
func (s contractSettings) storeConfig(bucket, prefix string) Config {
	return Config{Bucket: bucket, Prefix: prefix, Region: s.region, Endpoint: s.endpoint, AllowLoopbackHTTP: !s.tls, RootCAPEM: s.rootCAPEM}
}

// rawClient is the test's own administrative client. In TLS mode it verifies
// the server certificate against the CA file (or system roots).
func (s contractSettings) rawClient() (*s3.Client, error) {
	options := s3.Options{Region: s.region, Credentials: s.provider(), BaseEndpoint: aws.String(s.endpoint), UsePathStyle: true}
	if s.tls {
		tlsConfig, e := s.tlsConfig()
		if e != nil {
			return nil, e
		}
		transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, TLSClientConfig: tlsConfig, TLSHandshakeTimeout: 5 * time.Second, ForceAttemptHTTP2: true}
		options.HTTPClient = &http.Client{Transport: transport, Timeout: 2 * time.Minute}
	}
	return s3.New(options), nil
}

func (s contractSettings) tlsConfig() (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(s.rootCAPEM) != 0 {
		pool, e := parseRootCAs(s.rootCAPEM)
		if e != nil {
			return nil, errors.New(envCAFile + " is not a bounded PEM certificate bundle")
		}
		c.RootCAs = pool
	}
	return c, nil
}

// loadContractSettings reads the environment through getenv (os.Getenv in the
// suites). needBucket is false for the protection suite, which creates its
// own buckets.
func loadContractSettings(getenv func(string) string, needBucket bool) (contractSettings, error) {
	endpoint := getenv(envEndpoint)
	if endpoint == "" {
		return contractSettings{}, errContractNotConfigured
	}
	bucket := getenv(envBucket)
	if needBucket && bucket == "" {
		return contractSettings{}, errors.New("contract requires " + envBucket)
	}
	switch getenv(envTLS) {
	case "":
		return loopbackSettings(getenv, endpoint, bucket)
	case "1":
		return tlsSettings(getenv, endpoint, bucket, needBucket)
	default:
		return contractSettings{}, errors.New(envTLS + " must be unset or 1")
	}
}

func loopbackSettings(getenv func(string) string, endpoint, bucket string) (contractSettings, error) {
	if !strings.HasPrefix(endpoint, "http://127.0.0.1:") {
		return contractSettings{}, errors.New("contract requires an explicit loopback endpoint (http://127.0.0.1:<port>) unless " + envTLS + "=1")
	}
	for _, name := range []string{envRegion, envCredentialsFile, envCAFile} {
		if getenv(name) != "" {
			return contractSettings{}, errors.New(name + " is only valid with " + envTLS + "=1")
		}
	}
	access, secret := getenv(envAccessKey), getenv(envSecretKey)
	if access == "" || secret == "" {
		return contractSettings{}, errors.New("contract requires " + envAccessKey + " and " + envSecretKey)
	}
	return contractSettings{endpoint: endpoint, bucket: bucket, region: "us-east-1", Creds: contractCredentials{access: access, secret: secret}}, nil
}

func tlsSettings(getenv func(string) string, endpoint, bucket string, needBucket bool) (contractSettings, error) {
	u, e := url.Parse(endpoint)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || (u.Path != "" && u.Path != "/") {
		return contractSettings{}, errors.New(envEndpoint + " must be a bare https:// origin when " + envTLS + "=1")
	}
	if needBucket && !strings.HasPrefix(bucket, contractBucketMarker) {
		return contractSettings{}, errors.New(envBucket + " must start with the test marker " + contractBucketMarker)
	}
	if getenv(envAccessKey) != "" || getenv(envSecretKey) != "" {
		return contractSettings{}, errors.New("with " + envTLS + "=1 credentials come only from " + envCredentialsFile + "; unset " + envAccessKey + " and " + envSecretKey)
	}
	region := getenv(envRegion)
	if region == "" {
		return contractSettings{}, errors.New("contract requires " + envRegion + " with " + envTLS + "=1")
	}
	path := getenv(envCredentialsFile)
	if path == "" {
		return contractSettings{}, errors.New("contract requires " + envCredentialsFile + " with " + envTLS + "=1")
	}
	creds, e := readContractCredentials(path)
	if e != nil {
		return contractSettings{}, e
	}
	s := contractSettings{endpoint: strings.TrimSuffix(endpoint, "/"), bucket: bucket, region: region, tls: true, Creds: creds}
	if ca := getenv(envCAFile); ca != "" {
		raw, e := readBoundedRegular(ca, maxCAFile, false)
		if e != nil {
			return contractSettings{}, errors.New(envCAFile + ": " + e.Error())
		}
		if _, e := parseRootCAs(raw); e != nil {
			return contractSettings{}, errors.New(envCAFile + " is not a bounded PEM certificate bundle")
		}
		s.rootCAPEM = raw
	}
	return s, nil
}

// readContractCredentials parses an owner-only file of key=value lines:
// access_key_id, secret_access_key and optional session_token. Blank lines and
// lines starting with # are ignored. Errors never include file content.
func readContractCredentials(path string) (contractCredentials, error) {
	raw, e := readBoundedRegular(path, maxCredentialsFile, true)
	if e != nil {
		return contractCredentials{}, errors.New(envCredentialsFile + ": " + e.Error())
	}
	var c contractCredentials
	seen := map[string]bool{}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		key, value, ok := strings.Cut(text, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !ok || value == "" || seen[key] {
			return contractCredentials{}, fmt.Errorf("%s: malformed or duplicate entry on line %d", envCredentialsFile, line)
		}
		seen[key] = true
		switch key {
		case "access_key_id":
			c.access = value
		case "secret_access_key":
			c.secret = value
		case "session_token":
			c.session = value
		default:
			return contractCredentials{}, fmt.Errorf("%s: unknown key on line %d", envCredentialsFile, line)
		}
	}
	if c.access == "" || c.secret == "" {
		return contractCredentials{}, errors.New(envCredentialsFile + " needs access_key_id and secret_access_key")
	}
	return c, nil
}

// readBoundedRegular refuses symlinks, non-regular files, oversized files and,
// when ownerOnly, any group or other permission bit. The checks run by fstat on
// the descriptor opened with O_NOFOLLOW, so a path swapped between check and
// read cannot substitute another file. O_NONBLOCK keeps a FIFO from blocking
// the open; it is refused as non-regular.
func readBoundedRegular(path string, limit int64, ownerOnly bool) ([]byte, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, errors.New("cannot open file (symlinks are refused)")
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return nil, errors.New("cannot stat file")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if ownerOnly && info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("must not be readable by group or others (chmod 600)")
	}
	if info.Size() > limit {
		return nil, errors.New("file too large")
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(raw)) > limit {
		return nil, errors.New("cannot read bounded file")
	}
	return raw, nil
}

type bucketInventory interface {
	ListObjectVersions(context.Context, *s3.ListObjectVersionsInput, ...func(*s3.Options)) (*s3.ListObjectVersionsOutput, error)
	ListMultipartUploads(context.Context, *s3.ListMultipartUploadsInput, ...func(*s3.Options)) (*s3.ListMultipartUploadsOutput, error)
}

// requireDedicatedBucket refuses a bucket that holds any object version,
// delete marker or multipart upload outside root, or whose inventory it cannot
// fully read. Versions (not just current objects) are listed so a versioned
// bucket whose foreign keys survive only as noncurrent versions or delete
// markers is refused too. Used in TLS mode before any destructive case runs.
func requireDedicatedBucket(ctx context.Context, api bucketInventory, bucket, root string) error {
	var keyMarker, versionMarker *string
	for page := 0; ; page++ {
		if page == maxDedicatedPages {
			return errors.New("bucket inventory too large to prove it is dedicated")
		}
		out, e := api.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(bucket), KeyMarker: keyMarker, VersionIdMarker: versionMarker})
		if e != nil {
			return errors.New("cannot list bucket versions to prove it is dedicated")
		}
		for _, v := range out.Versions {
			if !strings.HasPrefix(aws.ToString(v.Key), root) {
				return errors.New("bucket is not dedicated: it holds objects outside " + root)
			}
		}
		for _, m := range out.DeleteMarkers {
			if !strings.HasPrefix(aws.ToString(m.Key), root) {
				return errors.New("bucket is not dedicated: it holds delete markers outside " + root)
			}
		}
		if !aws.ToBool(out.IsTruncated) {
			break
		}
		if out.NextKeyMarker == nil && out.NextVersionIdMarker == nil {
			return errors.New("bucket listing truncated without a continuation marker")
		}
		keyMarker, versionMarker = out.NextKeyMarker, out.NextVersionIdMarker
	}
	uploads, e := api.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: aws.String(bucket)})
	if e != nil {
		return errors.New("cannot list multipart uploads to prove the bucket is dedicated")
	}
	for _, u := range uploads.Uploads {
		if !strings.HasPrefix(aws.ToString(u.Key), root) {
			return errors.New("bucket is not dedicated: it holds multipart uploads outside " + root)
		}
	}
	if aws.ToBool(uploads.IsTruncated) {
		return errors.New("multipart upload inventory too large to prove the bucket is dedicated")
	}
	return nil
}
