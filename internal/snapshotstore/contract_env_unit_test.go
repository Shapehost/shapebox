package snapshotstore

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

const (
	testAccess = "AKIACONTRACTSENTINEL"
	testSecret = "contract-secret-sentinel-0123456789"
	testToken  = "contract-session-sentinel"
)

func envMap(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func writeFile(t *testing.T, name, body string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if e := os.WriteFile(p, []byte(body), mode); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(p, mode); e != nil {
		t.Fatal(e)
	}
	return p
}

func credFile(t *testing.T) string {
	return writeFile(t, "creds", "# test\naccess_key_id = "+testAccess+"\nsecret_access_key="+testSecret+"\n\nsession_token="+testToken+"\n", 0o600)
}

func tlsEnv(t *testing.T) map[string]string {
	return map[string]string{envEndpoint: "https://s3.example.test", envBucket: contractBucketMarker + "p1", envTLS: "1", envRegion: "eu-west-1", envCredentialsFile: credFile(t)}
}

func noSecret(t *testing.T, s string) {
	t.Helper()
	for _, v := range []string{testAccess, testSecret, testToken} {
		if strings.Contains(s, v) {
			t.Fatalf("secret leaked: %q", s)
		}
	}
}

func TestContractSettingsUnsetSkips(t *testing.T) {
	if _, e := loadContractSettings(envMap(nil), true); !errors.Is(e, errContractNotConfigured) {
		t.Fatal(e)
	}
}

func TestContractSettingsLoopbackDefault(t *testing.T) {
	env := map[string]string{envEndpoint: "http://127.0.0.1:9000", envBucket: "acdr", envAccessKey: testAccess, envSecretKey: testSecret}
	s, e := loadContractSettings(envMap(env), true)
	if e != nil {
		t.Fatal(e)
	}
	if s.tls || s.region != "us-east-1" || s.bucket != "acdr" || s.rootCAPEM != nil {
		t.Fatalf("%+v", s)
	}
	c := s.storeConfig("acdr", "p")
	if !c.AllowLoopbackHTTP || c.RootCAPEM != nil || c.Endpoint != "http://127.0.0.1:9000" {
		t.Fatalf("%+v", c)
	}
	if _, e := New(c, s.provider()); e != nil {
		t.Fatal(e)
	}
	creds, _ := s.provider().Retrieve(context.Background())
	if creds.AccessKeyID != testAccess || creds.SecretAccessKey != testSecret {
		t.Fatal("credentials not carried")
	}
}

func TestContractSettingsRefusals(t *testing.T) {
	loop := func() map[string]string {
		return map[string]string{envEndpoint: "http://127.0.0.1:9000", envBucket: "acdr", envAccessKey: testAccess, envSecretKey: testSecret}
	}
	cases := map[string]func() (map[string]string, bool){
		"loopback non-127 host": func() (map[string]string, bool) {
			m := loop()
			m[envEndpoint] = "http://localhost:9000"
			return m, true
		},
		"loopback https without opt": func() (map[string]string, bool) {
			m := loop()
			m[envEndpoint] = "https://s3.example.test"
			return m, true
		},
		"loopback missing bucket":  func() (map[string]string, bool) { m := loop(); delete(m, envBucket); return m, true },
		"loopback missing secret":  func() (map[string]string, bool) { m := loop(); delete(m, envSecretKey); return m, true },
		"loopback with CA file":    func() (map[string]string, bool) { m := loop(); m[envCAFile] = "/x"; return m, true },
		"loopback with creds file": func() (map[string]string, bool) { m := loop(); m[envCredentialsFile] = "/x"; return m, true },
		"loopback with region":     func() (map[string]string, bool) { m := loop(); m[envRegion] = "eu-west-1"; return m, true },
		"tls flag not 1":           func() (map[string]string, bool) { m := tlsEnv(t); m[envTLS] = "true"; return m, true },
		"tls plaintext endpoint": func() (map[string]string, bool) {
			m := tlsEnv(t)
			m[envEndpoint] = "http://s3.example.test"
			return m, true
		},
		"tls loopback plaintext": func() (map[string]string, bool) {
			m := tlsEnv(t)
			m[envEndpoint] = "http://127.0.0.1:9000"
			return m, true
		},
		"tls userinfo": func() (map[string]string, bool) {
			m := tlsEnv(t)
			m[envEndpoint] = "https://u:p@s3.example.test"
			return m, true
		},
		"tls query": func() (map[string]string, bool) {
			m := tlsEnv(t)
			m[envEndpoint] = "https://s3.example.test/?x=1"
			return m, true
		},
		"tls path": func() (map[string]string, bool) {
			m := tlsEnv(t)
			m[envEndpoint] = "https://s3.example.test/bucket"
			return m, true
		},
		"tls unmarked bucket": func() (map[string]string, bool) { m := tlsEnv(t); m[envBucket] = "prod-publications"; return m, true },
		"tls marker not prefix": func() (map[string]string, bool) {
			m := tlsEnv(t)
			m[envBucket] = "prod-" + contractBucketMarker
			return m, true
		},
		"tls missing bucket":     func() (map[string]string, bool) { m := tlsEnv(t); delete(m, envBucket); return m, true },
		"tls env access key":     func() (map[string]string, bool) { m := tlsEnv(t); m[envAccessKey] = testAccess; return m, true },
		"tls env secret key":     func() (map[string]string, bool) { m := tlsEnv(t); m[envSecretKey] = testSecret; return m, true },
		"tls missing region":     func() (map[string]string, bool) { m := tlsEnv(t); delete(m, envRegion); return m, true },
		"tls missing creds file": func() (map[string]string, bool) { m := tlsEnv(t); delete(m, envCredentialsFile); return m, true },
		"tls absent creds file": func() (map[string]string, bool) {
			m := tlsEnv(t)
			m[envCredentialsFile] = "/nonexistent/creds"
			return m, true
		},
		"tls absent CA file": func() (map[string]string, bool) { m := tlsEnv(t); m[envCAFile] = "/nonexistent/ca"; return m, true },
		"tls CA symlink": func() (map[string]string, bool) {
			m := tlsEnv(t)
			link := filepath.Join(t.TempDir(), "ca-link")
			if e := os.Symlink(writeFile(t, "ca", selfSignedPEM(t), 0o644), link); e != nil {
				t.Fatal(e)
			}
			m[envCAFile] = link
			return m, true
		},
		"tls CA not PEM": func() (map[string]string, bool) {
			m := tlsEnv(t)
			m[envCAFile] = writeFile(t, "ca", "not pem", 0o644)
			return m, true
		},
	}
	for name, build := range cases {
		env, need := build()
		_, e := loadContractSettings(envMap(env), need)
		if e == nil || errors.Is(e, errContractNotConfigured) {
			t.Errorf("%s: accepted (%v)", name, e)
			continue
		}
		noSecret(t, e.Error())
	}
}

func TestContractSettingsProtectionNeedsNoBucket(t *testing.T) {
	m := tlsEnv(t)
	delete(m, envBucket)
	if _, e := loadContractSettings(envMap(m), false); e != nil {
		t.Fatal(e)
	}
}

func TestContractSettingsTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer server.Close()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	m := tlsEnv(t)
	m[envEndpoint] = server.URL + "/"
	m[envCAFile] = writeFile(t, "ca.pem", caPEM, 0o644)
	s, e := loadContractSettings(envMap(m), true)
	if e != nil {
		t.Fatal(e)
	}
	if !s.tls || s.region != "eu-west-1" || s.endpoint != server.URL || string(s.rootCAPEM) != caPEM {
		t.Fatalf("%+v", s)
	}
	c := s.storeConfig(s.bucket, "p")
	if c.AllowLoopbackHTTP || string(c.RootCAPEM) != caPEM || c.Region != "eu-west-1" {
		t.Fatalf("store config %+v", c)
	}
	if _, e := New(c, s.provider()); e != nil {
		t.Fatal(e)
	}
	creds, _ := s.provider().Retrieve(context.Background())
	if creds.AccessKeyID != testAccess || creds.SecretAccessKey != testSecret || creds.SessionToken != testToken {
		t.Fatal("file credentials not carried")
	}
	tc, e := s.tlsConfig()
	if e != nil || tc.InsecureSkipVerify || tc.RootCAs == nil {
		t.Fatal("TLS config must verify against the pinned CA")
	}
	// The raw client trusts the pinned CA ...
	raw, e := s.rawClient()
	if e != nil {
		t.Fatal(e)
	}
	if _, e := raw.HeadBucket(context.Background(), &s3.HeadBucketInput{Bucket: aws.String(s.bucket)}); e != nil {
		t.Fatal("pinned CA refused", e)
	}
	// ... and without it the self-signed server is refused (system roots).
	s.rootCAPEM = nil
	raw, _ = s.rawClient()
	if _, e := raw.HeadBucket(context.Background(), &s3.HeadBucketInput{Bucket: aws.String(s.bucket)}); e == nil || !strings.Contains(e.Error(), "certificate") {
		t.Fatal("unverified certificate accepted", e)
	}
}

func TestContractCredentialsFile(t *testing.T) {
	good := credFile(t)
	if _, e := readContractCredentials(good); e != nil {
		t.Fatal(e)
	}
	bad := map[string]string{
		"group readable": "",
		"missing secret": "access_key_id=" + testAccess + "\n",
		"missing access": "secret_access_key=" + testSecret + "\n",
		"unknown key":    "access_key_id=" + testAccess + "\nsecret_access_key=" + testSecret + "\nregion=x\n",
		"duplicate":      "access_key_id=" + testAccess + "\naccess_key_id=" + testAccess + "\nsecret_access_key=" + testSecret + "\n",
		"no equals":      testAccess + " " + testSecret + "\n",
		"empty value":    "access_key_id=\nsecret_access_key=" + testSecret + "\n",
		"oversized":      "access_key_id=" + testAccess + "\nsecret_access_key=" + testSecret + "\n#" + strings.Repeat("x", maxCredentialsFile) + "\n",
	}
	for name, body := range bad {
		path := writeFile(t, "c", body, 0o600)
		if name == "group readable" {
			path = writeFile(t, "c", "access_key_id="+testAccess+"\nsecret_access_key="+testSecret+"\n", 0o640)
		}
		_, e := readContractCredentials(path)
		if e == nil {
			t.Errorf("%s accepted", name)
			continue
		}
		noSecret(t, e.Error())
	}
	link := filepath.Join(t.TempDir(), "link")
	if e := os.Symlink(good, link); e != nil {
		t.Fatal(e)
	}
	if _, e := readContractCredentials(link); e == nil {
		t.Error("symlink accepted")
	}
	if _, e := readContractCredentials(t.TempDir()); e == nil {
		t.Error("directory accepted")
	}
	// A FIFO must be refused without blocking the open.
	fifo := filepath.Join(t.TempDir(), "fifo")
	if e := syscall.Mkfifo(fifo, 0o600); e != nil {
		t.Fatal(e)
	}
	if _, e := readContractCredentials(fifo); e == nil {
		t.Error("fifo accepted")
	}
}

func TestContractCredentialsNeverFormatted(t *testing.T) {
	s, e := loadContractSettings(envMap(tlsEnv(t)), true)
	if e != nil {
		t.Fatal(e)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		noSecret(t, fmt.Sprintf(verb, s))
		noSecret(t, fmt.Sprintf(verb, s.Creds))
		noSecret(t, fmt.Sprintf(verb, &s))
	}
}

type fakeInventory struct {
	pages   [][]string
	markers []string // delete markers, returned on the first page
	uploads []string
	listErr error
	upTrunc bool
	noToken bool
}

func (f *fakeInventory) ListObjectVersions(_ context.Context, in *s3.ListObjectVersionsInput, _ ...func(*s3.Options)) (*s3.ListObjectVersionsOutput, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	page := 0
	if in.KeyMarker != nil {
		fmt.Sscan(*in.KeyMarker, &page)
	}
	out := &s3.ListObjectVersionsOutput{}
	if page < len(f.pages) {
		for _, k := range f.pages[page] {
			out.Versions = append(out.Versions, types.ObjectVersion{Key: aws.String(k), VersionId: aws.String("v")})
		}
	}
	if page == 0 {
		for _, k := range f.markers {
			out.DeleteMarkers = append(out.DeleteMarkers, types.DeleteMarkerEntry{Key: aws.String(k), VersionId: aws.String("m")})
		}
	}
	if page+1 < len(f.pages) {
		out.IsTruncated = aws.Bool(true)
		if !f.noToken {
			out.NextKeyMarker = aws.String(fmt.Sprint(page + 1))
			out.NextVersionIdMarker = aws.String("v")
		}
	}
	return out, nil
}
func (f *fakeInventory) ListMultipartUploads(context.Context, *s3.ListMultipartUploadsInput, ...func(*s3.Options)) (*s3.ListMultipartUploadsOutput, error) {
	out := &s3.ListMultipartUploadsOutput{IsTruncated: aws.Bool(f.upTrunc)}
	for _, k := range f.uploads {
		out.Uploads = append(out.Uploads, types.MultipartUpload{Key: aws.String(k), UploadId: aws.String("u")})
	}
	return out, nil
}

func TestRequireDedicatedBucket(t *testing.T) {
	r := contractRetentionRoot
	ok := []*fakeInventory{
		{},
		{pages: [][]string{{r + "a/x"}, {r + "b/y"}}, uploads: []string{r + "c/z"}, markers: []string{r + "d/w"}},
	}
	for i, f := range ok {
		if e := requireDedicatedBucket(context.Background(), f, "b", r); e != nil {
			t.Errorf("ok %d: %v", i, e)
		}
	}
	many := make([][]string, maxDedicatedPages+1)
	for i := range many {
		many[i] = []string{r + "k"}
	}
	bad := map[string]*fakeInventory{
		"foreign object first page": {pages: [][]string{{"prod/manifest"}}},
		"foreign object later page": {pages: [][]string{{r + "a"}, {r + "b", "other"}}},
		"lookalike root":            {pages: [][]string{{strings.TrimSuffix(r, "/") + "-x/k"}}},
		"foreign upload":            {uploads: []string{"prod/chunk"}},
		"foreign delete marker":     {markers: []string{"prod/deleted"}},
		"truncated uploads":         {upTrunc: true},
		"list error":                {listErr: errors.New("denied")},
		"missing token":             {pages: [][]string{{r + "a"}, {r + "b"}}, noToken: true},
		"too many pages":            {pages: many},
	}
	for name, f := range bad {
		if e := requireDedicatedBucket(context.Background(), f, "b", r); e == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func selfSignedPEM(t *testing.T) string {
	t.Helper()
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
}
