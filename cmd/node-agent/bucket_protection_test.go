package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/publicationconfig"
	"github.com/shapehost/shapebox/internal/snapshotstore"
)

// bucketS3 answers only the two bucket-configuration reads, with the given
// versioning status ("" = never enabled) and object-lock default rule.
type bucketS3 struct {
	server   *httptest.Server
	mu       sync.Mutex
	status   string
	locked   bool
	requests atomic.Int64
	other    atomic.Int64
}

func newBucketS3(t *testing.T, status string, locked bool) *bucketS3 {
	t.Helper()
	b := &bucketS3{status: status, locked: locked}
	b.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		status, locked := b.status, b.locked
		b.mu.Unlock()
		q := r.URL.Query()
		w.Header().Set("Content-Type", "application/xml")
		switch {
		case r.Method == "GET" && q.Has("versioning"):
			b.requests.Add(1)
			body := `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>`
			if status == "prefix-excluded" {
				body = `<VersioningConfiguration><Status>Enabled</Status><ExcludedPrefixes><Prefix>lab/snapshots/</Prefix></ExcludedPrefixes></VersioningConfiguration>`
			} else if status == "ambiguous-lock" {
				body = "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"
			} else if status != "" {
				body = `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>` + status + `</Status></VersioningConfiguration>`
			}
			w.Write([]byte(body))
		case r.Method == "GET" && q.Has("object-lock"):
			b.requests.Add(1)
			if status == "ambiguous-lock" {
				w.Write([]byte(`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Years>1</Years><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>`))
				return
			}
			if !locked {
				w.WriteHeader(404)
				w.Write([]byte(`<Error><Code>ObjectLockConfigurationNotFoundError</Code><Message>fixture</Message></Error>`))
				return
			}
			w.Write([]byte(`<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>`))
		default:
			b.other.Add(1)
			w.WriteHeader(403)
			w.Write([]byte(`<Error><Code>AccessDenied</Code><Message>fixture</Message></Error>`))
		}
	}))
	t.Cleanup(b.server.Close)
	return b
}
func (b *bucketS3) set(status string, locked bool) {
	b.mu.Lock()
	b.status, b.locked = status, locked
	b.mu.Unlock()
}
func (b *bucketS3) reader(t *testing.T) bucketProtectionReader {
	t.Helper()
	provider := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: "test-access", SecretAccessKey: "test-secret", Source: "test-only"}, nil
	})
	store, err := snapshotstore.New(snapshotstore.Config{Bucket: "snapshot-test", Prefix: "lab/snapshots", Region: "us-east-1", Endpoint: b.server.URL, AllowLoopbackHTTP: true}, provider)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	return store.BucketProtection
}

func bucketSeries(t *testing.T, m *nodeMetrics) string {
	t.Helper()
	var lines []string
	for _, line := range strings.Split(nodeScrape(t, m), "\n") {
		if strings.HasPrefix(line, "shapebox_node_publication_bucket_protection{") {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

func TestBucketProtectionCheckExportsAndRequires(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  string
		locked  bool
		require bool
		refused bool
		series  string
	}{
		{"versioned_locked", "Enabled", true, true, false, "shapebox_node_publication_bucket_protection{control=\"object_lock\"} 1\nshapebox_node_publication_bucket_protection{control=\"versioning\"} 1"},
		{"versioned_unlocked_required", "Enabled", false, true, false, "shapebox_node_publication_bucket_protection{control=\"object_lock\"} 0\nshapebox_node_publication_bucket_protection{control=\"versioning\"} 1"},
		{"ambiguous_lock_versioning_required", "ambiguous-lock", true, true, false, "shapebox_node_publication_bucket_protection{control=\"object_lock\"} -1\nshapebox_node_publication_bucket_protection{control=\"versioning\"} 1"},
		{"excluded_prefix_required", "prefix-excluded", true, true, true, "shapebox_node_publication_bucket_protection{control=\"object_lock\"} 1\nshapebox_node_publication_bucket_protection{control=\"versioning\"} -1"},
		{"suspended_required", "Suspended", true, true, true, "shapebox_node_publication_bucket_protection{control=\"object_lock\"} 1\nshapebox_node_publication_bucket_protection{control=\"versioning\"} 0"},
		{"never_versioned_required", "", false, true, true, "shapebox_node_publication_bucket_protection{control=\"object_lock\"} 0\nshapebox_node_publication_bucket_protection{control=\"versioning\"} 0"},
		{"suspended_check_only", "Suspended", false, false, false, "shapebox_node_publication_bucket_protection{control=\"object_lock\"} 0\nshapebox_node_publication_bucket_protection{control=\"versioning\"} 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBucketS3(t, tc.status, tc.locked)
			m, err := newNodeMetrics()
			if err != nil {
				t.Fatal(err)
			}
			if got := bucketSeries(t, m); got != "" {
				t.Fatal("bucket protection exported before any check", got)
			}
			_, err = checkBucketProtection(context.Background(), b.reader(t), tc.require, m)
			if tc.refused != errors.Is(err, errBucketVersioningRequired) || (!tc.refused && err != nil) {
				t.Fatal("requirement", err)
			}
			if got := bucketSeries(t, m); got != tc.series {
				t.Fatalf("series:\n%s\nwant:\n%s", got, tc.series)
			}
			if b.requests.Load() != 2 || b.other.Load() != 0 {
				t.Fatal("check made unexpected requests", b.requests.Load(), b.other.Load())
			}
		})
	}
}

// An unreadable configuration is unknown (-1), never enabled, and refuses a
// required start; a previous enabled value is not kept.
func TestBucketProtectionUnreadableIsUnknownAndRefused(t *testing.T) {
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	m.observeBucketProtection(snapshotstore.BucketProtection{Versioning: snapshotstore.ProtectionEnabled, ObjectLock: snapshotstore.ProtectionEnabled})
	failing := func(context.Context) (snapshotstore.BucketProtection, error) {
		return snapshotstore.BucketProtection{Versioning: snapshotstore.ProtectionEnabled}, errors.New("destination unavailable")
	}
	if _, err = checkBucketProtection(context.Background(), failing, true, m); !errors.Is(err, errBucketVersioningRequired) {
		t.Fatal(err)
	}
	want := "shapebox_node_publication_bucket_protection{control=\"object_lock\"} -1\nshapebox_node_publication_bucket_protection{control=\"versioning\"} -1"
	if got := bucketSeries(t, m); got != want {
		t.Fatalf("series:\n%s", got)
	}
	if _, err = checkBucketProtection(context.Background(), failing, false, m); err != nil {
		t.Fatal("check-only mode must not refuse", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = checkBucketProtection(ctx, failing, true, m); !errors.Is(err, context.Canceled) {
		t.Fatal("shutdown reported as unmet requirement", err)
	}
	// Nil metrics (no metrics_listen) still enforce the requirement.
	if _, err = checkBucketProtection(context.Background(), failing, true, nil); !errors.Is(err, errBucketVersioningRequired) {
		t.Fatal(err)
	}
}

// The periodic check follows the provider: suspending versioning after start
// is exported (and only reported, not fatal).
func TestBucketProtectionPeriodicCheckFollowsProvider(t *testing.T) {
	b := newBucketS3(t, "Enabled", true)
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	read := b.reader(t)
	if _, err = checkBucketProtection(context.Background(), read, true, m); err != nil {
		t.Fatal(err)
	}
	b.set("Suspended", false)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	stop := captureStderr(t)
	go func() { defer close(done); runBucketProtectionChecks(ctx, read, true, m, 10*time.Millisecond) }()
	want := "shapebox_node_publication_bucket_protection{control=\"object_lock\"} 0\nshapebox_node_publication_bucket_protection{control=\"versioning\"} 0"
	deadline := time.Now().Add(10 * time.Second)
	for bucketSeries(t, m) != want {
		if time.Now().After(deadline) {
			cancel()
			<-done
			stop()
			t.Fatal("periodic check did not observe the change", bucketSeries(t, m))
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if log := stop(); !strings.Contains(log, "require_bucket_versioning is unmet") {
		t.Fatal("unmet requirement not reported", log)
	}
}

func TestBucketCheckConfigRequiresPublicationReconciliation(t *testing.T) {
	base := nodeclient.Config{ServerURL: "https://127.0.0.1:1", ServerCAFile: "/a", NodeCAFile: "/b", TicketFile: "/c", StateDirectory: "/d"}
	for _, c := range []nodeclient.Config{func() nodeclient.Config { c := base; c.PublicationBucketCheck = true; return c }(), func() nodeclient.Config { c := base; c.RequireBucketVersioning = true; return c }()} {
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "require publication reconciliation") {
			t.Fatal("bucket check accepted without publication reconciliation", err)
		}
	}
	c := base
	c.PublicationReconciliation, c.LifecycleReconciliation, c.PublicationBackendFile, c.HelperSocket = true, true, "/e", "/run/h.sock"
	c.RequireBucketVersioning = true
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

// `node-agent run` with require_bucket_versioning refuses to start against a
// bucket without versioning, before any publication worker, enrollment or
// control-plane request.
func TestRunRefusesStartWhenBucketVersioningRequiredAndUnmet(t *testing.T) {
	requireAgentJournal(t)
	for _, status := range []string{"Suspended", "", "prefix-excluded"} {
		t.Run("status_"+status, func(t *testing.T) {
			b := newBucketS3(t, status, true)
			var cpRequests atomic.Int64
			cp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { cpRequests.Add(1); w.WriteHeader(503) }))
			t.Cleanup(cp.Close)
			dir := t.TempDir()
			destination := map[string]any{"version": 1, "id": "sec04-test", "scope": "local", "endpoint": b.server.URL, "bucket": "snapshot-test", "prefix": "lab/snapshots", "region": "us-east-1", "allow_loopback_http": true, "contract": "s3-conditional-sha256-v1"}
			backend, _ := json.Marshal(map[string]any{"destination": destination, "credentials_file": filepath.Join(dir, "s3-credentials.json")})
			secret, _ := json.Marshal(map[string]string{"access_key_id": "test-access", "secret_access_key": "test-secret"})
			// The agent parses node-ca.pem as its node trust set when the
			// client opens (OPS-05 K3), before the bucket check, so it must
			// be a real CA certificate.
			nodeCA, _, caErr := nodepki.CreateCA(time.Now())
			if caErr != nil {
				t.Fatal(caErr)
			}
			cfg, _ := json.Marshal(map[string]any{"server_url": cp.URL, "server_ca_file": filepath.Join(dir, "server.pem"), "node_ca_file": filepath.Join(dir, "node.pem"), "ticket_file": filepath.Join(dir, "ticket"), "state_directory": filepath.Join(dir, "state"), "helper_socket": "/run/agents-cloud-test/helper.sock", "lifecycle_reconciliation": true, "publication_reconciliation": true, "publication_backend_file": filepath.Join(dir, "backend.json"), "require_bucket_versioning": true})
			for name, raw := range map[string][]byte{"backend.json": backend, "s3-credentials.json": secret, "node.json": cfg, "server.pem": []byte("unused"), "node.pem": nodeCA, "ticket": []byte("unused")} {
				if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			stop := captureStderr(t)
			done := make(chan error, 1)
			go func() { done <- run([]string{"run", "--config", filepath.Join(dir, "node.json")}) }()
			var err error
			select {
			case err = <-done:
			case <-time.After(30 * time.Second):
				stop()
				t.Fatal("run did not refuse")
			}
			log := stop()
			if !errors.Is(err, errBucketVersioningRequired) {
				t.Fatalf("run: %v\n%s", err, log)
			}
			if b.requests.Load() != 2 || b.other.Load() != 0 || cpRequests.Load() != 0 {
				t.Fatal(fmt.Sprintf("requests: bucket %d other %d control plane %d", b.requests.Load(), b.other.Load(), cpRequests.Load()))
			}
		})
	}
}

// The production reader follows the backend file like the workers do: it
// reads the configured destination, and refuses (unknown, never enabled) once
// the destination identity differs from the one read at start, without
// contacting the changed bucket.
func TestBucketProtectionFromFileRefusesChangedDestination(t *testing.T) {
	b := newBucketS3(t, "Enabled", true)
	dir := t.TempDir()
	write := func(bucket string) {
		t.Helper()
		destination := map[string]any{"version": 1, "id": "sec04-test", "scope": "local", "endpoint": b.server.URL, "bucket": bucket, "prefix": "lab/snapshots", "region": "us-east-1", "allow_loopback_http": true, "contract": "s3-conditional-sha256-v1"}
		backend, _ := json.Marshal(map[string]any{"destination": destination, "credentials_file": filepath.Join(dir, "s3-credentials.json")})
		secret, _ := json.Marshal(map[string]string{"access_key_id": "test-access", "secret_access_key": "test-secret"})
		for name, raw := range map[string][]byte{"backend.json": backend, "s3-credentials.json": secret} {
			if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	path := filepath.Join(dir, "backend.json")
	write("snapshot-test")
	pinned, err := publicationconfig.ReadIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	read := bucketProtectionFromFile(path, pinned)
	if p, err := checkBucketProtection(context.Background(), read, true, nil); err != nil || !p.VersioningEnabled() {
		t.Fatal("configured destination", p, err)
	}
	if b.requests.Load() != 2 {
		t.Fatal("bucket requests", b.requests.Load())
	}
	write("other-bucket")
	p, err := checkBucketProtection(context.Background(), read, true, nil)
	if !errors.Is(err, errBucketVersioningRequired) || p.Versioning != snapshotstore.ProtectionUnknown {
		t.Fatal("changed destination accepted", p, err)
	}
	if b.requests.Load() != 2 || b.other.Load() != 0 {
		t.Fatal("changed destination was contacted", b.requests.Load(), b.other.Load())
	}
}
