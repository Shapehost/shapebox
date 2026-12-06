//go:build artifactscale

// OPS-18 measurement harness: the cost of artifact verification
// (control-plane-recovery verify-backup --publication-backend, and the
// "artifacts" stage of restore) against logical size, on a real S3-compatible
// store. It is a benchmark fixture, not a pass/fail contract: each tier prints
// one "ARTIFACT-SCALE {json}" line. The procedure and the measured numbers are
// in docs/reports/ops18-artifact-verification-cost-2026-12-05.md.
//
// Opt-in twice: the artifactscale build tag, and
// AGENTS_CLOUD_ARTIFACT_SCALE_PLAN (a JSON array of tiers, see scaleTier).
// The store is the loopback S3 contract environment
// (AGENTS_CLOUD_TEST_S3_ENDPOINT=http://127.0.0.1:<port>, _BUCKET,
// _ACCESS_KEY_ID, _SECRET_ACCESS_KEY; docs/testing/s3-contract-suite.md).
// AGENTS_CLOUD_ARTIFACT_SCALE_CLI, when set, names a built
// control-plane-recovery binary that is also run as a fresh process on every
// tier (peak RSS and CPU come from its rusage).
//
// TestArtifactManifestBound needs only AGENTS_CLOUD_TEST_DATABASE_URL (a
// disposable PostgreSQL whose role may disable triggers): it seeds publication
// rows, collects them as backup does and checks whether VerifyBackup can read
// the resulting artifacts.json.
package cprecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/ccycv/agents-cloud/internal/publicationconfig"
	"github.com/ccycv/agents-cloud/internal/snapshotexport"
	"github.com/ccycv/agents-cloud/internal/snapshotpublication"
	"github.com/ccycv/agents-cloud/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// scaleTier is one measured fixture. Every publication of a tier has a root
// disk of RootMiB and a data disk of DataMiB. Profile selects chunk content:
// "random" (incompressible), "text" (log-like, gzip-compressible), "zero"
// (all-zero extents, never stored) or "mixed" (per 10 chunks: 4 random, 3 text,
// 3 zero). SharedPct of each disk's leading chunks has the same content in every
// publication of the tier (content-addressed chunks are stored once but
// verified once per referencing publication). Version is the manifest version
// (2, the node's current format, by default). GetDelayMS adds a fixed delay to
// every object GET in the in-process run only, to check the latency model.
// Concurrency is --artifact-concurrency for both runs (0: the default); with
// more than 1, shared chunks may be read once per run instead of once per
// publication.
type scaleTier struct {
	Name        string `json:"name"`
	Profile     string `json:"profile"`
	Pubs        int    `json:"pubs"`
	RootMiB     int64  `json:"root_mib"`
	DataMiB     int64  `json:"data_mib"`
	SharedPct   int    `json:"shared_pct"`
	Version     int    `json:"version"`
	GetDelayMS  int    `json:"get_delay_ms"`
	SkipCLI     bool   `json:"skip_cli"`
	Concurrency int    `json:"concurrency"`
}

const (
	scaleProject = "ops18-scale"
	// The loopback names of the S3 contract environment
	// (internal/snapshotstore/contract_env_test.go).
	envEndpoint  = "AGENTS_CLOUD_TEST_S3_ENDPOINT"
	envBucket    = "AGENTS_CLOUD_TEST_S3_BUCKET"
	envAccessKey = "AGENTS_CLOUD_TEST_S3_ACCESS_KEY_ID"
	envSecretKey = "AGENTS_CLOUD_TEST_S3_SECRET_ACCESS_KEY"
)

func tag(parts ...any) [32]byte {
	return sha256.Sum256([]byte(fmt.Sprint(parts...)))
}
func tagHex(n int, parts ...any) string {
	s := tag(parts...)
	return hex.EncodeToString(s[:])[:n]
}

// vocabulary for the "text" class: log-like lines gzip -1 compresses about 3-5x.
var scaleWords = strings.Fields("INFO WARN DEBUG ERROR request response GET POST /api/v1/machines /api/v1/projects user=alice user=bob status=200 status=404 latency_ms= bytes= node-a node-b snapshot publication checkpoint resume suspend started finished queued retry ok failed upstream downstream cache hit miss the a of to and in is for on with")

// fillChunk writes the deterministic content of one chunk.
func fillChunk(t scaleTier, pub int, role string, index, chunks int64, buf []byte) {
	class := t.Profile
	if class == "mixed" {
		switch r := index % 10; {
		case r < 4:
			class = "random"
		case r < 7:
			class = "text"
		default:
			class = "zero"
		}
	}
	var seed [32]byte
	if index*100 < int64(t.SharedPct)*chunks {
		seed = tag("shared", t.Name, role, index)
	} else {
		seed = tag("unique", t.Name, pub, role, index)
	}
	switch class {
	case "zero":
		clear(buf)
	case "random":
		mrand.NewChaCha8(seed).Read(buf)
	case "text":
		r := mrand.New(mrand.NewChaCha8(seed))
		out := buf[:0]
		for len(out) < len(buf) {
			if r.IntN(12) == 0 {
				out = strconv.AppendInt(out, r.Int64N(1_000_000), 10)
			} else {
				out = append(out, scaleWords[r.IntN(len(scaleWords))]...)
			}
			if r.IntN(10) == 0 {
				out = append(out, '\n')
			} else {
				out = append(out, ' ')
			}
		}
		copy(buf, out[:len(buf)]) // out outgrows buf near the end; keep its prefix
	default:
		panic("unknown profile " + class)
	}
}

// synthDisk is a deterministic io.ReaderAt over generated chunks.
type synthDisk struct {
	tier   scaleTier
	pub    int
	role   string
	bytes  int64
	cached int64
	buf    []byte
}

func newSynthDisk(t scaleTier, pub int, role string, mib int64) *synthDisk {
	return &synthDisk{tier: t, pub: pub, role: role, bytes: mib << 20, cached: -1, buf: make([]byte, snapshotexport.ChunkBytes)}
}
func (d *synthDisk) chunks() int64 { return (d.bytes-1)/snapshotexport.ChunkBytes + 1 }
func (d *synthDisk) chunk(i int64) []byte {
	length := min(snapshotexport.ChunkBytes, d.bytes-i*snapshotexport.ChunkBytes)
	if d.cached != i {
		fillChunk(d.tier, d.pub, d.role, i, d.chunks(), d.buf[:length])
		d.cached = i
	}
	return d.buf[:length]
}
func (d *synthDisk) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for n < len(p) {
		if off+int64(n) >= d.bytes {
			return n, io.EOF
		}
		at := off + int64(n)
		c := d.chunk(at / snapshotexport.ChunkBytes)
		n += copy(p[n:], c[at%snapshotexport.ChunkBytes:])
	}
	return n, nil
}
func (d *synthDisk) sha256() string {
	h := sha256.New()
	for i := int64(0); i < d.chunks(); i++ {
		h.Write(d.chunk(i))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// countingBackend measures what verification asks of the store: object
// opens, payload bytes, and wall time spent inside Open and Read (time the
// verifier waits for the store rather than hashing or decoding).
type countingBackend struct {
	next   snapshotpublication.Backend
	delay  time.Duration
	opens  atomic.Int64
	bytes  atomic.Int64
	waitNS atomic.Int64
}

func (c *countingBackend) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error {
	return c.next.PutIfAbsent(ctx, key, body, size)
}
func (c *countingBackend) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	started := time.Now()
	if c.delay > 0 {
		time.Sleep(c.delay)
	}
	r, err := c.next.Open(ctx, key)
	c.waitNS.Add(int64(time.Since(started)))
	c.opens.Add(1)
	if err != nil {
		return r, err
	}
	return &countingReader{ReadCloser: r, c: c}, nil
}

type countingReader struct {
	io.ReadCloser
	c *countingBackend
}

func (r *countingReader) Read(p []byte) (int, error) {
	started := time.Now()
	n, err := r.ReadCloser.Read(p)
	r.c.waitNS.Add(int64(time.Since(started)))
	r.c.bytes.Add(int64(n))
	return n, err
}

type scaleEnv struct {
	endpoint, bucket, access, secret string
	dir, backendFile, cli            string
	identityID, identitySHA          string
	raw                              *s3.Client
	prefix                           string
}

func scaleEnvironment(t *testing.T) scaleEnv {
	t.Helper()
	e := scaleEnv{endpoint: os.Getenv(envEndpoint), bucket: os.Getenv(envBucket), access: os.Getenv(envAccessKey), secret: os.Getenv(envSecretKey), cli: os.Getenv("AGENTS_CLOUD_ARTIFACT_SCALE_CLI")}
	if e.endpoint == "" {
		t.Skip(envEndpoint + " not set")
	}
	if !strings.HasPrefix(e.endpoint, "http://127.0.0.1:") || e.bucket == "" || e.access == "" || e.secret == "" {
		t.Fatal("loopback S3 environment incomplete (endpoint, bucket and credentials required)")
	}
	e.prefix = "ops18-" + tagHex(12, time.Now().UnixNano())
	e.dir = privateDir(t)
	creds := filepath.Join(e.dir, "credentials.json")
	raw, _ := json.Marshal(map[string]string{"access_key_id": e.access, "secret_access_key": e.secret})
	writeSecret(t, creds, raw)
	file := publicationconfig.File{Destination: publicationconfig.Destination{Version: 1, ID: "ops18-store", Scope: "local", Endpoint: e.endpoint, Bucket: e.bucket, Prefix: e.prefix, Region: "us-east-1", AllowLoopbackHTTP: true, Contract: "s3-conditional-sha256-v1"}, CredentialsFile: creds}
	raw, _ = json.Marshal(file)
	e.backendFile = filepath.Join(e.dir, "publication-backend.json")
	writeSecret(t, e.backendFile, raw)
	identity, err := file.Destination.Identity()
	if err != nil {
		t.Fatal(err)
	}
	e.identityID, e.identitySHA = identity.ID, identity.ConfigSHA256
	e.raw = s3.New(s3.Options{Region: "us-east-1", BaseEndpoint: aws.String(e.endpoint), UsePathStyle: true, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: e.access, SecretAccessKey: e.secret, Source: "ops18"}, nil
	})})
	if _, err = e.raw.CreateBucket(context.Background(), &s3.CreateBucketInput{Bucket: aws.String(e.bucket)}); err != nil && !strings.Contains(err.Error(), "BucketAlreadyOwnedByYou") && !strings.Contains(err.Error(), "BucketAlreadyExists") {
		t.Fatal("create bucket failed")
	}
	return e
}

// purge deletes every object under this run's prefix and returns the stored
// bytes it removed.
func (e scaleEnv) purge(t *testing.T) (objects int, stored int64) {
	t.Helper()
	ctx := context.Background()
	var token *string
	for {
		out, err := e.raw.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(e.bucket), Prefix: aws.String(e.prefix + "/"), ContinuationToken: token})
		if err != nil {
			t.Fatal("list failed")
		}
		for _, o := range out.Contents {
			if _, err = e.raw.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(e.bucket), Key: o.Key}); err != nil {
				t.Fatal("delete failed")
			}
			objects++
			stored += aws.ToInt64(o.Size)
		}
		if !aws.ToBool(out.IsTruncated) {
			return objects, stored
		}
		token = out.NextContinuationToken
	}
}

type seeded struct {
	refs          []ArtifactReference
	logical       int64
	expectedBytes int64 // object payload bytes one full verification reads
	expectedGets  int64
	seconds       float64
}

func (e scaleEnv) seed(t *testing.T, tier scaleTier) seeded {
	t.Helper()
	var out seeded
	out.refs = make([]ArtifactReference, tier.Pubs)
	started := time.Now()
	var mu sync.Mutex
	var failure error
	work := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < min(4, tier.Pubs); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, store, err := publicationconfig.Load(e.backendFile)
			if err != nil {
				mu.Lock()
				failure = err
				mu.Unlock()
				for range work {
				}
				return
			}
			defer store.Close()
			engine, _ := snapshotpublication.New(store)
			for pub := range work {
				ref, bytes, gets, err := publishOne(engine, tier, pub, e)
				mu.Lock()
				if err != nil && failure == nil {
					failure = fmt.Errorf("publication %d: %w", pub, err)
				}
				out.refs[pub] = ref
				out.expectedBytes += bytes
				out.expectedGets += gets
				out.logical += (tier.RootMiB + tier.DataMiB) << 20
				mu.Unlock()
			}
		}()
	}
	for pub := 0; pub < tier.Pubs; pub++ {
		work <- pub
	}
	close(work)
	wg.Wait()
	if failure != nil {
		t.Fatal(failure)
	}
	out.seconds = time.Since(started).Seconds()
	return out
}

func publishOne(engine *snapshotpublication.Engine, tier scaleTier, pub int, e scaleEnv) (ArtifactReference, int64, int64, error) {
	root, data := newSynthDisk(tier, pub, "root", tier.RootMiB), newSynthDisk(tier, pub, "data", tier.DataMiB)
	spec := snapshotexport.SourceSpec{ProjectID: scaleProject, SnapshotID: tagHex(32, "snapshot", tier.Name, pub), SourceManifestSHA256: tagHex(64, "source", tier.Name, pub),
		Root: snapshotexport.DiskSpec{Bytes: root.bytes, SHA256: root.sha256()}, Data: snapshotexport.DiskSpec{Bytes: data.bytes, SHA256: data.sha256()}}
	id := tagHex(32, "publication", tier.Name, pub, e.prefix)
	ref := ArtifactReference{PublicationID: id, ProjectID: scaleProject, SnapshotID: spec.SnapshotID, State: "released", BackendID: e.identityID, BackendConfigSHA256: e.identitySHA, BackendScope: "local", Source: spec}
	ctx := context.Background()
	var payload, gets int64
	if tier.Version == 1 {
		p, err := engine.Publish(ctx, spec, id, root, data)
		if err != nil {
			return ref, 0, 0, err
		}
		raw, _ := p.Manifest.Canonical()
		payload, gets = int64(len(raw)), 1
		for _, d := range []snapshotexport.Disk{p.Manifest.Root, p.Manifest.Data} {
			for _, x := range d.Extents {
				if x.Encoding != "zero" {
					payload += x.Length
					gets++
				}
			}
		}
		ref.ManifestVersion, ref.ManifestFormat, ref.ManifestSHA256 = snapshotexport.Version, snapshotexport.Format, p.ManifestSHA256
		return ref, payload, gets, nil
	}
	p, err := engine.PublishV2(ctx, spec, id, snapshotexport.EncoderProfileV2, root, data)
	if err != nil {
		return ref, 0, 0, err
	}
	raw, _ := p.Manifest.Canonical()
	payload, gets = int64(len(raw)), 1
	for _, d := range []snapshotexport.DiskV2{p.Manifest.Root, p.Manifest.Data} {
		for _, x := range d.Extents {
			if x.Encoding != "zero" {
				payload += x.StoredBytes
				gets++
			}
		}
	}
	ref.ManifestVersion, ref.ManifestFormat, ref.ManifestSHA256 = snapshotexport.VersionV2, snapshotexport.FormatV2, p.ManifestSHA256
	return ref, payload, gets, nil
}

func rusage() syscall.Rusage {
	var r syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &r)
	return r
}
func cpuSeconds(a, b syscall.Rusage) (user, sys float64) {
	tv := func(t syscall.Timeval) float64 { return float64(t.Sec) + float64(t.Usec)/1e6 }
	return tv(b.Utime) - tv(a.Utime), tv(b.Stime) - tv(a.Stime)
}

// procKiB reads one "Name: N kB" field of /proc/self/status.
func procKiB(field string) int64 {
	raw, _ := os.ReadFile("/proc/self/status")
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, field+":") {
			n, _ := strconv.ParseInt(strings.Fields(line)[1], 10, 64)
			return n
		}
	}
	return -1
}
func loopbackRX() int64 {
	raw, _ := os.ReadFile("/sys/class/net/lo/statistics/rx_bytes")
	n, _ := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	return n
}

type inProcess struct {
	Seconds        float64 `json:"wall_s"`
	UserCPU        float64 `json:"user_cpu_s"`
	SysCPU         float64 `json:"sys_cpu_s"`
	Gets           int64   `json:"object_gets"`
	BytesRead      int64   `json:"object_bytes_read"`
	StoreWaitS     float64 `json:"store_wait_s"`
	PeakRSSMiB     float64 `json:"peak_rss_mib"`
	PeakHeapMiB    float64 `json:"peak_heap_objects_mib"`
	AllocatedMiB   float64 `json:"allocated_mib"`
	GCCycles       uint64  `json:"gc_cycles"`
	Verified       int     `json:"verified"`
	Failures       int     `json:"failures"`
	LogicalMiBSeen int64   `json:"logical_mib_reported"`
}

func (e scaleEnv) verifyInProcess(t *testing.T, tier scaleTier, set ArtifactSet) inProcess {
	t.Helper()
	opts, err := ArtifactVerifyConcurrency(tier.Concurrency)
	if err != nil {
		t.Fatal(err)
	}
	_, store, err := publicationconfig.LoadWith(e.backendFile, publicationconfig.LoadOptions{MaxConnections: opts.StoreConnections()})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	counter := &countingBackend{next: store, delay: time.Duration(tier.GetDelayMS) * time.Millisecond}
	backends := map[BackendKey]snapshotpublication.Backend{{e.identityID, e.identitySHA}: counter}
	samples := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/gc/heap/allocs:bytes"}, {Name: "/gc/cycles/total:gc-cycles"}}
	runtime.GC()
	debug.FreeOSMemory()
	os.WriteFile("/proc/self/clear_refs", []byte("5"), 0) // reset VmHWM to the current RSS
	metrics.Read(samples)
	alloc0, gc0 := samples[1].Value.Uint64(), samples[2].Value.Uint64()
	var peakHeap atomic.Uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			metrics.Read(s)
			if v := s[0].Value.Uint64(); v > peakHeap.Load() {
				peakHeap.Store(v)
			}
			select {
			case <-stop:
				return
			case <-tick.C:
			}
		}
	}()
	ru0 := rusage()
	started := time.Now()
	res, err := VerifyArtifactsWith(context.Background(), set, backends, opts)
	wall := time.Since(started).Seconds()
	ru1 := rusage()
	close(stop)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	metrics.Read(samples)
	user, sys := cpuSeconds(ru0, ru1)
	return inProcess{Seconds: wall, UserCPU: user, SysCPU: sys, Gets: counter.opens.Load(), BytesRead: counter.bytes.Load(), StoreWaitS: float64(counter.waitNS.Load()) / 1e9,
		PeakRSSMiB: float64(procKiB("VmHWM")) / 1024, PeakHeapMiB: float64(peakHeap.Load()) / (1 << 20), AllocatedMiB: float64(samples[1].Value.Uint64()-alloc0) / (1 << 20), GCCycles: samples[2].Value.Uint64() - gc0,
		Verified: res.Verified, Failures: len(res.Failures), LogicalMiBSeen: res.LogicalMiB}
}

type freshProcess struct {
	Seconds      float64 `json:"wall_s"`
	UserCPU      float64 `json:"user_cpu_s"`
	SysCPU       float64 `json:"sys_cpu_s"`
	MaxRSSMiB    float64 `json:"max_rss_mib"`
	LoopbackRXMi float64 `json:"loopback_rx_mib"`
	ReportedMS   int64   `json:"reported_duration_ms"`
	Verified     int     `json:"verified"`
	ExitCode     int     `json:"exit_code"`
}

// verifyCLI runs the real binary on a backup directory that references the
// tier, as an operator would: verify-backup --publication-backend.
func (e scaleEnv) verifyCLI(t *testing.T, refs []ArtifactReference, concurrency int) freshProcess {
	t.Helper()
	_, _, id := sourceKeys(t)
	dir := sealedBackup(t, "https://ops18.example", id, refs)
	var stdout, stderr bytes.Buffer
	cmd := exec.Command(e.cli, "verify-backup", "--backup", dir, "--publication-backend", e.backendFile, "--artifact-concurrency", strconv.Itoa(concurrency))
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	rx0 := loopbackRX()
	started := time.Now()
	err := cmd.Run()
	wall := time.Since(started).Seconds()
	rx1 := loopbackRX()
	var f freshProcess
	f.Seconds, f.LoopbackRXMi = wall, float64(rx1-rx0)/(1<<20)
	if cmd.ProcessState == nil {
		t.Fatal("verify-backup did not start", err)
	}
	f.ExitCode = cmd.ProcessState.ExitCode()
	if ru, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage); ok {
		f.UserCPU, f.SysCPU = cpuSeconds(syscall.Rusage{}, *ru)
		f.MaxRSSMiB = float64(ru.Maxrss) / 1024
	}
	var summary struct {
		Artifacts ArtifactVerification `json:"artifacts"`
	}
	if json.Unmarshal(stdout.Bytes(), &summary) == nil {
		f.ReportedMS, f.Verified = summary.Artifacts.Millis, summary.Artifacts.Verified
	}
	if err != nil {
		t.Errorf("verify-backup failed (exit %d): %s", f.ExitCode, strings.TrimSpace(stderr.String()))
	}
	return f
}

func TestArtifactVerificationScale(t *testing.T) {
	raw := os.Getenv("AGENTS_CLOUD_ARTIFACT_SCALE_PLAN")
	if raw == "" {
		t.Skip("AGENTS_CLOUD_ARTIFACT_SCALE_PLAN not set")
	}
	var plan []scaleTier
	if err := json.Unmarshal([]byte(raw), &plan); err != nil || len(plan) == 0 {
		t.Fatal("AGENTS_CLOUD_ARTIFACT_SCALE_PLAN must be a non-empty JSON array of tiers")
	}
	e := scaleEnvironment(t)
	t.Cleanup(func() { e.purge(t) })
	fmt.Printf("ARTIFACT-SCALE-HOST %s\n", mustJSON(map[string]any{"go": runtime.Version(), "gomaxprocs": runtime.GOMAXPROCS(0), "numcpu": runtime.NumCPU(), "sha_ni": cpuFlag("sha_ni"), "cpu_model": cpuModel()}))
	for _, tier := range plan {
		if tier.Version == 0 {
			tier.Version = 2
		}
		if tier.Concurrency == 0 {
			tier.Concurrency = DefaultArtifactVerifyConcurrency
		}
		if tier.Pubs <= 0 || tier.RootMiB <= 0 || tier.DataMiB <= 0 || tier.SharedPct < 0 || tier.SharedPct > 100 {
			t.Fatalf("tier %q is malformed", tier.Name)
		}
		fmt.Printf("ARTIFACT-SCALE-PHASE %s seed-start %d\n", tier.Name, time.Now().Unix())
		s := e.seed(t, tier)
		set := ArtifactSet{Version: 1, References: s.refs, Excluded: map[string]int{}}
		fmt.Printf("ARTIFACT-SCALE-PHASE %s verify-start %d\n", tier.Name, time.Now().Unix())
		in := e.verifyInProcess(t, tier, set)
		fmt.Printf("ARTIFACT-SCALE-PHASE %s verify-end %d\n", tier.Name, time.Now().Unix())
		row := map[string]any{"tier": tier, "logical_mib": s.logical >> 20, "expected_object_bytes": s.expectedBytes, "expected_gets": s.expectedGets, "seed_s": s.seconds, "in_process": in}
		if e.cli != "" && !tier.SkipCLI {
			runtime.GC()
			debug.FreeOSMemory()
			fmt.Printf("ARTIFACT-SCALE-PHASE %s cli-start %d\n", tier.Name, time.Now().Unix())
			row["fresh_process"] = e.verifyCLI(t, s.refs, tier.Concurrency)
			fmt.Printf("ARTIFACT-SCALE-PHASE %s cli-end %d\n", tier.Name, time.Now().Unix())
		}
		objects, stored := e.purge(t)
		row["stored_objects"], row["stored_bytes"] = objects, stored
		// Serial verification reads every publication's objects; with the
		// shared cache a stored object is read at least once and at most once
		// per referencing publication.
		exact := in.BytesRead == s.expectedBytes && in.Gets == s.expectedGets
		bounded := in.BytesRead <= s.expectedBytes && in.BytesRead >= stored && in.Gets <= s.expectedGets && in.Gets >= int64(objects)
		if in.Failures != 0 || in.Verified != tier.Pubs || (tier.Concurrency == 1 && !exact) || !bounded {
			t.Errorf("tier %s: verified %d/%d, failures %d, bytes %d (expected %d, stored %d), gets %d (expected %d, objects %d)", tier.Name, in.Verified, tier.Pubs, in.Failures, in.BytesRead, s.expectedBytes, stored, in.Gets, s.expectedGets, objects)
		}
		fmt.Printf("ARTIFACT-SCALE %s\n", mustJSON(row))
	}
}

func mustJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(raw)
}
func cpuFlag(flag string) bool {
	raw, _ := os.ReadFile("/proc/cpuinfo")
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "flags") {
			return strings.Contains(" "+line+" ", " "+flag+" ")
		}
	}
	return false
}
func cpuModel() string {
	raw, _ := os.ReadFile("/proc/cpuinfo")
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "model name") {
			if _, v, ok := strings.Cut(line, ":"); ok {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

// TestArtifactManifestBound measures the metadata side at the reference bound:
// CollectArtifacts over N published rows (what backup runs), the size of the
// artifacts.json backup writes for them, and whether VerifyBackup (the first
// step of verify-backup and restore) reads it back. Rows are seeded with
// session_replication_role=replica so foreign keys and fence triggers do not
// demand a full machine history; CHECK constraints still apply.
func TestArtifactManifestBound(t *testing.T) {
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("AGENTS_CLOUD_TEST_DATABASE_URL not set")
	}
	counts := []int{1000, 50000, maxArtifactReferences}
	if v := os.Getenv("AGENTS_CLOUD_ARTIFACT_BOUND_COUNTS"); v != "" {
		counts = nil
		for _, f := range strings.Split(v, ",") {
			n, err := strconv.Atoi(f)
			if err != nil || n <= 0 || n > maxArtifactReferences {
				t.Fatal("AGENTS_CLOUD_ARTIFACT_BOUND_COUNTS must list counts in 1..maxArtifactReferences")
			}
			counts = append(counts, n)
		}
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test database URL")
	}
	admin := stdlib.OpenDB(*cfg.Copy())
	defer admin.Close()
	ctx := context.Background()
	_, _, keys := sourceKeys(t)
	for _, n := range counts {
		schema := "ops18_bound_" + tagHex(12, n, time.Now().UnixNano())
		if _, err = admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
			t.Fatal(err)
		}
		c := cfg.Copy()
		c.RuntimeParams["search_path"] = schema
		db := stdlib.OpenDB(*c)
		db.SetMaxOpenConns(1)
		if err = migrations.Apply(ctx, db); err != nil {
			t.Fatal(err)
		}
		seedStarted := time.Now()
		if err = seedPublicationRows(ctx, db, n); err != nil {
			t.Fatal(err)
		}
		seedS := time.Since(seedStarted).Seconds()

		runtime.GC()
		debug.FreeOSMemory()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		started := time.Now()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		set, err := CollectArtifacts(ctx, tx, schema)
		tx.Rollback()
		collectS := time.Since(started).Seconds()
		runtime.ReadMemStats(&after)
		if err != nil {
			t.Fatal(err)
		}
		if len(set.References) != n {
			t.Fatalf("collected %d of %d references", len(set.References), n)
		}
		started = time.Now()
		dir := sealedBackup(t, "https://ops18.example", keys, set.References)
		writeS := time.Since(started).Seconds()
		info, err := os.Stat(filepath.Join(dir, artifactsFile))
		if err != nil {
			t.Fatal(err)
		}
		runtime.GC()
		debug.FreeOSMemory()
		var vb0, vb1 runtime.MemStats
		runtime.ReadMemStats(&vb0)
		started = time.Now()
		v, verr := VerifyBackup(dir)
		verifyS := time.Since(started).Seconds()
		runtime.ReadMemStats(&vb1)
		reason := ""
		if verr != nil {
			reason = verr.Error()
		}
		row := map[string]any{"references": n, "seed_s": seedS, "collect_s": collectS, "collect_alloc_mib": float64(after.TotalAlloc-before.TotalAlloc) / (1 << 20),
			"backup_write_s": writeS, "artifacts_json_bytes": info.Size(), "artifacts_json_bytes_per_ref": float64(info.Size()) / float64(n), "document_cap_bytes": maxArtifactsDocumentBytes,
			"verify_backup_s": verifyS, "verify_backup_alloc_mib": float64(vb1.TotalAlloc-vb0.TotalAlloc) / (1 << 20), "verify_backup_ok": verr == nil, "verify_backup_refusal": reason, "verified_references": len(v.Artifacts.References)}
		fmt.Printf("ARTIFACT-BOUND %s\n", mustJSON(row))
		// OPS-40: the read bound is derived from the write bound, so every
		// count backup collects verifies.
		if _, err := encodeArtifacts(set); err != nil || info.Size() > maxArtifactsDocumentBytes || verr != nil {
			t.Errorf("%d references: artifacts.json %d bytes (bound %d), encode error %v, VerifyBackup error %v", n, info.Size(), maxArtifactsDocumentBytes, err, verr)
		}
		db.Close()
		if _, err = admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Fatal(err)
		}
	}
}

// TestArtifactManifestBoundIdentifierLength writes artifacts.json for the
// shortest and the longest identifiers the reference validation accepts, at
// the counts where it crossed the old 64 MiB read cap (about 68,000 and 47,500)
// and at maxArtifactReferences. Since OPS-40 the read bound is derived from the
// write bound, so every count verifies. It needs no database or store:
// references are built directly and written as backup writes them.
func TestArtifactManifestBoundIdentifierLength(t *testing.T) {
	half := snapshotexport.MaxLogicalBytes / 2
	for _, c := range []struct {
		name             string
		project, backend string
		scope, format    string
		version          int
		diskBytes        int64
		counts           []int
	}{
		// 128-character project and backend IDs, the longest scope and format,
		// 12-digit disk sizes (root + data = MaxLogicalBytes).
		{"longest", strings.Repeat("p", 128), strings.Repeat("b", 128), "independent_unqualified", snapshotexport.FormatV2, snapshotexport.VersionV2, half, []int{47000, 48000, maxArtifactReferences}},
		// 1-character IDs, the shortest scope and format, 1-byte disks.
		{"shortest", "p", "b", "local", snapshotexport.Format, snapshotexport.Version, 1, []int{68000, 69000, maxArtifactReferences}},
	} {
		for _, n := range c.counts {
			refs := make([]ArtifactReference, n)
			for i := range refs {
				spec := snapshotexport.SourceSpec{ProjectID: c.project, SnapshotID: fmt.Sprintf("%032x", i), SourceManifestSHA256: strings.Repeat("a", 64),
					Root: snapshotexport.DiskSpec{Bytes: c.diskBytes, SHA256: strings.Repeat("b", 64)}, Data: snapshotexport.DiskSpec{Bytes: c.diskBytes, SHA256: strings.Repeat("c", 64)}}
				refs[i] = ArtifactReference{PublicationID: fmt.Sprintf("%032x", i), ProjectID: c.project, SnapshotID: spec.SnapshotID, State: "released", BackendID: c.backend,
					BackendConfigSHA256: strings.Repeat("d", 64), BackendScope: c.scope, ManifestVersion: c.version, ManifestFormat: c.format, ManifestSHA256: strings.Repeat("e", 64), Source: spec}
			}
			if err := refs[0].validate(); err != nil {
				t.Fatalf("%s: fixture reference rejected: %v", c.name, err)
			}
			dir := sealedBackup(t, "https://ops18.example", KeyIdentity{}, refs)
			info, err := os.Stat(filepath.Join(dir, artifactsFile))
			if err != nil {
				t.Fatal(err)
			}
			_, verr := VerifyBackup(dir)
			fmt.Printf("ARTIFACT-BOUND-IDS %s\n", mustJSON(map[string]any{"case": c.name, "references": n, "artifacts_json_bytes": info.Size(), "bytes_per_ref": float64(info.Size()) / float64(n), "document_cap_bytes": maxArtifactsDocumentBytes, "verify_backup_ok": verr == nil}))
			if info.Size() > maxArtifactsDocumentBytes || verr != nil {
				t.Errorf("%s %d: artifacts.json %d bytes (bound %d), VerifyBackup error %v", c.name, n, info.Size(), maxArtifactsDocumentBytes, verr)
			}
		}
	}
}

// seedPublicationRows inserts n restorable publications (verified result,
// remote reservation held) in one transaction.
func seedPublicationRows(ctx context.Context, db *sql.DB, n int) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		`SET LOCAL session_replication_role = replica`,
		`INSERT INTO snapshot_publications(id,operation_id,project_id,snapshot_id,node_id,backend_id,backend_config_sha256,backend_scope,source_manifest_sha256,source_spec,remote_mib,staging_mib,state,dispatch_started_at,manifest_version,manifest_format,encoder_profile)
 SELECT lpad(to_hex(g),32,'0'),'ops18-op-'||g,'project-'||(g%50),lpad(to_hex(g),32,'0'),'node-a','ops18-store',repeat('a',64),'local',encode(sha256(('src'||g)::bytea),'hex'),
  jsonb_build_object('ProjectID','project-'||(g%50),'SnapshotID',lpad(to_hex(g),32,'0'),'SourceManifestSHA256',encode(sha256(('src'||g)::bytea),'hex'),
   'Root',jsonb_build_object('Bytes',10737418240::bigint,'SHA256',encode(sha256(('root'||g)::bytea),'hex')),
   'Data',jsonb_build_object('Bytes',53687091200::bigint,'SHA256',encode(sha256(('data'||g)::bytea),'hex'))),
  1024,40,'released',clock_timestamp(),2,'raw-zero-gzip-v2','gzip-best-speed-go1.27.3-profile1'
 FROM generate_series(1,$1) g`,
		`INSERT INTO snapshot_publication_dispatch(publication_id,command,command_sha256,result,result_sha256,completion)
 SELECT lpad(to_hex(g),32,'0'),'{}',repeat('a',64),jsonb_build_object('manifest_sha256',encode(sha256(('manifest'||g)::bytea),'hex')),sha256(('result'||g)::bytea),'{}'
 FROM generate_series(1,$1) g`,
		`INSERT INTO snapshot_publication_reservations(publication_id,project_id,node_id,remote_mib,staging_mib,staging_released_at)
 SELECT lpad(to_hex(g),32,'0'),'project-'||(g%50),'node-a',1024,40,clock_timestamp() FROM generate_series(1,$1) g`,
	} {
		var args []any
		if strings.Contains(q, "$1") {
			args = []any{n}
		}
		if _, err = tx.ExecContext(ctx, q, args...); err != nil {
			return errors.New(strings.SplitN(q, "(", 2)[0] + ": " + err.Error())
		}
	}
	return tx.Commit()
}

// TestArtifactLargestManifest measures the per-publication metadata cost of
// verification at the format bound: a v2 manifest with MaxChunks compressed
// extents (1 TiB logical), looked up and validated as VerifyArtifacts does
// before it fetches the first chunk. Verification holds one such manifest at a
// time, so this is the memory that does not depend on the number of
// publications. It needs no store (an in-memory backend holds the manifest).
func TestArtifactLargestManifest(t *testing.T) {
	if os.Getenv("AGENTS_CLOUD_ARTIFACT_SCALE_PLAN") == "" && os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL") == "" {
		t.Skip("run with the OPS-18 measurement environment")
	}
	chunk := snapshotexport.ChunkBytes
	data := int64(snapshotexport.MaxChunks - 1)
	m := snapshotexport.ManifestV2{Version: snapshotexport.VersionV2, Format: snapshotexport.FormatV2, ChunkBytes: chunk, ProjectID: scaleProject, SnapshotID: tagHex(32, "max"), SourceManifestSHA256: tagHex(64, "max-source"),
		Root: snapshotexport.DiskV2{Bytes: chunk, SHA256: tagHex(64, "max-root")}, Data: snapshotexport.DiskV2{Bytes: data * chunk, SHA256: tagHex(64, "max-data")}}
	extent := func(role string, i int64) snapshotexport.ExtentV2 {
		return snapshotexport.ExtentV2{Role: role, Offset: i * chunk, Length: chunk, Encoding: "gzip", SHA256: tagHex(64, role, i), StoredSHA256: tagHex(64, "stored", role, i), StoredBytes: chunk/2 + i%1000}
	}
	m.Root.Extents = []snapshotexport.ExtentV2{extent("root", 0)}
	for i := int64(0); i < data; i++ {
		m.Data.Extents = append(m.Data.Extents, extent("data", i))
	}
	raw, err := m.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	spec := snapshotexport.SourceSpec{ProjectID: scaleProject, SnapshotID: m.SnapshotID, SourceManifestSHA256: m.SourceManifestSHA256, Root: snapshotexport.DiskSpec{Bytes: m.Root.Bytes, SHA256: m.Root.SHA256}, Data: snapshotexport.DiskSpec{Bytes: m.Data.Bytes, SHA256: m.Data.SHA256}}
	id := tagHex(32, "max-publication")
	backend := &memoryBackend{objects: map[string][]byte{"projects/" + scaleProject + "/publications/" + id + "/manifest-v1.json": raw}}
	engine, _ := snapshotpublication.New(backend)
	m = snapshotexport.ManifestV2{}
	runtime.GC()
	debug.FreeOSMemory()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	started := time.Now()
	p, err := engine.LookupVersioned(context.Background(), spec, id, snapshotexport.VersionV2)
	lookupS := time.Since(started).Seconds()
	if err != nil {
		t.Fatal(err)
	}
	started = time.Now()
	legacyErr := p.V2.Validate() // ReconstructV2 validates again (and builds the v1 view) before the first fetch
	validateS := time.Since(started).Seconds()
	runtime.ReadMemStats(&after)
	retained := after.HeapAlloc - before.HeapAlloc
	runtime.KeepAlive(p)
	fmt.Printf("ARTIFACT-MAX-MANIFEST %s\n", mustJSON(map[string]any{"extents": len(p.V2.Root.Extents) + len(p.V2.Data.Extents), "logical_bytes": p.V2.Root.Bytes + p.V2.Data.Bytes, "manifest_json_bytes": len(raw), "json_cap_bytes": snapshotexport.MaxJSONBytes,
		"lookup_s": lookupS, "validate_s": validateS, "allocated_mib": float64(after.TotalAlloc-before.TotalAlloc) / (1 << 20), "heap_after_mib": float64(retained) / (1 << 20), "validate_ok": legacyErr == nil}))
}
