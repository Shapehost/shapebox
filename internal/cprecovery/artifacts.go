package cprecovery

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// ArtifactReference is one remotely durable publication that the restored
// metadata may use for restore. The pinned manifest digest comes from the
// node-reported verified result recorded by the source control plane.
type ArtifactReference struct {
	PublicationID       string                    `json:"publication_id"`
	ProjectID           string                    `json:"project_id"`
	SnapshotID          string                    `json:"snapshot_id"`
	State               string                    `json:"state"`
	BackendID           string                    `json:"backend_id"`
	BackendConfigSHA256 string                    `json:"backend_config_sha256"`
	BackendScope        string                    `json:"backend_scope"`
	ManifestVersion     int                       `json:"manifest_version"`
	ManifestFormat      string                    `json:"manifest_format"`
	ManifestSHA256      string                    `json:"manifest_sha256"`
	Source              snapshotexport.SourceSpec `json:"source"`
}

// ArtifactSet is the complete artifact manifest of one backup. Excluded
// counts record publications that are not restorable (pending, canceled,
// awaiting remote cleanup, or "tombstoned") so an operator can see they were
// deliberately left out. A live deletion tombstone fences restore admission and
// its remote objects may be collected after the backup (or already be partly
// collected), so it is never a required artifact: verifying it could fail a
// correct restore. Revoking such a tombstone on a restored installation does
// not re-verify it; restore import still checks every digest.
type ArtifactSet struct {
	Version    int                 `json:"version"`
	References []ArtifactReference `json:"references"`
	Excluded   map[string]int      `json:"excluded_by_state"`
}

var (
	hex64          = regexp.MustCompile(`^[0-9a-f]{64}$`)
	publicationID  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	backendPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

const maxArtifactReferences = 100000

// CollectArtifacts reads the artifact manifest from one application schema in
// the caller's (normally repeatable-read, read-only) transaction.
func CollectArtifacts(ctx context.Context, tx *sql.Tx, schema string) (ArtifactSet, error) {
	return collectArtifacts(ctx, tx, schema)
}

func collectArtifacts(ctx context.Context, tx *sql.Tx, schema string) (ArtifactSet, error) {
	set := ArtifactSet{Version: 1, References: []ArtifactReference{}}
	excluded, err := walkArtifacts(ctx, tx, schema, func(r ArtifactReference) error {
		set.References = append(set.References, r)
		return nil
	})
	set.Excluded = excluded
	return set, err
}

// Reconcile the verified file with publications in the same transaction as
// the restored inventory. Index the existing references so a large restore
// never needs a second in-memory artifact manifest or matching row order.
func checkRestoredArtifacts(ctx context.Context, tx *sql.Tx, v VerifiedBackup) error {
	want := make(map[string]*ArtifactReference, len(v.Artifacts.References))
	for i := range v.Artifacts.References {
		r := &v.Artifacts.References[i]
		want[r.PublicationID] = r
	}
	mismatch := errors.New("restored artifact references differ from the backup")
	excluded, err := walkArtifacts(ctx, tx, v.Manifest.Source.Schema, func(r ArtifactReference) error {
		if ref := want[r.PublicationID]; ref == nil || *ref != r {
			return mismatch
		}
		delete(want, r.PublicationID)
		return nil
	})
	if err != nil && err != mismatch {
		return errors.New("restored artifact references unavailable")
	}
	if err != nil || len(want) != 0 || !maps.Equal(excluded, v.Artifacts.Excluded) || !maps.Equal(excluded, v.Manifest.Artifacts.Excluded) {
		return mismatch
	}
	return nil
}

func walkArtifacts(ctx context.Context, tx *sql.Tx, schema string, visit func(ArtifactReference) error) (map[string]int, error) {
	var count int
	q := func(t string) string { return pgx.Identifier{schema, t}.Sanitize() }
	rows, err := tx.QueryContext(ctx, `SELECT p.id,p.project_id,p.snapshot_id,p.state,p.backend_id,p.backend_config_sha256,p.backend_scope,p.manifest_version,p.manifest_format,p.source_spec::text,coalesce(d.result->>'manifest_sha256','')
 FROM `+q("snapshot_publications")+` p JOIN `+q("snapshot_publication_dispatch")+` d ON d.publication_id=p.id
 WHERE p.state IN ('verified','released') AND d.result IS NOT NULL
 AND EXISTS(SELECT 1 FROM `+q("snapshot_publication_reservations")+` r WHERE r.publication_id=p.id AND r.remote_released_at IS NULL)
 AND NOT EXISTS(SELECT 1 FROM `+q("snapshot_publication_cancellations")+` c WHERE c.publication_id=p.id)
 AND NOT EXISTS(SELECT 1 FROM `+q("snapshot_publication_tombstones")+` t WHERE t.publication_id=p.id AND t.revoked_at IS NULL)
 ORDER BY p.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r ArtifactReference
		var source string
		if err = rows.Scan(&r.PublicationID, &r.ProjectID, &r.SnapshotID, &r.State, &r.BackendID, &r.BackendConfigSHA256, &r.BackendScope, &r.ManifestVersion, &r.ManifestFormat, &source, &r.ManifestSHA256); err != nil {
			return nil, err
		}
		d := json.NewDecoder(bytes.NewReader([]byte(source)))
		d.DisallowUnknownFields()
		if err = d.Decode(&r.Source); err != nil {
			return nil, errors.New("publication source binding is malformed")
		}
		if err = r.validate(); err != nil {
			return nil, err
		}
		count++
		if count > maxArtifactReferences {
			return nil, errors.New("artifact reference count exceeds bound")
		}
		if err = visit(r); err != nil {
			return nil, err
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	states, err := tx.QueryContext(ctx, `SELECT CASE WHEN EXISTS(SELECT 1 FROM `+q("snapshot_publication_tombstones")+` t WHERE t.publication_id=p.id AND t.revoked_at IS NULL) THEN 'tombstoned' ELSE p.state END AS excluded,count(*) FROM `+q("snapshot_publications")+` p WHERE NOT (p.state IN ('verified','released')
 AND EXISTS(SELECT 1 FROM `+q("snapshot_publication_dispatch")+` d WHERE d.publication_id=p.id AND d.result IS NOT NULL)
 AND EXISTS(SELECT 1 FROM `+q("snapshot_publication_reservations")+` r WHERE r.publication_id=p.id AND r.remote_released_at IS NULL)
 AND NOT EXISTS(SELECT 1 FROM `+q("snapshot_publication_cancellations")+` c WHERE c.publication_id=p.id)
 AND NOT EXISTS(SELECT 1 FROM `+q("snapshot_publication_tombstones")+` t WHERE t.publication_id=p.id AND t.revoked_at IS NULL)) GROUP BY excluded`)
	if err != nil {
		return nil, err
	}
	defer states.Close()
	excluded := map[string]int{}
	for states.Next() {
		var state string
		var n int
		if err = states.Scan(&state, &n); err != nil {
			return nil, err
		}
		excluded[state] = n
	}
	return excluded, states.Err()
}

func (r ArtifactReference) validate() error {
	if !publicationID.MatchString(r.PublicationID) || !hex64.MatchString(r.ManifestSHA256) || !backendPattern.MatchString(r.BackendID) || !hex64.MatchString(r.BackendConfigSHA256) || (r.State != "verified" && r.State != "released") || (r.BackendScope != "local" && r.BackendScope != "independent_unqualified") {
		return errors.New("artifact reference identity is malformed")
	}
	if r.Source.Validate() != nil || r.Source.ProjectID != r.ProjectID || r.Source.SnapshotID != r.SnapshotID {
		return errors.New("artifact reference source binding is malformed")
	}
	switch {
	case r.ManifestVersion == snapshotexport.Version && r.ManifestFormat == "raw-zero-v1":
	case r.ManifestVersion == snapshotexport.VersionV2 && r.ManifestFormat == "raw-zero-gzip-v2":
	default:
		return errors.New("artifact reference manifest format is unsupported")
	}
	return nil
}

func (s ArtifactSet) validate() error {
	if s.Version != 1 || s.References == nil || len(s.References) > maxArtifactReferences {
		return errors.New("artifact manifest is malformed")
	}
	seen := map[string]bool{}
	for _, r := range s.References {
		if err := r.validate(); err != nil {
			return err
		}
		if seen[r.PublicationID] {
			return errors.New("artifact manifest repeats a publication")
		}
		seen[r.PublicationID] = true
	}
	return nil
}

// BackendKey binds verification to the exact backend identity recorded at
// publication time; a different bucket, prefix or endpoint has another digest.
type BackendKey struct{ ID, ConfigSHA256 string }

// ArtifactVerification is a sanitized summary; it never includes object keys,
// credentials or tenant payload.
type ArtifactVerification struct {
	References int            `json:"references"`
	Verified   int            `json:"verified"`
	LogicalMiB int64          `json:"logical_mib"`
	Failures   []ArtifactFail `json:"failures,omitempty"`
	Millis     int64          `json:"duration_ms"`
}
type ArtifactFail struct {
	PublicationID string `json:"publication_id"`
	Reason        string `json:"reason"`
}

type discard struct{}

func (discard) WriteAt(b []byte, _ int64) (int, error) { return len(b), nil }

// ArtifactVerifyOptions bounds the work VerifyArtifactsWith does at once. It
// never changes what is verified.
type ArtifactVerifyOptions struct {
	// Publications verified at once, 1..MaxArtifactVerifyPublications.
	Publications int
	// ReadAhead chunks per publication, 0..snapshotexport.MaxReadAhead.
	ReadAhead int
	// CacheChunks is the size of the run's shared cache of verified chunks,
	// 0..snapshotexport.MaxCacheChunks (8 MiB each).
	CacheChunks int
}

// MaxArtifactVerifyPublications bounds ArtifactVerifyOptions.Publications.
const MaxArtifactVerifyPublications = 16

// ArtifactVerifyConcurrency returns the options for --artifact-concurrency N:
// N publications at once, each reading two chunks ahead, with a 16-chunk
// shared cache. N = 1 is the strictly serial verification of earlier releases
// (one object GET at a time), for stores too slow for parallel GETs.
func ArtifactVerifyConcurrency(n int) (ArtifactVerifyOptions, error) {
	o := ArtifactVerifyOptions{Publications: n, ReadAhead: 2, CacheChunks: 16}
	if n == 1 {
		o.ReadAhead, o.CacheChunks = 0, 0
	}
	return o, o.validate()
}

// DefaultArtifactVerifyConcurrency is the --artifact-concurrency default.
const DefaultArtifactVerifyConcurrency = 4

func (o ArtifactVerifyOptions) validate() error {
	if o.Publications < 1 || o.Publications > MaxArtifactVerifyPublications || o.ReadAhead < 0 || o.ReadAhead > snapshotexport.MaxReadAhead || o.CacheChunks < 0 || o.CacheChunks > snapshotexport.MaxCacheChunks {
		return errors.New("artifact verification options are out of bounds")
	}
	return nil
}

// StoreConnections is the most object GETs these options keep in flight on one
// backend; size each store's connection pool to it so no GET waits for a
// connection inside its own request timeout.
func (o ArtifactVerifyOptions) StoreConnections() int {
	return o.Publications * (o.ReadAhead + 1)
}

// PayloadBoundBytes is the most live chunk payload memory these options hold:
// per publication (ReadAhead+1) slots, each with one logical and one encoded
// 8 MiB buffer and at most one cache entry that was evicted while the slot
// still uses it, plus the shared cache. Each in-flight publication also holds
// its manifest (at most snapshotexport.MaxJSONBytes of JSON, decoded).
func (o ArtifactVerifyOptions) PayloadBoundBytes() int64 {
	perSlot := int64(2)
	if o.CacheChunks > 0 {
		perSlot = 3
	}
	return snapshotexport.ChunkBytes * (int64(o.Publications)*int64(o.ReadAhead+1)*perSlot + int64(o.CacheChunks))
}

var errBackendNotSupplied = errors.New("backend identity not supplied")

// VerifyArtifacts verifies with the default concurrency.
func VerifyArtifacts(ctx context.Context, set ArtifactSet, backends map[BackendKey]snapshotpublication.Backend) (ArtifactVerification, error) {
	o, err := ArtifactVerifyConcurrency(DefaultArtifactVerifyConcurrency)
	if err != nil {
		return ArtifactVerification{References: len(set.References)}, err
	}
	return VerifyArtifactsWith(ctx, set, backends, o)
}

// VerifyArtifactsWith fully re-reads every referenced canonical manifest and
// every chunk, checks the manifest against the pinned control-plane digest,
// every chunk against its digests and both complete logical disk hashes.
// Missing backends, objects or digest mismatch are recorded as failures; the
// caller refuses unless Failures is empty.
//
// Up to o.Publications references are verified at once, but results are
// reported in reference order: Failures lists failing references in that
// order, and a cancellation is returned at the first reference (in order) it
// interrupted, with the counts of the references before it. A chunk shared by
// several publications may be read once and reused from the run's cache; its
// bytes still enter every referencing publication's full-disk digest.
// Backends must be safe for concurrent use.
func VerifyArtifactsWith(ctx context.Context, set ArtifactSet, backends map[BackendKey]snapshotpublication.Backend, o ArtifactVerifyOptions) (ArtifactVerification, error) {
	started := time.Now()
	out := ArtifactVerification{References: len(set.References)}
	if err := o.validate(); err != nil {
		return out, err
	}
	if err := set.validate(); err != nil {
		return out, err
	}
	engines := map[BackendKey]*snapshotpublication.Engine{}
	for k, b := range backends {
		e, err := snapshotpublication.New(b)
		if err != nil {
			return out, err
		}
		engines[k] = e
	}
	cache, err := snapshotexport.NewChunkCache(o.CacheChunks)
	if err != nil {
		return out, err
	}
	refs := set.References
	results := make([]error, len(refs))
	done := make([]bool, len(refs))
	// stop is the lowest index whose result ends the report (a cancellation);
	// references after it are not started.
	var stop atomic.Int64
	stop.Store(int64(len(refs)))
	verify := func(i int) error {
		r := refs[i]
		key := BackendKey{r.BackendID, r.BackendConfigSHA256}
		engine := engines[key]
		if engine == nil {
			return errBackendNotSupplied
		}
		opt := snapshotexport.Options{ReadAhead: o.ReadAhead}
		if cache != nil {
			opt.Cache, opt.Scope = cache, strconv.Itoa(len(key.ID))+":"+key.ID+"\x00"+key.ConfigSHA256
		}
		_, err := engine.RestoreVersionedPinnedToScratchWith(ctx, r.Source, r.PublicationID, r.ManifestVersion, r.ManifestSHA256, discard{}, discard{}, opt)
		return err
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(o.Publications, len(refs)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i] = verify(i)
				done[i] = true
				if isCancellation(results[i]) {
					for {
						current := stop.Load()
						if int64(i) >= current || stop.CompareAndSwap(current, int64(i)) {
							break
						}
					}
				}
			}
		}()
	}
feed:
	for i := range refs {
		if ctx.Err() != nil || int64(i) > stop.Load() {
			break
		}
		select {
		case jobs <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	for i, r := range refs {
		if !done[i] {
			if err := ctx.Err(); err != nil {
				return out, err
			}
			return out, context.Canceled
		}
		err := results[i]
		switch {
		case err == nil:
			out.Verified++
			out.LogicalMiB += (r.Source.Root.Bytes + r.Source.Data.Bytes) >> 20
		case errors.Is(err, errBackendNotSupplied):
			out.Failures = append(out.Failures, ArtifactFail{r.PublicationID, "backend identity not supplied"})
		case errors.Is(err, snapshotpublication.ErrNotFound):
			out.Failures = append(out.Failures, ArtifactFail{r.PublicationID, "manifest or chunk missing"})
		case isCancellation(err):
			return out, err
		default:
			out.Failures = append(out.Failures, ArtifactFail{r.PublicationID, "manifest, chunk or disk digest mismatch or unavailable"})
		}
	}
	out.Millis = time.Since(started).Milliseconds()
	return out, nil
}

func isCancellation(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}
