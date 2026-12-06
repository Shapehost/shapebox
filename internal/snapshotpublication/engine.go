// Package snapshotpublication publishes and verifies immutable snapshot objects
// through an injected backend. It owns no credentials, files, database state,
// source references or durable operation journal. Successful byte readback is
// not independent-storage or control-plane durability qualification.
package snapshotpublication

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"regexp"

	"github.com/ccycv/agents-cloud/internal/snapshotexport"
)

var (
	ErrNotFound = errors.New("snapshot publication object not found")
	ErrInvalid  = errors.New("invalid snapshot publication request")
	ErrConflict = errors.New("snapshot publication object conflicts with expected bytes")
)

// Backend implements one trusted installation namespace. PutIfAbsent atomically
// creates an immutable object or leaves the existing object untouched; it must
// never overwrite. It consumes body synchronously, at exactly size bytes, and
// must not retain body after returning. The engine supplies an io.ReadSeeker
// body, so adapters can retry/sign without allocating a second payload copy.
// Open returns ErrNotFound for absence.
// Objects must remain immutable/readable for their retention lifetime. Both
// calls and returned readers must honor ctx and bounded transport deadlines.
// An error from PutIfAbsent can be ambiguous; the engine reads the same key.
// Only the backend receives keys. Public engine callers supply identities.
type Backend interface {
	PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error
	Open(ctx context.Context, key string) (io.ReadCloser, error)
}

type Engine struct{ backend Backend }
type Publication struct {
	ID             string
	Manifest       snapshotexport.Manifest
	ManifestSHA256 string
}

func New(backend Backend) (*Engine, error) {
	if backend == nil {
		return nil, ErrInvalid
	}
	return &Engine{backend: backend}, nil
}

var idPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (e *Engine) request(ctx context.Context, spec snapshotexport.SourceSpec, id string) error {
	if e == nil || e.backend == nil || ctx == nil || spec.Validate() != nil || !idPattern.MatchString(id) {
		return ErrInvalid
	}
	return ctx.Err()
}
func chunkKey(project, digest string) string { return "projects/" + project + "/chunks/raw/" + digest }
func manifestKey(project, id string) string {
	return "projects/" + project + "/publications/" + id + "/manifest-v1.json"
}
func digest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func matches(m snapshotexport.Manifest, s snapshotexport.SourceSpec) bool {
	return m.ProjectID == s.ProjectID && m.SnapshotID == s.SnapshotID && m.SourceManifestSHA256 == s.SourceManifestSHA256 && m.Root.Bytes == s.Root.Bytes && m.Root.SHA256 == s.Root.SHA256 && m.Data.Bytes == s.Data.Bytes && m.Data.SHA256 == s.Data.SHA256
}

// Publish verifies every emitted raw object by bounded byte readback, and
// uploads only objects that do not already read back exactly. Only after
// both complete source disks verify does it conditionally publish the canonical
// manifest and read it back exactly. Errors leave only immutable staging objects
// or an uncertain final manifest; retry the SAME publication ID and source spec.
// There is no automatic retry loop, overwrite, deletion or reference release.
func (e *Engine) Publish(ctx context.Context, spec snapshotexport.SourceSpec, id string, root, data io.ReaderAt) (Publication, error) {
	var empty Publication
	if err := e.request(ctx, spec, id); err != nil {
		return empty, err
	}
	if root == nil || data == nil {
		return empty, ErrInvalid
	}
	m, err := snapshotexport.Scan(ctx, spec, root, data, func(ctx context.Context, c snapshotexport.Chunk, raw []byte) error {
		key := chunkKey(spec.ProjectID, c.Extent.SHA256)
		// Chunk keys are content-addressed and objects immutable, so a chunk
		// whose exact bytes already read back needs no PUT (SNP-57: a retried
		// publication must not re-send every stored chunk). Only that exact
		// readback skips the upload; absence or any other result uploads.
		if e.verifyObject(ctx, key, c.Extent.Length, c.Extent.SHA256) == nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		putErr := e.backend.PutIfAbsent(ctx, key, bytes.NewReader(raw), int64(len(raw)))
		if err := ctx.Err(); err != nil {
			return err
		}
		verifyErr := e.verifyObject(ctx, key, c.Extent.Length, c.Extent.SHA256)
		if verifyErr != nil {
			return errors.Join(putErr, verifyErr)
		}
		return nil // Exact readback resolves even an ambiguous failed PUT.
	})
	if err != nil {
		return empty, err
	}
	canonical, err := m.Canonical()
	if err != nil {
		return empty, err
	}
	if err = ctx.Err(); err != nil {
		return empty, err
	}
	key := manifestKey(spec.ProjectID, id)
	putErr := e.backend.PutIfAbsent(ctx, key, bytes.NewReader(canonical), int64(len(canonical)))
	if err = ctx.Err(); err != nil {
		return empty, err
	}
	result, raw, err := e.lookup(ctx, spec, id)
	if err != nil {
		return empty, errors.Join(putErr, err)
	}
	if !bytes.Equal(raw, canonical) {
		return empty, ErrConflict
	}
	return result, nil
}

// Lookup checks only immutable canonical manifest bytes and every expected
// binding. It does not assert that referenced objects exist or are intact.
func (e *Engine) Lookup(ctx context.Context, spec snapshotexport.SourceSpec, id string) (Publication, error) {
	if err := e.request(ctx, spec, id); err != nil {
		return Publication{}, err
	}
	p, _, err := e.lookup(ctx, spec, id)
	return p, err
}
func (e *Engine) lookup(ctx context.Context, spec snapshotexport.SourceSpec, id string) (Publication, []byte, error) {
	var empty Publication
	stream, err := e.backend.Open(ctx, manifestKey(spec.ProjectID, id))
	if err != nil {
		if stream != nil {
			stream.Close()
		}
		return empty, nil, err
	}
	if stream == nil {
		return empty, nil, ErrConflict
	}
	raw, err := io.ReadAll(io.LimitReader(&boundedReader{ctx: ctx, reader: stream}, snapshotexport.MaxJSONBytes+1))
	closeErr := stream.Close()
	if err != nil {
		return empty, nil, err
	}
	if closeErr != nil {
		return empty, nil, closeErr
	}
	if len(raw) > snapshotexport.MaxJSONBytes {
		return empty, nil, ErrConflict
	}
	m, err := snapshotexport.Decode(bytes.NewReader(raw))
	if err != nil {
		return empty, nil, ErrConflict
	}
	if !matches(m, spec) {
		return empty, nil, ErrConflict
	}
	canonical, err := m.Canonical()
	if err != nil || !bytes.Equal(canonical, raw) {
		return empty, nil, ErrConflict
	}
	if err = ctx.Err(); err != nil {
		return empty, nil, err
	}
	return Publication{ID: id, Manifest: m, ManifestSHA256: digest(raw)}, raw, nil
}

// Verify verifies the canonical manifest, every referenced chunk and both full
// logical disk hashes without allocating output disks. It does not publish or
// modify backend objects and grants no new control-plane execution authority.
func (e *Engine) Verify(ctx context.Context, spec snapshotexport.SourceSpec, id string) (Publication, error) {
	return e.RestoreToScratch(ctx, spec, id, discardOutput{}, discardOutput{})
}

// RestoreToScratch verifies before returning, writing zero extents explicitly.
// The caller supplies exclusively owned scratch outputs, sizes them exactly,
// and must discard/quarantine BOTH on any error. Fsync and ready publication
// remain caller responsibilities. No source machine filesystem is modified here.
func (e *Engine) RestoreToScratch(ctx context.Context, spec snapshotexport.SourceSpec, id string, root, data io.WriterAt) (Publication, error) {
	var empty Publication
	if err := e.request(ctx, spec, id); err != nil {
		return empty, err
	}
	if root == nil || data == nil {
		return empty, ErrInvalid
	}
	p, _, err := e.lookup(ctx, spec, id)
	if err != nil {
		return empty, err
	}
	err = snapshotexport.Reconstruct(ctx, p.Manifest, root, data, func(ctx context.Context, c snapshotexport.Chunk) (io.ReadCloser, error) {
		return e.backend.Open(ctx, chunkKey(spec.ProjectID, c.Extent.SHA256))
	})
	if err != nil {
		return empty, err
	}
	return p, nil
}

// RestorePinnedToScratch authenticates the canonical manifest against the
// control-plane pin before writing either output. It reconstructs from that
// single verified read and never refetches a potentially changed manifest.
func (e *Engine) RestorePinnedToScratch(ctx context.Context, spec snapshotexport.SourceSpec, id, manifestSHA256 string, root, data io.WriterAt) (Publication, error) {
	var empty Publication
	if err := e.request(ctx, spec, id); err != nil {
		return empty, err
	}
	if root == nil || data == nil || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(manifestSHA256) {
		return empty, ErrInvalid
	}
	p, _, err := e.lookup(ctx, spec, id)
	if err != nil {
		return empty, err
	}
	if p.ManifestSHA256 != manifestSHA256 {
		return empty, ErrConflict
	}
	err = snapshotexport.Reconstruct(ctx, p.Manifest, root, data, func(ctx context.Context, c snapshotexport.Chunk) (io.ReadCloser, error) {
		return e.backend.Open(ctx, chunkKey(spec.ProjectID, c.Extent.SHA256))
	})
	if err != nil {
		return empty, err
	}
	return p, nil
}

type discardOutput struct{}

func (discardOutput) WriteAt(b []byte, _ int64) (int, error) { return len(b), nil }

func (e *Engine) verifyObject(ctx context.Context, key string, size int64, want string) error {
	stream, err := e.backend.Open(ctx, key)
	if err != nil {
		if stream != nil {
			stream.Close()
		}
		return err
	}
	if stream == nil {
		return ErrConflict
	}
	h := sha256.New()
	buffer := make([]byte, 32768)
	n, err := io.CopyBuffer(h, io.LimitReader(&boundedReader{ctx: ctx, reader: stream}, size+1), buffer)
	closeErr := stream.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if n != size || hex.EncodeToString(h.Sum(nil)) != want {
		return ErrConflict
	}
	return ctx.Err()
}

// The transport must interrupt a blocked Read when ctx ends. This wrapper also
// checks between calls and bounds broken readers that repeatedly return (0,nil).
type boundedReader struct {
	ctx    context.Context
	reader io.Reader
	empty  int
}

func (r *boundedReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.reader.Read(b)
	if canceled := r.ctx.Err(); canceled != nil {
		return 0, canceled
	}
	if n < 0 || n > len(b) {
		return 0, ErrConflict
	}
	if n == 0 && err == nil {
		r.empty++
		if r.empty >= 100 {
			return 0, io.ErrNoProgress
		}
	} else {
		r.empty = 0
	}
	return n, err
}
