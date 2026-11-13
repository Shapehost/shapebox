package snapshotexport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
)

var ErrIntegrity = errors.New("snapshot publication integrity mismatch")

// SourceSpec is supplied from trusted sealed snapshot metadata, never derived
// from bytes provided by an upload or restore client.
type SourceSpec struct {
	ProjectID            string
	SnapshotID           string
	SourceManifestSHA256 string
	Root                 DiskSpec
	Data                 DiskSpec
}
type DiskSpec struct {
	Bytes  int64
	SHA256 string
}

type Chunk struct {
	Index  int
	Extent Extent
}

// EmitRaw must consume the borrowed buffer synchronously; its contents are
// overwritten on the next read. It must honor ctx and must not publish a
// manifest: Scan can still fail its final full-disk integrity check.
type EmitRaw func(ctx context.Context, chunk Chunk, data []byte) error

// FetchRaw returns the exact raw object stream, scoped by the caller to this
// manifest's project/publication. It and its reader must honor cancellation and
// impose transport deadlines. Reconstruct bounds reads and verifies exact size;
// callbacks cannot replace that byte verification with backend metadata.
type FetchRaw func(ctx context.Context, chunk Chunk) (io.ReadCloser, error)

// Validate rejects unbounded or malformed trusted source bindings before I/O.
func (s SourceSpec) Validate() error {
	if !projectPattern.MatchString(s.ProjectID) || !snapshotPattern.MatchString(s.SnapshotID) || !digestPattern.MatchString(s.SourceManifestSHA256) || !digestPattern.MatchString(s.Root.SHA256) || !digestPattern.MatchString(s.Data.SHA256) || s.Root.Bytes <= 0 || s.Root.Bytes > MaxLogicalBytes || s.Data.Bytes <= 0 || s.Data.Bytes > MaxLogicalBytes-s.Root.Bytes {
		return ErrInvalid
	}
	if (s.Root.Bytes-1)/ChunkBytes+1+(s.Data.Bytes-1)/ChunkBytes+1 > MaxChunks {
		return ErrInvalid
	}
	return nil
}

// Scan reads each source once, verifies its exact length and full digest, and
// returns a deterministic manifest only after both disks verify. Source readers
// must represent stable sealed files and honor the caller's bounded I/O policy.
// At most one 8 MiB payload buffer is held; manifest metadata is separately bound.
// Emitted objects from a failed scan are staging debris, not a publication.
func Scan(ctx context.Context, spec SourceSpec, root, data io.ReaderAt, emit EmitRaw) (Manifest, error) {
	var empty Manifest
	if ctx == nil || root == nil || data == nil || emit == nil {
		return empty, ErrInvalid
	}
	if err := spec.Validate(); err != nil {
		return empty, err
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	m := Manifest{Version: Version, Format: Format, ChunkBytes: ChunkBytes, ProjectID: spec.ProjectID, SnapshotID: spec.SnapshotID, SourceManifestSHA256: spec.SourceManifestSHA256}
	buffer := make([]byte, ChunkBytes)
	for _, item := range []struct {
		role  string
		spec  DiskSpec
		input io.ReaderAt
		disk  *Disk
	}{{"root", spec.Root, root, &m.Root}, {"data", spec.Data, data, &m.Data}} {
		item.disk.Bytes = item.spec.Bytes
		item.disk.SHA256 = item.spec.SHA256
		full := sha256.New()
		for offset, index := int64(0), 0; offset < item.spec.Bytes; index++ {
			if err := ctx.Err(); err != nil {
				return empty, err
			}
			length := ChunkBytes
			if remaining := item.spec.Bytes - offset; remaining < length {
				length = remaining
			}
			part := buffer[:length]
			n, err := item.input.ReadAt(part, offset)
			if err != nil && err != io.EOF {
				return empty, err
			}
			if n != len(part) {
				return empty, ErrIntegrity
			}
			if err = ctx.Err(); err != nil {
				return empty, err
			}
			full.Write(part)
			sum := sha256.Sum256(part)
			extent := Extent{Role: item.role, Offset: offset, Length: length, Encoding: "raw", SHA256: hex.EncodeToString(sum[:])}
			allZero := true
			for _, b := range part {
				if b != 0 {
					allZero = false
					break
				}
			}
			if allZero {
				extent.Encoding = "zero"
			} else if err = emit(ctx, Chunk{Index: index, Extent: extent}, part); err != nil {
				return empty, err
			}
			if err = ctx.Err(); err != nil {
				return empty, err
			}
			item.disk.Extents = append(item.disk.Extents, extent)
			offset += length
		}
		var extra [1]byte
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		n, err := item.input.ReadAt(extra[:], item.spec.Bytes)
		if n != 0 || err != io.EOF {
			return empty, ErrIntegrity
		}
		if !matchesDigest(full, item.spec.SHA256) {
			return empty, ErrIntegrity
		}
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if err := m.Validate(); err != nil {
		return empty, err
	}
	return m, nil
}

// Reconstruct writes both logical disks, including every zero extent, into
// caller-owned fresh scratch outputs. It never fsyncs, truncates or publishes.
// Callers must size the outputs exactly and discard/quarantine both on any
// error; successful return is byte-integrity evidence, not durable publication.
// Writers and fetch callbacks must honor cancellation and bounded I/O deadlines.
func Reconstruct(ctx context.Context, m Manifest, root, data io.WriterAt, fetch FetchRaw) error {
	if ctx == nil || root == nil || data == nil || fetch == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.Validate(); err != nil {
		return err
	}
	buffer := make([]byte, ChunkBytes)
	for _, item := range []struct {
		disk   Disk
		output io.WriterAt
	}{{m.Root, root}, {m.Data, data}} {
		full := sha256.New()
		for index, extent := range item.disk.Extents {
			if err := ctx.Err(); err != nil {
				return err
			}
			part := buffer[:extent.Length]
			if extent.Encoding == "zero" {
				clear(part)
			} else {
				stream, err := fetch(ctx, Chunk{Index: index, Extent: extent})
				if err != nil {
					if stream != nil {
						stream.Close()
					}
					return err
				}
				if stream == nil {
					return ErrIntegrity
				}
				err = readExactChunk(ctx, stream, part)
				closeErr := stream.Close()
				if err != nil {
					return err
				}
				if closeErr != nil {
					return closeErr
				}
			}
			sum := sha256.Sum256(part)
			if hex.EncodeToString(sum[:]) != extent.SHA256 {
				return ErrIntegrity
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			n, err := item.output.WriteAt(part, extent.Offset)
			if err != nil {
				return err
			}
			if n != len(part) {
				return io.ErrShortWrite
			}
			full.Write(part)
		}
		if !matchesDigest(full, item.disk.SHA256) {
			return ErrIntegrity
		}
	}
	return ctx.Err()
}
func matchesDigest(h hash.Hash, want string) bool { return hex.EncodeToString(h.Sum(nil)) == want }

func readExactChunk(ctx context.Context, reader io.Reader, part []byte) error {
	offset, empty := 0, 0
	for offset < len(part) {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := reader.Read(part[offset:])
		if canceled := ctx.Err(); canceled != nil {
			return canceled
		}
		if n < 0 || n > len(part)-offset {
			return ErrIntegrity
		}
		offset += n
		if err != nil {
			if err == io.EOF && offset == len(part) {
				return ctx.Err()
			}
			return ErrIntegrity
		}
		if n == 0 {
			empty++
			if empty >= 100 {
				return io.ErrNoProgress
			}
		} else {
			empty = 0
		}
	}
	var extra [1]byte
	for empty = 0; empty < 100; empty++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := reader.Read(extra[:])
		if canceled := ctx.Err(); canceled != nil {
			return canceled
		}
		if n != 0 {
			return ErrIntegrity
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return io.ErrNoProgress
}
