package snapshotexport

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"runtime"
)

const VersionV2 = 2
const FormatV2 = "raw-zero-gzip-v2"
const EncoderProfileV2 = "gzip-best-speed-go1.27.3-profile1"

type ManifestV2 struct {
	Version              int    `json:"version"`
	Format               string `json:"format"`
	ChunkBytes           int64  `json:"chunk_bytes"`
	ProjectID            string `json:"project_id"`
	SnapshotID           string `json:"snapshot_id"`
	SourceManifestSHA256 string `json:"source_manifest_sha256"`
	Root                 DiskV2 `json:"root"`
	Data                 DiskV2 `json:"data"`
}
type DiskV2 struct {
	Bytes   int64      `json:"bytes"`
	SHA256  string     `json:"sha256"`
	Extents []ExtentV2 `json:"extents"`
}
type ExtentV2 struct {
	Role         string `json:"role"`
	Offset       int64  `json:"offset"`
	Length       int64  `json:"length"`
	Encoding     string `json:"encoding"`
	SHA256       string `json:"sha256"`
	StoredSHA256 string `json:"stored_sha256"`
	StoredBytes  int64  `json:"stored_bytes"`
}
type ChunkV2 struct {
	Index  int
	Extent ExtentV2
}
type EmitV2 func(context.Context, ChunkV2, []byte) error
type FetchV2 func(context.Context, ChunkV2) (io.ReadCloser, error)

func checksum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func (m ManifestV2) legacy() Manifest {
	v := Manifest{Version: Version, Format: Format, ChunkBytes: m.ChunkBytes, ProjectID: m.ProjectID, SnapshotID: m.SnapshotID, SourceManifestSHA256: m.SourceManifestSHA256}
	for _, pair := range []struct {
		in  DiskV2
		out *Disk
	}{{m.Root, &v.Root}, {m.Data, &v.Data}} {
		pair.out.Bytes = pair.in.Bytes
		pair.out.SHA256 = pair.in.SHA256
		for _, e := range pair.in.Extents {
			enc := e.Encoding
			if enc == "gzip" {
				enc = "raw"
			}
			pair.out.Extents = append(pair.out.Extents, Extent{Role: e.Role, Offset: e.Offset, Length: e.Length, Encoding: enc, SHA256: e.SHA256})
		}
	}
	return v
}
func (m ManifestV2) Validate() error {
	if m.Version != VersionV2 || m.Format != FormatV2 || len(m.Root.Extents) > MaxChunks || len(m.Data.Extents) > MaxChunks-len(m.Root.Extents) {
		return ErrInvalid
	}
	for _, d := range []DiskV2{m.Root, m.Data} {
		for _, e := range d.Extents {
			switch e.Encoding {
			case "zero":
				if e.StoredBytes != 0 || e.StoredSHA256 != "" {
					return ErrInvalid
				}
			case "raw":
				if e.StoredBytes != e.Length || e.StoredSHA256 != e.SHA256 {
					return ErrInvalid
				}
			case "gzip":
				if e.StoredBytes <= 0 || e.StoredBytes >= e.Length || !digestPattern.MatchString(e.StoredSHA256) {
					return ErrInvalid
				}
			default:
				return ErrInvalid
			}
		}
	}
	return m.legacy().Validate()
}
func (m ManifestV2) Canonical() ([]byte, error) {
	if e := m.Validate(); e != nil {
		return nil, e
	}
	b, e := json.Marshal(m)
	if len(b) > MaxJSONBytes {
		return nil, ErrInvalid
	}
	return b, e
}
func (m ManifestV2) SHA256() (string, error) {
	b, e := m.Canonical()
	if e != nil {
		return "", e
	}
	return checksum(b), nil
}

// DecodeV2 preserves the legacy decoder's strict field/duplicate checks through
// a version-specific schema. It never changes Decode's accepted wire format.
func DecodeV2(r io.Reader) (ManifestV2, error) {
	var m ManifestV2
	if r == nil {
		return m, ErrInvalid
	}
	b, e := io.ReadAll(io.LimitReader(r, MaxJSONBytes+1))
	if e != nil {
		return m, e
	}
	if len(b) > MaxJSONBytes {
		return m, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if e = uniqueV2(d, 0); e != nil {
		return m, ErrInvalid
	}
	if _, e = d.Token(); e != io.EOF {
		return m, ErrInvalid
	}
	d = json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e = d.Decode(&m); e != nil {
		return ManifestV2{}, ErrInvalid
	}
	if e = m.Validate(); e != nil {
		return ManifestV2{}, e
	}
	return m, nil
}

var errEncodingLimit = errors.New("compressed candidate exceeds bound")

type cappedEncoding struct {
	ctx   context.Context
	b     []byte
	limit int
}

func (w *cappedEncoding) Write(p []byte) (int, error) {
	if e := w.ctx.Err(); e != nil {
		return 0, e
	}
	if len(p) > w.limit-len(w.b) {
		return 0, errEncodingLimit
	}
	w.b = append(w.b, p...)
	return len(p), nil
}

// EncodeChunkV2 returns borrowed raw data on fallback or an owned bounded gzip
// candidate. Only the pinned encoder can create new v2 representations.
func EncodeChunkV2(ctx context.Context, profile string, raw []byte) (string, []byte, error) {
	if ctx == nil || profile != EncoderProfileV2 || runtime.Version() != "go1.27.3" || len(raw) == 0 || int64(len(raw)) > ChunkBytes {
		return "", nil, ErrInvalid
	}
	return encodeChunkV2(ctx, raw)
}
func encodeChunkV2(ctx context.Context, raw []byte) (string, []byte, error) {
	if e := ctx.Err(); e != nil {
		return "", nil, e
	}
	zero := true
	for _, b := range raw {
		if b != 0 {
			zero = false
			break
		}
	}
	if zero {
		return "zero", nil, ctx.Err()
	}
	w := &cappedEncoding{ctx: ctx, limit: len(raw) - 1, b: make([]byte, 0, len(raw)-1)}
	z, e := gzip.NewWriterLevel(w, gzip.BestSpeed)
	if e != nil {
		return "", nil, e
	}
	z.Header.OS = 255
	for pos := 0; pos < len(raw) && e == nil; {
		end := pos + 32768
		if end > len(raw) {
			end = len(raw)
		}
		if e = ctx.Err(); e != nil {
			break
		}
		_, e = z.Write(raw[pos:end])
		pos = end
	}
	if e == nil {
		e = z.Close()
	} else {
		_ = z.Close()
	}
	if canceled := ctx.Err(); canceled != nil {
		return "", nil, canceled
	}
	if errors.Is(e, errEncodingLimit) {
		return "raw", raw, nil
	}
	if e != nil {
		return "", nil, e
	}
	return "gzip", w.b, nil
}

// DecodeChunkV2 consumes exactly the bounded encoded object and verifies both
// digests before returning bytes. The caller owns closing its input stream.
func DecodeChunkV2(ctx context.Context, e ExtentV2, r io.Reader) ([]byte, error) {
	if ctx == nil || e.Length <= 0 || e.Length > ChunkBytes || !digestPattern.MatchString(e.SHA256) {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if e.Encoding == "zero" {
		if e.StoredBytes != 0 || e.StoredSHA256 != "" || e.SHA256 != zeroDigest(e.Length) {
			return nil, ErrInvalid
		}
		return make([]byte, e.Length), nil
	}
	if r == nil || e.StoredBytes <= 0 || e.StoredBytes > ChunkBytes || !digestPattern.MatchString(e.StoredSHA256) {
		return nil, ErrInvalid
	}
	if e.Encoding == "raw" {
		if e.StoredBytes != e.Length || e.StoredSHA256 != e.SHA256 {
			return nil, ErrInvalid
		}
	} else if e.Encoding != "gzip" || e.StoredBytes >= e.Length {
		return nil, ErrInvalid
	}
	encoded := make([]byte, e.StoredBytes)
	if err := readExactChunk(ctx, r, encoded); err != nil {
		return nil, err
	}
	if checksum(encoded) != e.StoredSHA256 {
		return nil, ErrIntegrity
	}
	out := encoded
	if e.Encoding == "gzip" {
		source := bytes.NewReader(encoded)
		z, err := gzip.NewReader(source)
		if err != nil {
			return nil, ErrIntegrity
		}
		out = make([]byte, e.Length)
		if err = readGzipChunk(ctx, z, source, out); err != nil {
			return nil, err
		}
	}
	if checksum(out) != e.SHA256 {
		return nil, ErrIntegrity
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	return out, nil
}

func uniqueV2(d *json.Decoder, depth int) error {
	if depth > 8 {
		return ErrInvalid
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	if token == nil {
		return ErrInvalid
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		var fields []string
		switch depth {
		case 0:
			fields = []string{"version", "format", "chunk_bytes", "project_id", "snapshot_id", "source_manifest_sha256", "root", "data"}
		case 1:
			fields = []string{"bytes", "sha256", "extents"}
		case 3:
			fields = []string{"role", "offset", "length", "encoding", "sha256", "stored_sha256", "stored_bytes"}
		default:
			return ErrInvalid
		}
		allowed := map[string]bool{}
		for _, key := range fields {
			allowed[key] = true
		}
		seen := map[string]bool{}
		for d.More() {
			token, err = d.Token()
			if err != nil {
				return err
			}
			key, ok := token.(string)
			if !ok || seen[key] || !allowed[key] {
				return ErrInvalid
			}
			seen[key] = true
			if err = uniqueV2(d, depth+1); err != nil {
				return err
			}
		}
		if len(seen) != len(fields) {
			return ErrInvalid
		}
		token, err = d.Token()
		if err != nil || token != json.Delim('}') {
			return ErrInvalid
		}
	case '[':
		for d.More() {
			if err = uniqueV2(d, depth+1); err != nil {
				return err
			}
		}
		token, err = d.Token()
		if err != nil || token != json.Delim(']') {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

// ScanV2 is explicitly opt-in. Scan continues to produce only legacy manifests.
// Emit must synchronously consume the borrowed bytes and honor cancellation.
func ScanV2(ctx context.Context, profile string, s SourceSpec, root, data io.ReaderAt, emit EmitV2) (ManifestV2, error) {
	var empty ManifestV2
	if ctx == nil || emit == nil || profile != EncoderProfileV2 || runtime.Version() != "go1.27.3" {
		return empty, ErrInvalid
	}
	var extents [2][]ExtentV2
	old, err := Scan(ctx, s, root, data, func(ctx context.Context, c Chunk, raw []byte) error {
		enc, stored, e := EncodeChunkV2(ctx, profile, raw)
		if e != nil {
			return e
		}
		v := ExtentV2{Role: c.Extent.Role, Offset: c.Extent.Offset, Length: c.Extent.Length, Encoding: enc, SHA256: c.Extent.SHA256, StoredBytes: int64(len(stored)), StoredSHA256: checksum(stored)}
		role := 0
		if v.Role == "data" {
			role = 1
		}
		extents[role] = append(extents[role], v)
		return emit(ctx, ChunkV2{Index: c.Index, Extent: v}, stored)
	})
	if err != nil {
		return empty, err
	}
	m := ManifestV2{Version: VersionV2, Format: FormatV2, ChunkBytes: ChunkBytes, ProjectID: s.ProjectID, SnapshotID: s.SnapshotID, SourceManifestSHA256: s.SourceManifestSHA256}
	for role, pair := range []struct {
		in  Disk
		out *DiskV2
	}{{old.Root, &m.Root}, {old.Data, &m.Data}} {
		pair.out.Bytes = pair.in.Bytes
		pair.out.SHA256 = pair.in.SHA256
		next := 0
		for _, e := range pair.in.Extents {
			v := ExtentV2{Role: e.Role, Offset: e.Offset, Length: e.Length, Encoding: e.Encoding, SHA256: e.SHA256}
			if e.Encoding != "zero" {
				v = extents[role][next]
				next++
			}
			pair.out.Extents = append(pair.out.Extents, v)
		}
	}
	return m, m.Validate()
}

// ReconstructV2 verifies every stored object and both logical disks, writing
// through the same ordered reconstruction as the legacy format. Each byte is
// hashed once per digest it must match: a raw object's stored digest equals its
// logical digest (Validate), so it is hashed once plus the full-disk digest; a
// gzip object is hashed encoded, then decoded, then into the full-disk digest.
// Peak payload buffers are two chunks (16 MiB) per slot, plus codec state and
// bounded metadata.
func ReconstructV2(ctx context.Context, m ManifestV2, root, data io.WriterAt, fetch FetchV2) error {
	return ReconstructV2With(ctx, m, root, data, fetch, Options{})
}

// ReconstructV2With is ReconstructV2 with read-ahead and a verified-chunk cache
// (see Options). With ReadAhead > 0, fetch is called from several goroutines.
func ReconstructV2With(ctx context.Context, m ManifestV2, root, data io.WriterAt, fetch FetchV2, o Options) error {
	if ctx == nil || fetch == nil {
		return ErrInvalid
	}
	if e := m.Validate(); e != nil {
		return e
	}
	extent := func(c Chunk) ExtentV2 {
		if c.Extent.Role == "data" {
			return m.Data.Extents[c.Index]
		}
		return m.Root.Extents[c.Index]
	}
	return reconstruction{opt: o, load: func(ctx context.Context, c Chunk, part []byte, scratch *slotScratch) error {
		v := extent(c)
		stream, e := fetch(ctx, ChunkV2{Index: c.Index, Extent: v})
		if e != nil {
			if stream != nil {
				stream.Close()
			}
			return e
		}
		if stream == nil {
			return ErrIntegrity
		}
		e = loadV2(ctx, v, stream, part, scratch)
		closeErr := stream.Close()
		if e != nil {
			return e
		}
		return closeErr
	}, key: func(c Chunk) string {
		v := extent(c)
		return chunkCacheKey(o.Scope, v.Encoding, v.StoredSHA256, v.StoredBytes, v.Length, v.SHA256)
	}}.run(ctx, m.legacy(), root, data)
}

// loadV2 is DecodeChunkV2 for a validated manifest extent, without the logical
// digest (the caller checks it once) and with reused buffers. A raw object is
// read straight into part: its stored digest is its logical digest, so the
// caller's single check covers both. A gzip object's encoded bytes are checked
// against the stored digest before they are decoded.
func loadV2(ctx context.Context, v ExtentV2, r io.Reader, part []byte, s *slotScratch) error {
	if v.Encoding == "raw" {
		return readExactChunk(ctx, r, part)
	}
	if v.Encoding != "gzip" {
		return ErrInvalid
	}
	if int64(cap(s.encoded)) < v.StoredBytes {
		s.encoded = getBuffer()
	}
	encoded := s.encoded[:v.StoredBytes]
	if err := readExactChunk(ctx, r, encoded); err != nil {
		return err
	}
	sum := sha256.Sum256(encoded)
	if !hexEqual(sum[:], v.StoredSHA256) {
		return ErrIntegrity
	}
	s.source.Reset(encoded)
	var err error
	if s.gzip == nil {
		s.gzip, err = gzip.NewReader(&s.source)
	} else {
		err = s.gzip.Reset(&s.source)
	}
	if err != nil {
		return ErrIntegrity
	}
	return readGzipChunk(ctx, s.gzip, &s.source, part)
}

// Once the stored bytes have been fully read and verified, any decoder
// failure concerns the object itself. No transport reads remain.
func readGzipChunk(ctx context.Context, z *gzip.Reader, source *bytes.Reader, part []byte) error {
	z.Multistream(false)
	err := readExactChunk(ctx, z, part)
	closeErr := z.Close()
	if canceled := ctx.Err(); canceled != nil {
		return canceled
	}
	if err != nil || closeErr != nil || source.Len() != 0 {
		return ErrIntegrity
	}
	return nil
}
