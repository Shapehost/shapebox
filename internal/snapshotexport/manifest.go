// Package snapshotexport defines the bounded disk-pair publication format.
// A valid manifest is metadata, not proof of uploaded or durable object bytes.
package snapshotexport

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
)

const (
	Version               = 1
	Format                = "raw-zero-v1"
	ChunkBytes      int64 = 8 << 20
	MaxLogicalBytes int64 = 1 << 40
	MaxChunks             = 131072
	MaxJSONBytes          = 32 << 20
)

var ErrInvalid = errors.New("invalid snapshot publication manifest")
var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var snapshotPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var projectPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

type Manifest struct {
	Version              int    `json:"version"`
	Format               string `json:"format"`
	ChunkBytes           int64  `json:"chunk_bytes"`
	ProjectID            string `json:"project_id"`
	SnapshotID           string `json:"snapshot_id"`
	SourceManifestSHA256 string `json:"source_manifest_sha256"`
	Root                 Disk   `json:"root"`
	Data                 Disk   `json:"data"`
}

type Disk struct {
	Bytes   int64    `json:"bytes"`
	SHA256  string   `json:"sha256"`
	Extents []Extent `json:"extents"`
}

type Extent struct {
	Role     string `json:"role"`
	Offset   int64  `json:"offset"`
	Length   int64  `json:"length"`
	Encoding string `json:"encoding"`
	SHA256   string `json:"sha256"`
}

// Validate checks the entire map before a caller allocates reconstruction space.
// Object and full-disk digests still require verification against actual bytes.
func (m Manifest) Validate() error {
	if m.Version != Version || m.Format != Format || m.ChunkBytes != ChunkBytes || !projectPattern.MatchString(m.ProjectID) || !snapshotPattern.MatchString(m.SnapshotID) || !digestPattern.MatchString(m.SourceManifestSHA256) {
		return ErrInvalid
	}
	if m.Root.Bytes <= 0 || m.Root.Bytes > MaxLogicalBytes || m.Data.Bytes <= 0 || m.Data.Bytes > MaxLogicalBytes-m.Root.Bytes || len(m.Root.Extents) > MaxChunks || len(m.Data.Extents) > MaxChunks-len(m.Root.Extents) {
		return ErrInvalid
	}
	zeroHashes := map[int64]string{}
	for _, item := range []struct {
		role string
		disk Disk
	}{{"root", m.Root}, {"data", m.Data}} {
		d := item.disk
		if !digestPattern.MatchString(d.SHA256) || int64(len(d.Extents)) != (d.Bytes-1)/ChunkBytes+1 {
			return ErrInvalid
		}
		var offset int64
		for _, e := range d.Extents {
			remaining := d.Bytes - offset
			length := ChunkBytes
			if remaining < length {
				length = remaining
			}
			if e.Role != item.role || e.Offset != offset || e.Length != length || length <= 0 || !digestPattern.MatchString(e.SHA256) || (e.Encoding != "raw" && e.Encoding != "zero") {
				return ErrInvalid
			}
			want, ok := zeroHashes[length]
			if !ok {
				want = zeroDigest(length)
				zeroHashes[length] = want
			}
			// Zero chunks have exactly one representation, independent of holes
			// in the backing filesystem. Nonzero content uses raw objects.
			if (e.Encoding == "zero") != (e.SHA256 == want) {
				return ErrInvalid
			}
			offset += length // length is bounded by the remaining validated disk length.
		}
		if offset != d.Bytes {
			return ErrInvalid
		}
	}
	return nil
}

func zeroDigest(length int64) string {
	hash := sha256.New()
	var zero [32768]byte
	for length > 0 {
		n := int64(len(zero))
		if length < n {
			n = length
		}
		hash.Write(zero[:n])
		length -= n
	}
	return hex.EncodeToString(hash.Sum(nil))
}

// Canonical returns the sole publication representation: fixed struct field
// order, ordered extents, decimal integers, and no insignificant whitespace.
func (m Manifest) Canonical() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(m)
	if err != nil || len(raw) > MaxJSONBytes {
		return nil, ErrInvalid
	}
	return raw, nil
}
func (m Manifest) SHA256() (string, error) {
	raw, err := m.Canonical()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Decode consumes at most MaxJSONBytes+1 bytes. Duplicate keys, unknown fields,
// trailing values and excessive JSON nesting are rejected, including duplicates
// whose last value would otherwise hide a different identity.
func Decode(reader io.Reader) (Manifest, error) {
	var m Manifest
	if reader == nil {
		return m, ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(reader, MaxJSONBytes+1))
	if err != nil {
		return m, err
	}
	if len(raw) > MaxJSONBytes {
		return m, ErrInvalid
	}
	scan := json.NewDecoder(bytes.NewReader(raw))
	scan.UseNumber()
	if err = uniqueValue(scan, 0); err != nil {
		return m, ErrInvalid
	}
	if _, err = scan.Token(); err != io.EOF {
		return m, ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&m); err != nil {
		return Manifest{}, ErrInvalid
	}
	if err = m.Validate(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

func uniqueValue(d *json.Decoder, depth int) error {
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
			fields = []string{"role", "offset", "length", "encoding", "sha256"}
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
			if err = uniqueValue(d, depth+1); err != nil {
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
			if err = uniqueValue(d, depth+1); err != nil {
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
