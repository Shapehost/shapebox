package snapshotpublication

import (
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"

	"github.com/shapehost/shapebox/internal/snapshotexport"
)

// PublicationV2 is explicit opt-in codec output. Existing Publication and all
// v1 entry points retain their prior meaning and canonical bytes.
type PublicationV2 struct {
	ID             string
	Manifest       snapshotexport.ManifestV2
	ManifestSHA256 string
}

// VersionedPublication contains exactly one manifest matching Version. It is
// engine data, not a change to the control-plane command or result wire format.
type VersionedPublication struct {
	ID             string
	Version        int
	ManifestSHA256 string
	V1             *snapshotexport.Manifest
	V2             *snapshotexport.ManifestV2
}

var manifestDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func versionedChunkKey(project string, e snapshotexport.ExtentV2) string {
	return "projects/" + project + "/chunks/" + e.Encoding + "/" + e.StoredSHA256
}
func matchesV2(m snapshotexport.ManifestV2, s snapshotexport.SourceSpec) bool {
	return m.ProjectID == s.ProjectID && m.SnapshotID == s.SnapshotID && m.SourceManifestSHA256 == s.SourceManifestSHA256 && m.Root.Bytes == s.Root.Bytes && m.Root.SHA256 == s.Root.SHA256 && m.Data.Bytes == s.Data.Bytes && m.Data.SHA256 == s.Data.SHA256
}

// PublishV2 requires an explicit supported encoder profile. Every stored object
// is read back at its one immutable key and checked in encoded AND decoded form;
// an object that already verifies there is not uploaded again.
// The manifest uses the SAME historical manifest-v1.json locator. That filename
// is a stable locator, not permission to reinterpret its contents as v1.
func (e *Engine) PublishV2(ctx context.Context, s snapshotexport.SourceSpec, id, encoderProfile string, root, data io.ReaderAt) (PublicationV2, error) {
	var empty PublicationV2
	if err := e.request(ctx, s, id); err != nil {
		return empty, err
	}
	if root == nil || data == nil || encoderProfile != snapshotexport.EncoderProfileV2 {
		return empty, ErrInvalid
	}
	m, err := snapshotexport.ScanV2(ctx, encoderProfile, s, root, data, func(ctx context.Context, c snapshotexport.ChunkV2, stored []byte) error {
		key := versionedChunkKey(s.ProjectID, c.Extent)
		// As in Publish: an object at its content-addressed key that already
		// verifies in encoded and decoded form is not uploaded again (SNP-57).
		if e.verifyStoredV2(ctx, key, c.Extent) == nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		putErr := e.backend.PutIfAbsent(ctx, key, bytes.NewReader(stored), int64(len(stored)))
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.verifyStoredV2(ctx, key, c.Extent); err != nil {
			return errors.Join(putErr, err)
		}
		return nil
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
	putErr := e.backend.PutIfAbsent(ctx, manifestKey(s.ProjectID, id), bytes.NewReader(canonical), int64(len(canonical)))
	if err = ctx.Err(); err != nil {
		return empty, err
	}
	result, raw, err := e.lookupVersioned(ctx, s, id, snapshotexport.VersionV2)
	if err != nil {
		return empty, errors.Join(putErr, err)
	}
	if !bytes.Equal(raw, canonical) {
		return empty, ErrConflict
	}
	return PublicationV2{ID: id, Manifest: *result.V2, ManifestSHA256: result.ManifestSHA256}, nil
}

// verifyStoredV2 reads one stored object back and checks it in encoded and
// decoded form against its extent. nil means the object is exact.
func (e *Engine) verifyStoredV2(ctx context.Context, key string, extent snapshotexport.ExtentV2) error {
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
	_, verifyErr := snapshotexport.DecodeChunkV2(ctx, extent, stream)
	closeErr := stream.Close()
	if verifyErr != nil || closeErr != nil {
		return errors.Join(verifyErr, closeErr)
	}
	return ctx.Err()
}

// LookupVersioned checks canonical metadata, never object availability. Version
// is required and no alternate locator, codec or metadata fallback is attempted.
func (e *Engine) LookupVersioned(ctx context.Context, s snapshotexport.SourceSpec, id string, version int) (VersionedPublication, error) {
	if err := e.request(ctx, s, id); err != nil {
		return VersionedPublication{}, err
	}
	p, _, err := e.lookupVersioned(ctx, s, id, version)
	return p, err
}
func (e *Engine) lookupVersioned(ctx context.Context, s snapshotexport.SourceSpec, id string, version int) (VersionedPublication, []byte, error) {
	var empty VersionedPublication
	if version == snapshotexport.Version {
		p, raw, err := e.lookup(ctx, s, id)
		if err != nil {
			return empty, nil, err
		}
		return VersionedPublication{ID: id, Version: version, ManifestSHA256: p.ManifestSHA256, V1: &p.Manifest}, raw, nil
	}
	if version != snapshotexport.VersionV2 {
		return empty, nil, ErrInvalid
	}
	stream, err := e.backend.Open(ctx, manifestKey(s.ProjectID, id))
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
	if err != nil || closeErr != nil {
		return empty, nil, errors.Join(err, closeErr)
	}
	if len(raw) > snapshotexport.MaxJSONBytes {
		return empty, nil, ErrConflict
	}
	m, err := snapshotexport.DecodeV2(bytes.NewReader(raw))
	if err != nil || !matchesV2(m, s) {
		return empty, nil, ErrConflict
	}
	canonical, err := m.Canonical()
	if err != nil || !bytes.Equal(raw, canonical) {
		return empty, nil, ErrConflict
	}
	if err = ctx.Err(); err != nil {
		return empty, nil, err
	}
	return VersionedPublication{ID: id, Version: version, ManifestSHA256: digest(raw), V2: &m}, raw, nil
}
func (e *Engine) reconstructVersioned(ctx context.Context, s snapshotexport.SourceSpec, p VersionedPublication, root, data io.WriterAt, o snapshotexport.Options) error {
	if o.Cache != nil {
		// Object keys are per project; a verified chunk may stand in only for
		// the same key on the same backend (the caller's scope). Appending
		// the project alone would mask a missing backend scope.
		if o.Scope == "" {
			return snapshotexport.ErrInvalid
		}
		o.Scope += "\x00projects/" + s.ProjectID
	}
	if p.Version == snapshotexport.Version {
		return snapshotexport.ReconstructWith(ctx, *p.V1, root, data, func(ctx context.Context, c snapshotexport.Chunk) (io.ReadCloser, error) {
			return e.backend.Open(ctx, chunkKey(s.ProjectID, c.Extent.SHA256))
		}, o)
	}
	return snapshotexport.ReconstructV2With(ctx, *p.V2, root, data, func(ctx context.Context, c snapshotexport.ChunkV2) (io.ReadCloser, error) {
		return e.backend.Open(ctx, versionedChunkKey(s.ProjectID, c.Extent))
	}, o)
}

// VerifyVersioned fully reads both disks without output allocation or mutation.
func (e *Engine) VerifyVersioned(ctx context.Context, s snapshotexport.SourceSpec, id string, version int) (VersionedPublication, error) {
	p, err := e.LookupVersioned(ctx, s, id, version)
	if err != nil {
		return VersionedPublication{}, err
	}
	if err = e.reconstructVersioned(ctx, s, p, discardOutput{}, discardOutput{}, snapshotexport.Options{}); err != nil {
		return VersionedPublication{}, err
	}
	return p, nil
}

// RestoreVersionedPinnedToScratch checks the one canonical manifest's version,
// source binding and control-plane digest BEFORE any output write. Reconstruction
// never refetches the manifest. As with v1, discard both scratch outputs on error.
func (e *Engine) RestoreVersionedPinnedToScratch(ctx context.Context, s snapshotexport.SourceSpec, id string, version int, manifestSHA256 string, root, data io.WriterAt) (VersionedPublication, error) {
	return e.RestoreVersionedPinnedToScratchWith(ctx, s, id, version, manifestSHA256, root, data, snapshotexport.Options{})
}

// RestoreVersionedPinnedToScratchWith is RestoreVersionedPinnedToScratch with
// reconstruction options. A cache Scope must identify this engine's backend;
// the engine adds the project. The backend must be safe for concurrent use
// when o.ReadAhead > 0 or the cache is shared with other reconstructions.
func (e *Engine) RestoreVersionedPinnedToScratchWith(ctx context.Context, s snapshotexport.SourceSpec, id string, version int, manifestSHA256 string, root, data io.WriterAt, o snapshotexport.Options) (VersionedPublication, error) {
	var empty VersionedPublication
	if root == nil || data == nil || !manifestDigestPattern.MatchString(manifestSHA256) {
		return empty, ErrInvalid
	}
	p, err := e.LookupVersioned(ctx, s, id, version)
	if err != nil {
		return empty, err
	}
	if p.ManifestSHA256 != manifestSHA256 {
		return empty, ErrConflict
	}
	if err = e.reconstructVersioned(ctx, s, p, root, data, o); err != nil {
		return empty, err
	}
	return p, nil
}

// VerifyVersionedPinned verifies both disks against a previously observed
// manifest. Refuse a changed manifest before opening any chunk.
func (e *Engine) VerifyVersionedPinned(ctx context.Context, s snapshotexport.SourceSpec, id string, version int, manifestSHA256 string) (VersionedPublication, error) {
	return e.RestoreVersionedPinnedToScratch(ctx, s, id, version, manifestSHA256, discardOutput{}, discardOutput{})
}
