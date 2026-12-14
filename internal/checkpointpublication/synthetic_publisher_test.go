package checkpointpublication

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

func TestPublisherRequiresSyntheticMemoryBeforeFirstObject(t *testing.T) {
	e, in := publicationFixture()
	// The bytes and hash still match. A valid acknowledgement and the
	// expected digest do not permit an arbitrary source of guest memory.
	in.Memory = struct{ io.ReaderAt }{in.Memory}
	b := &fixtureStore{}
	if pin, err := PublishCheckpoint(t.Context(), b, e, in); err != ErrProtectionUnsupported || pin != "" || len(b.puts) != 0 {
		t.Fatalf("non-fixture reader returned %v with pin %q and %d PUTs", err, pin, len(b.puts))
	}
}

// A lost PUT acknowledgement is resolved only by reading the exact object.
// Do not compare against an input slice after handing it to the transport.
func publishObject(ctx context.Context, b snapshotpublication.Backend, key string, body []byte) error {
	if key == "" || len(body) == 0 {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	pin := sumBytes(body)
	putErr := b.PutIfAbsent(ctx, key, bytes.NewReader(body), int64(len(body)))
	raw, err := readObject(ctx, b, key, int64(len(body)))
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if putErr != nil {
			// An ambiguous write must not mask a separate verification
			// failure, including a wrapped immutable-object conflict.
			return errors.Join(putErr, err)
		}
		return err
	}
	if len(raw) != len(body) || sumBytes(raw) != pin {
		return snapshotpublication.ErrConflict
	}
	return ctx.Err()
}

// This plaintext prototype must stay in test code until encryption and
// key management are implemented. An acknowledgement cannot opt out.
// PublishCheckpoint verifies each sealed input against independent evidence,
// then writes the local manifest and finally the durable manifest. A failure
// may leave staged bytes. Only a successful result yields a manifest pin.
func PublishCheckpoint(ctx context.Context, b snapshotpublication.Backend, e Evidence, in Files[io.ReaderAt]) (string, error) {
	if ctx == nil || b == nil || in.Root == nil || in.Data == nil || in.Memory == nil || in.State == nil {
		return "", ErrInvalid
	}
	if _, ok := in.Memory.(syntheticRAM); !ok {
		return "", ErrProtectionUnsupported
	}
	m, local, err := e.header()
	if err != nil {
		return "", err
	}
	a := e.Local.Artifacts
	// An upload above the reservation limit must leave no orphan chunks.
	if uploadMiB(a) > uploadRowMaxMiB {
		return "", ErrUploadCapacity
	}
	for i, p := range []struct {
		first, second checkpoint.Artifact
		left, right   io.ReaderAt
	}{
		{a.Root, a.Data, in.Root, in.Data}, {a.Memory, a.State, in.Memory, in.State},
	} {
		spec := snapshotexport.SourceSpec{ProjectID: m.ProjectID, SnapshotID: m.CheckpointID, SourceManifestSHA256: m.LocalManifestSHA256,
			Root: snapshotexport.DiskSpec{Bytes: p.first.Bytes, SHA256: p.first.SHA256}, Data: snapshotexport.DiskSpec{Bytes: p.second.Bytes, SHA256: p.second.SHA256}}
		pair, err := snapshotexport.Scan(ctx, spec, p.left, p.right, func(ctx context.Context, c snapshotexport.Chunk, raw []byte) error {
			key := chunkKey(m.ProjectID, m.CheckpointID, storeRole(i == 1, c.Extent.Role), c.Index, c.Extent.SHA256)
			return publishObject(ctx, b, key, raw)
		})
		if err != nil {
			return "", err
		}
		if i == 0 {
			m.Artifacts.Root, m.Artifacts.Data = pair.Root, pair.Data
			continue
		}
		if m.Artifacts.Memory, err = relabel(pair.Root, "root", "memory"); err != nil {
			return "", err
		}
		if m.Artifacts.State, err = relabel(pair.Data, "data", "state"); err != nil {
			return "", err
		}
	}
	if _, err = m.pairs(e); err != nil {
		return "", err
	}
	raw, err := json.Marshal(m)
	if err != nil || len(raw) > snapshotexport.MaxJSONBytes {
		return "", ErrInvalid
	}
	if err = publishObject(ctx, b, localKey(m.ProjectID, m.CheckpointID), local); err != nil {
		return "", err
	}
	pin := sumBytes(raw)
	if err = publishObject(ctx, b, manifestKey(m.ProjectID, m.CheckpointID), raw); err != nil {
		return "", err
	}
	return pin, nil
}
