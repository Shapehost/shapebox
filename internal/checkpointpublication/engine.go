package checkpointpublication

import (
	"bytes"
	"context"
	"io"

	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Files keeps the four logical roles distinct. The caller owns all handles.
type Files[T any] struct{ Root, Data, Memory, State T }

type objectReader interface {
	Open(context.Context, string) (io.ReadCloser, error)
}

// readObject bounds both bytes and repeated empty reads. The underlying
// transport must interrupt blocked I/O on cancellation.
func readObject(ctx context.Context, b objectReader, key string, limit int64) ([]byte, error) {
	if key == "" {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r, err := b.Open(ctx, key)
	if err != nil {
		if r != nil {
			r.Close()
		}
		return nil, err
	}
	if r == nil {
		return nil, ErrInvalid
	}
	var out bytes.Buffer
	buf := make([]byte, 32<<10)
	for empty := 0; ; {
		if err = ctx.Err(); err != nil {
			break
		}
		n, readErr := r.Read(buf[:min(int64(len(buf)), limit+1-int64(out.Len()))])
		if n < 0 || n > len(buf) {
			err = ErrInvalid
			break
		}
		if int64(out.Len()+n) > limit {
			err = snapshotpublication.ErrConflict
			break
		}
		out.Write(buf[:n])
		if readErr != nil {
			if readErr != io.EOF {
				err = readErr
			}
			break
		}
		if n == 0 {
			empty++
			if empty >= 100 {
				err = io.ErrNoProgress
				break
			}
		} else {
			empty = 0
		}
	}
	closeErr := r.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func storeRole(second bool, role string) string {
	if !second {
		return role
	}
	if role == "root" {
		return "memory"
	}
	return "state"
}

// RestoreCheckpointPinned requires separate, fresh, exactly sized scratch
// outputs. Discard all four on error. Success authenticates bytes only and
// cannot authorize an import, claim, consumption or VM launch.
func RestoreCheckpointPinned(ctx context.Context, b objectReader, e Evidence, pin string, out Files[io.WriterAt]) error {
	if ctx == nil || b == nil || out.Root == nil || out.Data == nil || out.Memory == nil || out.State == nil || !publicationDigest.MatchString(pin) {
		return ErrInvalid
	}
	h, local, err := e.header()
	if err != nil {
		return err
	}
	raw, err := readObject(ctx, b, manifestKey(h.ProjectID, h.CheckpointID), snapshotexport.MaxJSONBytes)
	if err != nil {
		return err
	}
	m, err := DecodeManifest(raw, pin, e)
	if err != nil {
		return err
	}
	stored, err := readObject(ctx, b, localKey(h.ProjectID, h.CheckpointID), int64(len(local)))
	if err != nil {
		return err
	}
	if !bytes.Equal(local, stored) {
		return ErrInvalid
	}
	pairs, err := m.pairs(e)
	if err != nil {
		return err
	}
	for i, w := range [2][2]io.WriterAt{{out.Root, out.Data}, {out.Memory, out.State}} {
		err = snapshotexport.Reconstruct(ctx, pairs[i], w[0], w[1], func(ctx context.Context, c snapshotexport.Chunk) (io.ReadCloser, error) {
			key := chunkKey(m.ProjectID, m.CheckpointID, storeRole(i == 1, c.Extent.Role), c.Index, c.Extent.SHA256)
			if key == "" {
				return nil, ErrInvalid
			}
			return b.Open(ctx, key)
		})
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}
