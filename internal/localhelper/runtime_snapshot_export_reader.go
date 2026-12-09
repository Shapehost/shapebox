package localhelper

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"sync/atomic"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

// SnapshotExportReader adapts only the fixed aligned reads issued by Scan. It
// has no host path or arbitrary byte-range capability. The command/source must
// come from the verified root prepared receipt. Grants are refreshed for every
// chunk, while the command and publication identities remain unchanged.
type SnapshotExportReader struct {
	ctx         context.Context
	socket      string
	command     hostruntime.ExportCommand
	role        string
	size        int64
	refresh     func(context.Context) (executiongrant.Grant, error)
	expectedUID uint32
	reading     atomic.Bool
}

func NewSnapshotExportReader(ctx context.Context, socket string, c hostruntime.ExportCommand, role string, refresh func(context.Context) (executiongrant.Grant, error)) (*SnapshotExportReader, error) {
	return newSnapshotExportReader(ctx, socket, c, role, refresh, 0)
}
func newSnapshotExportReader(ctx context.Context, socket string, c hostruntime.ExportCommand, role string, refresh func(context.Context) (executiongrant.Grant, error), expectedUID uint32) (*SnapshotExportReader, error) {
	if ctx == nil || refresh == nil || !c.Valid() || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return nil, errors.New("invalid snapshot export reader")
	}
	var size int64
	switch role {
	case "root":
		size = c.Source.Root.Bytes
	case "data":
		size = c.Source.Data.Bytes
	default:
		return nil, errors.New("invalid snapshot export role")
	}
	return &SnapshotExportReader{ctx: ctx, socket: socket, command: c, role: role, size: size, refresh: refresh, expectedUID: expectedUID}, nil
}
func (r *SnapshotExportReader) ReadAt(p []byte, offset int64) (int, error) {
	if r == nil || r.ctx == nil {
		return 0, errors.New("invalid snapshot export reader")
	}
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	if offset < 0 || offset > r.size {
		return 0, errors.New("snapshot export range rejected")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if offset == r.size {
		return 0, io.EOF
	}
	if offset%snapshotexport.ChunkBytes != 0 {
		return 0, errors.New("snapshot export unaligned range")
	}
	length := r.size - offset
	if length > snapshotexport.ChunkBytes {
		length = snapshotexport.ChunkBytes
	}
	if int64(len(p)) != length {
		return 0, errors.New("snapshot export range length rejected")
	}
	if !r.reading.CompareAndSwap(false, true) {
		return 0, errors.New("snapshot export read already active")
	}
	defer r.reading.Store(false)
	grant, e := r.refresh(r.ctx)
	if e != nil {
		return 0, e
	}
	if e = r.ctx.Err(); e != nil {
		return 0, e
	}
	request := RuntimeSnapshotExportReadRequest{Command: r.command, Grant: grant, Role: r.role, Index: offset / snapshotexport.ChunkBytes}
	if e = runtimeSnapshotExportReadInto(r.ctx, r.socket, r.expectedUID, request, p); e != nil {
		return 0, e
	}
	return len(p), nil
}
