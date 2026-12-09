package localhelper

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

func TestPublicationRestoreWriterRejectsRangeBeforeAuthorityOrIO(t *testing.T) {
	var grants atomic.Int32
	w := &PublicationRestoreWriter{ctx: context.Background(), socket: "/nonexistent/helper", size: snapshotexport.ChunkBytes + 1, refresh: func(context.Context) (executiongrant.Grant, error) {
		grants.Add(1)
		return executiongrant.Grant{}, errors.New("unexpected")
	}}
	for _, in := range []struct {
		off  int64
		size int
	}{{-1, 1}, {1, 1}, {snapshotexport.ChunkBytes + 1, 1}, {0, 1}, {snapshotexport.ChunkBytes, 2}, {0, 0}} {
		if _, err := w.WriteAt(make([]byte, in.size), in.off); err == nil {
			t.Fatal("invalid range accepted")
		}
	}
	if grants.Load() != 0 {
		t.Fatal("invalid ranges fetched authority")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w.ctx = ctx
	if _, err := w.WriteAt([]byte{1}, snapshotexport.ChunkBytes); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if grants.Load() != 0 {
		t.Fatal("canceled write fetched authority")
	}
}
