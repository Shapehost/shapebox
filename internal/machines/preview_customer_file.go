//go:build unix

package machines

import (
	"context"

	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

// The operator supplies a trusted path and an independently retained pin.
// Hold the record and its parent through approval so replacing either
// invalidates the load even when the new record has the same digest.
func (s *Store) loadCustomerPreviewFile(ctx context.Context, scope previeworigin.CustomerScope, dashboard, shared string, authority customerAuthority, path string, pin [32]byte) (*CustomerPreview, error) {
	if s == nil || s.db == nil || pin == [32]byte{} {
		return nil, ErrConflict
	}
	file, err := openPairedPrivate(ctx, path, 1, guestpreview.MaxEnvelopeBytes)
	if err != nil {
		return nil, ErrConflict
	}
	defer file.close()
	raw := make([]byte, file.record.size)
	defer clear(raw)
	if n, err := file.file.ReadAt(raw, 0); err != nil || n != len(raw) || !file.intact() {
		return nil, ErrConflict
	}
	preview, err := s.loadCustomerPreview(ctx, scope, dashboard, shared, authority, raw, pin)
	if err != nil || !file.intact() || ctx.Err() != nil {
		return nil, ErrConflict
	}
	return preview, nil
}
