package checkpointpublication

import (
	"context"
	"encoding/json"
	"time"
)

// sealImportScratch verifies a fully journaled import under exclusive custody.
// The caller supplies a new local observation after all artifact reads and
// flushes, and atomically persists the record and progress against the pin.
// A lost acknowledgement must be resolved from independently pinned state.
func sealImportScratch(ctx context.Context, e Evidence, b ImportBinding, dcm, local []byte, obs ImportObservation, scratch importScratch, observe func(context.Context) (ImportObservation, time.Time, error), commit func(previous string, progress, record []byte) error) error {
	if observe == nil || commit == nil {
		return ErrImportIdentity
	}
	var current ImportObservation
	var at time.Time
	s, err := readImportScratch(ctx, e, b, dcm, local, obs, scratch, func() error {
		var err error
		current, at, err = observe(ctx)
		return err
	})
	if err != nil {
		return err
	}
	record, err := s.seal(b, current, at)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if scratch.Seal != nil {
		return nil
	}
	var p importProgress
	if err := json.Unmarshal(scratch.Progress, &p); err != nil {
		return err
	}
	p.SealSHA256 = sumBytes(record)
	raw, err := json.Marshal(p)
	if err != nil || len(raw) > maxImportRecordBytes {
		return ErrImportIdentity
	}
	return commit(scratch.ProgressSHA256, raw, record)
}
