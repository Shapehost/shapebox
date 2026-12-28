package decoderobserver

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

type acknowledgedWriter interface {
	io.WriterAt
	WriteAtWithAck([]byte, int64) (int, localhelper.RuntimePublicationRestoreWriteAck, error)
}

var _ acknowledgedWriter = (*localhelper.PublicationRestoreWriter)(nil)

type selectedWriter struct {
	acknowledgedWriter
	attempt *attempt
}

func (w selectedWriter) WriteAt(p []byte, off int64) (int, error) {
	a := w.attempt
	if off != a.session.selected.Index*snapshotexport.ChunkBytes || !a.active() {
		return w.acknowledgedWriter.WriteAt(p, off)
	}
	n, ack, err := w.WriteAtWithAck(p, off)
	a.record(func() error {
		if err != nil || n != len(p) || int64(n) != a.session.selected.Bytes {
			return errSession
		}
		return a.session.Write(ack)
	}, false)
	return n, err
}

type attempt struct {
	mu                            sync.Mutex
	session                       *Session
	failed, sealAttempted, closed bool
}

func (a *attempt) active() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return !a.closed && !a.failed
}

func (a *attempt) record(send func() error, seal bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || a.failed {
		return
	}
	// Even a malformed final reply can follow a complete Seal frame.
	a.sealAttempted = a.sealAttempted || seal
	a.failed = send() != nil
}

func (a *attempt) finish(passErr error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return errSession
	}
	a.closed = true
	out := a.session.wire.out
	// A failed journal sync may still have left a readable renamed file.
	// Invalidate a complete transcript before EOF. A failed write or close
	// also requires the caller to discard the observation independently.
	if !time.Now().Before(a.session.wire.deadline) {
		a.failed = true
	}
	if a.sealAttempted && (a.failed || passErr != nil) {
		_, _ = out.Write([]byte{'\n'})
	}
	if out.Close() != nil || passErr != nil || a.failed || !a.sealAttempted {
		return errSession
	}
	return nil
}

// Wrap consumes a fresh session for one serial reconciliation pass. Install
// the returned runtime for that pass and call finish with the pass error
// after the worker returns, including on failure. Finish closes the sending
// end. Require both finish and independent supervisor acceptance. The caller
// retains the reader. Do not mix direct session calls with wrapped operations.
//
// Observation is synchronous and may delay progress up to the stream
// deadline. It never replaces a helper result or retries a write.
func (s *Session) Wrap(base nodeclient.PublicationRestoreRuntime) (nodeclient.PublicationRestoreRuntime, func(error) error, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.next != "begin" || base.Begin == nil || base.Writer == nil || base.Seal == nil || base.Lookup == nil {
		return base, nil, errSession
	}
	// Transfer the remaining exchanges to a private session. Direct calls
	// on the original can no longer consume or inject a receipt.
	owned := &Session{wire: s.wire, next: s.next, spec: s.spec, selected: s.selected}
	s.next = ""
	a := &attempt{session: owned}
	matches := func(cmd machines.Command) bool {
		return cmd.OperationID == s.spec.Restore.OperationID && cmd.SHA256() == s.selected.CommandSHA256
	}
	observed := base
	observed.Begin = func(ctx context.Context, path string, cmd machines.Command, g executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
		status, err := base.Begin(ctx, path, cmd, g)
		if matches(cmd) {
			a.record(func() error {
				if err != nil {
					return err
				}
				return owned.Begin(status)
			}, false)
		}
		return status, err
	}
	observed.Writer = func(ctx context.Context, path string, cmd machines.Command, role string, refresh func(context.Context) (executiongrant.Grant, error)) (io.WriterAt, error) {
		w, err := base.Writer(ctx, path, cmd, role, refresh)
		if !matches(cmd) || role != s.selected.Role || !a.active() {
			return w, err
		}
		writer, ok := w.(acknowledgedWriter)
		if err != nil || !ok {
			a.record(func() error { return errSession }, false)
			return w, err
		}
		return selectedWriter{writer, a}, nil
	}
	observed.Seal = func(ctx context.Context, path string, cmd machines.Command, g executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
		status, err := base.Seal(ctx, path, cmd, g)
		if matches(cmd) {
			a.record(func() error {
				if err != nil {
					return err
				}
				return owned.Seal(status)
			}, true)
		}
		return status, err
	}
	return observed, a.finish, nil
}
