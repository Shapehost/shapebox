package nodeclient

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// PublicationRestoreFailureClass is the closed, secret-free cause of a failed
// publication restore (SNP-56 (b)). It never carries error text, object keys,
// backend settings or credentials; those stay out of the node journal.
type PublicationRestoreFailureClass string

const (
	PublicationRestoreIntegrityMismatch  PublicationRestoreFailureClass = "integrity_mismatch"
	PublicationRestoreStoreMissing       PublicationRestoreFailureClass = "store_missing"
	PublicationRestoreStoreUnreadable    PublicationRestoreFailureClass = "store_unreadable"
	PublicationRestoreBackendUnavailable PublicationRestoreFailureClass = "backend_unavailable"
	PublicationRestoreAuthority          PublicationRestoreFailureClass = "authority"
	PublicationRestoreHelper             PublicationRestoreFailureClass = "helper"
	PublicationRestoreControlPlane       PublicationRestoreFailureClass = "control_plane"
	PublicationRestoreAbortFailed        PublicationRestoreFailureClass = "abort"
	PublicationRestoreJournal            PublicationRestoreFailureClass = "journal"
	PublicationRestoreTimeout            PublicationRestoreFailureClass = "timeout"
	PublicationRestoreCanceled           PublicationRestoreFailureClass = "canceled"
	PublicationRestoreInternal           PublicationRestoreFailureClass = "internal"
)

func (k PublicationRestoreFailureClass) valid() bool {
	switch k {
	case PublicationRestoreIntegrityMismatch, PublicationRestoreStoreMissing, PublicationRestoreStoreUnreadable, PublicationRestoreBackendUnavailable, PublicationRestoreAuthority, PublicationRestoreHelper, PublicationRestoreControlPlane, PublicationRestoreAbortFailed, PublicationRestoreJournal, PublicationRestoreTimeout, PublicationRestoreCanceled, PublicationRestoreInternal:
		return true
	}
	return false
}

// PublicationRestoreFailure is one failed restore in a worker pass.
// OperationID is empty for a node-wide failure (inbox, journal audit).
// Attempt counts consecutive failures of this operation with this class, so a
// caller logs a cause once (Attempt == 1) however long the restore stays held.
// RetryAfter is the earliest import retry for this operation; zero means the
// next pass. Abort handling is never deferred.
//
// Counted is the control plane's running total of counted failures.
// Terminal reports a matching terminal class and count, not which request
// triggered the abort. Both stay zero until acknowledgement.
type PublicationRestoreFailure struct {
	OperationID string
	Class       PublicationRestoreFailureClass
	Attempt     int
	RetryAfter  time.Duration
	Counted     int
	Terminal    bool
}

func (f PublicationRestoreFailure) String() string {
	operation := "node"
	if f.OperationID != "" {
		operation = "invalid"
		if qualificationHex32.MatchString(f.OperationID) {
			operation = f.OperationID
		}
	}
	class := f.Class
	if !class.valid() {
		class = PublicationRestoreInternal
	}
	return fmt.Sprintf("operation=%s class=%s attempt=%d retry_after=%s", operation, class, f.Attempt, f.RetryAfter.Round(time.Second))
}

// Import retries back off per operation so a permanently corrupt publication
// is not read again from its first chunk on every 2 s pass, and so the
// node's other restores get import passes in between.
const (
	publicationRestoreBackoffBase = 15 * time.Second
	publicationRestoreBackoffMax  = 10 * time.Minute
)

func publicationRestoreBackoff(failures int) time.Duration {
	d := publicationRestoreBackoffBase
	for i := 1; i < failures && d < publicationRestoreBackoffMax; i++ {
		d *= 2
	}
	return min(d, publicationRestoreBackoffMax)
}

// publicationRestoreFailureRecord is in-memory only (guarded by
// publicationRestoreMu). It spaces out retries and de-duplicates logs; it is
// never authority, and a node-agent restart simply retries at once.
type publicationRestoreFailureRecord struct {
	class     PublicationRestoreFailureClass
	attempt   int
	imports   int
	notBefore time.Time
	// report is the failed import not yet acknowledged by the control plane
	// (SNP-56 (a)). A newer failure replaces it, so the control plane sees
	// only the latest attempt ID; a lost report or a restart only delays the
	// terminal count, never advances it.
	report *publicationRestoreReport
}

type publicationRestoreReport struct {
	attemptID string
	failure   PublicationRestoreFailure
}

var errPublicationRestorePin = errors.New("publication restore manifest pin differs")

// publicationRestoreStageError tags an error with the restore stage that
// produced it. The innermost tag wins.
type publicationRestoreStageError struct {
	class PublicationRestoreFailureClass
	err   error
}

func (e *publicationRestoreStageError) Error() string { return e.err.Error() }
func (e *publicationRestoreStageError) Unwrap() error { return e.err }

func restoreStage(class PublicationRestoreFailureClass, err error) error {
	if err == nil {
		return nil
	}
	var typed *publicationRestoreStageError
	if errors.As(err, &typed) {
		return err
	}
	return &publicationRestoreStageError{class: class, err: err}
}

// publicationRestoreHelperWriter tags scratch-write failures as helper
// failures, so they are not mistaken for store reads during reconstruction.
type publicationRestoreHelperWriter struct{ io.WriterAt }

func (w publicationRestoreHelperWriter) WriteAt(p []byte, off int64) (int, error) {
	n, err := w.WriterAt.WriteAt(p, off)
	return n, restoreStage(PublicationRestoreHelper, err)
}

func classifyPublicationRestore(err error, fallback PublicationRestoreFailureClass) PublicationRestoreFailureClass {
	var typed *publicationRestoreStageError
	switch {
	case errors.Is(err, snapshotexport.ErrIntegrity), errors.Is(err, snapshotpublication.ErrConflict), errors.Is(err, errPublicationRestorePin):
		return PublicationRestoreIntegrityMismatch
	case errors.Is(err, snapshotpublication.ErrNotFound):
		return PublicationRestoreStoreMissing
	case errors.Is(err, context.DeadlineExceeded):
		return PublicationRestoreTimeout
	case errors.Is(err, context.Canceled):
		return PublicationRestoreCanceled
	case errors.As(err, &typed) && typed.class.valid():
		return typed.class
	}
	return fallback
}

// publicationRestoreFailureError carries the typed failure; its text is the
// raw error and is never logged by the worker.
type publicationRestoreFailureError struct {
	failure PublicationRestoreFailure
	err     error
}

func (e *publicationRestoreFailureError) Error() string { return e.err.Error() }
func (e *publicationRestoreFailureError) Unwrap() error { return e.err }

func (c *Client) publicationRestoreTime() time.Time {
	if c.publicationRestoreClock != nil {
		return c.publicationRestoreClock()
	}
	return time.Now()
}

// publicationRestoreFailed records a failure under publicationRestoreMu. An
// import failure defers only that operation's next import.
func (c *Client) publicationRestoreFailed(id string, err error, fallback PublicationRestoreFailureClass, imported bool) *publicationRestoreFailureError {
	class := classifyPublicationRestore(err, fallback)
	if c.publicationRestoreFailures == nil {
		c.publicationRestoreFailures = map[string]*publicationRestoreFailureRecord{}
	}
	r := c.publicationRestoreFailures[id]
	if r == nil {
		r = &publicationRestoreFailureRecord{}
		c.publicationRestoreFailures[id] = r
	}
	if r.class != class {
		r.class, r.attempt = class, 0
	}
	r.attempt++
	failure := PublicationRestoreFailure{OperationID: id, Class: class, Attempt: r.attempt}
	if imported {
		r.imports++
		failure.RetryAfter = publicationRestoreBackoff(r.imports)
		r.notBefore = c.publicationRestoreTime().Add(failure.RetryAfter)
		r.report = nil
		if id != "" {
			var b [16]byte
			if _, e := rand.Read(b[:]); e == nil {
				r.report = &publicationRestoreReport{attemptID: hex.EncodeToString(b[:]), failure: failure}
			}
		}
	}
	return &publicationRestoreFailureError{failure: failure, err: err}
}

func (c *Client) publicationRestoreDeferred(id string, now time.Time) bool {
	r := c.publicationRestoreFailures[id]
	return r != nil && now.Before(r.notBefore)
}

// publicationRestoreFailuresOf returns every typed failure in err, in order.
func publicationRestoreFailuresOf(err error) []PublicationRestoreFailure {
	var out []PublicationRestoreFailure
	var walk func(error)
	walk = func(e error) {
		switch v := e.(type) {
		case nil:
		case *publicationRestoreFailureError:
			out = append(out, v.failure)
		case interface{ Unwrap() []error }:
			for _, inner := range v.Unwrap() {
				walk(inner)
			}
		case interface{ Unwrap() error }:
			walk(v.Unwrap())
		}
	}
	walk(err)
	if len(out) == 0 && err != nil {
		out = append(out, PublicationRestoreFailure{Class: classifyPublicationRestore(err, PublicationRestoreInternal), Attempt: 1})
	}
	return out
}

// flushPublicationRestoreReport sends the operation's pending failure report
// (SNP-56 (a)) and returns the original failure with its acknowledged count,
// or nil when nothing was acknowledged. A refusal (4xx: a control plane without the route, or a
// restore that is no longer unstarted) drops the report; a transport error or
// a 5xx keeps it for the next pass. Caller holds publicationRestoreMu.
func (c *Client) flushPublicationRestoreReport(ctx context.Context, command machines.Command) *PublicationRestoreFailure {
	r := c.publicationRestoreFailures[command.OperationID]
	if r == nil || r.report == nil {
		return nil
	}
	var reply machines.PublicationRestoreFailureState
	err := c.publicationRestoreAbortPost(ctx, "failure", machines.PublicationRestoreFailureReport{Version: 1, OperationID: command.OperationID, CommandSHA256: command.SHA256(), AttemptID: r.report.attemptID, Class: string(r.report.failure.Class)}, &reply)
	if err != nil {
		var refused *RequestError
		if errors.As(err, &refused) && !refused.Retryable {
			r.report = nil
		}
		return nil
	}
	f := r.report.failure
	r.report = nil
	return f.withAcknowledgement(reply)
}

func (f PublicationRestoreFailure) withAcknowledgement(reply machines.PublicationRestoreFailureState) *PublicationRestoreFailure {
	f.Counted = reply.TerminalFailures
	// A later, unrelated report can receive the frozen terminal state too.
	f.Terminal = reply.Terminal && f.Counted == machines.PublicationRestoreTerminalAttempts &&
		(f.Class == PublicationRestoreIntegrityMismatch || f.Class == PublicationRestoreStoreMissing) &&
		reply.LastClass == string(f.Class) && reply.TerminalClass == string(f.Class)
	return &f
}
