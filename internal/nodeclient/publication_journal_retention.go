package nodeclient

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
)

// Journal retention (SNP-33 progress). A terminal record (the control plane
// acknowledged the helper release of a verified upload or of a dispatched
// cancellation) needs no further node work. The node frees it only after the
// control plane confirms, with journal-retire, that the publication's outcome
// is settled with the exact helper release receipt the record holds. That
// confirmation is durable and fenced on the control plane: it never hands out
// or accepts node work for a retired publication again. Only then is the
// record unlinked, and the directory is synced before the slot counts as free.
//
// Crash safety: the only node-side durable step is the unlink. A death or
// power loss before the directory sync can leave the record in place; it is
// still terminal, and its next retirement is an exact replay. A record is
// never absent without a control-plane retirement.
const (
	// publicationJournalKeep is how many records the journal keeps before it
	// retires terminal ones, oldest first. The rest stay as local evidence.
	publicationJournalKeep = 512
	// publicationRetireBatch bounds retirement requests in one poll.
	publicationRetireBatch = 64
	// publicationRetireRetry spaces out a retirement the control plane refused.
	publicationRetireRetry = time.Hour
)

// publicationJournalSync makes namespace changes in the journal directory
// durable, through its descriptor. A variable only so the power-loss tests
// can observe each sync.
var publicationJournalSync = syncJournal

// errPublicationRetirementRefused marks a typed control-plane refusal of one
// record (it keeps the record and does not stop the batch).
var errPublicationRetirementRefused = errors.New("publication journal retirement refused")

func publicationTerminal(s publicationState) (machines.PublicationJournalRetirementRequest, time.Time, bool) {
	var in machines.PublicationJournalRetirementRequest
	switch {
	case s.Released != nil && s.HelperReleased != nil && s.Released.ReleasedAt != nil && s.CancelReleased == nil:
		in = machines.PublicationJournalRetirementRequest{PublicationID: s.Command.PublicationID, CommandSHA256: s.CommandSHA256, Outcome: "released", Receipt: *s.HelperReleased}
		return in, *s.Released.ReleasedAt, true
	case s.CancelReleased != nil && s.CancelHelperReleased != nil && s.CancelReleased.ReleasedAt != nil && s.Released == nil:
		in = machines.PublicationJournalRetirementRequest{PublicationID: s.Command.PublicationID, CommandSHA256: s.CommandSHA256, Outcome: "canceled", Receipt: *s.CancelHelperReleased}
		return in, *s.CancelReleased.ReleasedAt, true
	}
	return in, time.Time{}, false
}

type publicationRetirementCandidate struct {
	request machines.PublicationJournalRetirementRequest
	at      time.Time
}

// publicationRetirementCandidates returns the terminal records, oldest first
// by terminal time, then publication ID.
func publicationRetirementCandidates(records map[string]publicationState) []publicationRetirementCandidate {
	out := make([]publicationRetirementCandidate, 0, len(records))
	for _, s := range records {
		if in, at, ok := publicationTerminal(s); ok {
			out = append(out, publicationRetirementCandidate{in, at})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		return a.at.Before(b.at) || a.at.Equal(b.at) && a.request.PublicationID < b.request.PublicationID
	})
	return out
}

func (c *Client) publicationFault(point, id string) error {
	if c.publicationJournalFault == nil {
		return nil
	}
	return c.publicationJournalFault(point, id)
}

type publicationJournalObservation struct {
	records, retireRefused int
}

// PublicationJournalRecords reports, as of the last publication poll, how
// many records the publication journal holds and how many of them the
// control plane refused to retire within the last retry interval. ok is
// false before the first poll. A refused record is otherwise visible only as
// an incomplete publication iteration, so this is how an operator sees a
// refusal that persists (SNP-33).
func (c *Client) PublicationJournalRecords() (records, retireRefused int, ok bool) {
	v := c.publicationJournalObserved.Load()
	if v == nil {
		return 0, 0, false
	}
	return v.records, v.retireRefused, true
}

// retirePublications frees terminal records above publicationJournalKeep and
// removes them from records. A typed refusal keeps that record and moves on,
// so a record the control plane cannot settle never starves later ones; any
// other failure stops the batch. Called with publicationMu held.
func (c *Client) retirePublications(ctx context.Context, records map[string]publicationState) error {
	now := time.Now()
	if c.publicationRetireRefused == nil {
		c.publicationRetireRefused = map[string]time.Time{}
	}
	for id, at := range c.publicationRetireRefused {
		if _, ok := records[id]; !ok || now.Sub(at) >= publicationRetireRetry {
			delete(c.publicationRetireRefused, id)
		}
	}
	e := c.retirePublicationBatch(ctx, records, now)
	c.publicationJournalObserved.Store(&publicationJournalObservation{records: len(records), retireRefused: len(c.publicationRetireRefused)})
	return e
}

func (c *Client) retirePublicationBatch(ctx context.Context, records map[string]publicationState, now time.Time) error {
	excess := len(records) - publicationJournalKeep
	if excess <= 0 {
		return nil
	}
	var refused error
	attempts := 0
	for _, candidate := range publicationRetirementCandidates(records) {
		if excess == 0 || attempts == publicationRetireBatch {
			break
		}
		id := candidate.request.PublicationID
		if _, skip := c.publicationRetireRefused[id]; skip {
			continue
		}
		attempts++
		e := c.retirePublication(ctx, records[id], candidate.request)
		if errors.Is(e, errPublicationRetirementRefused) {
			c.publicationRetireRefused[id] = now
			refused = e
			continue
		}
		if e != nil {
			return e
		}
		delete(records, id)
		excess--
	}
	// A refusal is reported once, when it happens; the record stays.
	return refused
}

func (c *Client) retirePublication(ctx context.Context, s publicationState, in machines.PublicationJournalRetirementRequest) error {
	if e := c.publicationFault("retire-request", in.PublicationID); e != nil {
		return e
	}
	var reply struct {
		Retirement machines.PublicationJournalRetirement `json:"retirement"`
		Replayed   bool                                  `json:"replayed"`
	}
	if e := c.publicationPost(ctx, "journal-retire", in, &reply); e != nil {
		var typed *RequestError
		if errors.As(e, &typed) && (typed.Status == 400 || typed.Status == 403 || typed.Status == 404 || typed.Status == 409) {
			return errPublicationRetirementRefused
		}
		return e
	}
	if !reply.Retirement.ValidFor(in) {
		return errors.New("invalid publication journal retirement")
	}
	if e := c.publicationFault("retire-confirmed", in.PublicationID); e != nil {
		return e
	}
	return c.removePublication(s, in)
}

// removePublication unlinks a confirmed terminal record and syncs the
// directory. It re-reads the record first and refuses to remove anything but
// the exact terminal record that was confirmed.
//
// The record is re-read, unlinked and the directory fsynced below the
// journal's descriptor, opened beneath the pinned state directory (SEC-90).
func (c *Client) removePublication(s publicationState, in machines.PublicationJournalRetirementRequest) error {
	dir, e := openCommandJournal(filepath.Join(c.cfg.StateDirectory, "publications"))
	if e != nil {
		return e
	}
	defer dir.Close()
	return c.removePublicationAt(dir, s, in)
}

// removePublicationAt is removePublication below the journal descriptor.
func (c *Client) removePublicationAt(dir *os.File, s publicationState, in machines.PublicationJournalRetirementRequest) error {
	name := s.Command.PublicationID + ".json"
	raw, e := readFileStateAt(dir, name)
	if e != nil {
		return e
	}
	var current publicationState
	if decodeCommandFile(raw, &current) != nil || !validPublicationState(current) || current.CommandSHA256 != in.CommandSHA256 {
		return errors.New("publication journal record changed before retirement")
	}
	got, _, ok := publicationTerminal(current)
	if !ok || got.Outcome != in.Outcome || machines.PublicationReceiptSHA256(got.Receipt) != machines.PublicationReceiptSHA256(in.Receipt) {
		return errors.New("publication journal record changed before retirement")
	}
	if e = c.publicationFault("unlink", in.PublicationID); e != nil {
		return e
	}
	if e = unlinkJournalAt(dir, name); e != nil {
		return e
	}
	if e = c.publicationFault("unlinked", in.PublicationID); e != nil {
		return e
	}
	// The slot counts as free, and may be reused, only after this sync: an
	// unsynced unlink can come back after a power loss and overfill the
	// journal past publicationInboxLimit.
	if e = publicationJournalSync(dir); e != nil {
		return e
	}
	return c.publicationFault("synced", in.PublicationID)
}

// publicationInboxFullError carries the refused cancellation so the caller
// can report it; errors.Is matches errPublicationInboxFull.
type publicationInboxFullError struct {
	cancellation machines.PublicationCancellation
}

func (e *publicationInboxFullError) Error() string { return errPublicationInboxFull.Error() }
func (e *publicationInboxFullError) Is(target error) bool {
	return target == errPublicationInboxFull
}

// refusePublicationCancellation reports a cancellation the full journal
// could not record. The report changes nothing on the node; on the control
// plane the publication stays canceling and the refusal is operator-visible.
func (c *Client) refusePublicationCancellation(ctx context.Context, cancellation machines.PublicationCancellation, records int) error {
	in := machines.PublicationCancellationRefusalRequest{Cancellation: cancellation, Reason: "node_journal_full", JournalRecords: records}
	var reply struct {
		Refusal machines.PublicationCancellationRefusal `json:"refusal"`
	}
	if e := c.publicationPost(ctx, "cancellation-refused", in, &reply); e != nil {
		return e
	}
	v := reply.Refusal
	if v.PublicationID != cancellation.Command.PublicationID || v.CancelOperationID != cancellation.CancelOperationID || v.Reason != in.Reason {
		return errors.New("invalid publication cancellation refusal acknowledgement")
	}
	return nil
}

// flushNextPublication reports whether unfinished journal work exists.
// A verified result still takes priority over any byte retry.
func (c *Client) flushNextPublication(ctx context.Context, records map[string]publicationState, node string, settings publicationBackendSettings, runtime PublicationRuntime, socket string) (bool, error) {
	ids := make([]string, 0, len(records))
	for id := range records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	// Saved results always win, regardless of the previous probe position.
	pending := make([]string, 0, len(ids))
	for _, id := range ids {
		s := records[id]
		if s.Command.NodeID != node {
			return true, errors.New("publication node identity changed")
		}
		if s.Released != nil || s.CancelReleased != nil {
			continue
		}
		if s.Result != nil {
			return true, c.flushPublication(ctx, s, settings, runtime, socket)
		}
		pending = append(pending, id)
	}
	// Bound remote receipt and cancellation checks even for a full journal.
	// Resume after the last deferred probe on budget exhaustion. Never skip
	// a failed lookup, identity mismatch, or actual byte attempt.
	const probeLimit = 3
	start := sort.Search(len(pending), func(i int) bool { return pending[i] > c.publicationProbeAfter })
	var deferred error
	for i := 0; i < min(len(pending), probeLimit); i++ {
		id := pending[(start+i)%len(pending)]
		err := c.flushPublication(ctx, records[id], settings, runtime, socket)
		if err != errPublicationPublishDeferred {
			if deferred == nil {
				return true, err
			}
			return true, errors.Join(err, deferred)
		}
		deferred = err
		c.publicationProbeAfter = id
	}
	if deferred == nil {
		c.publicationProbeAfter = ""
		return false, nil
	}
	// Only exact byte deferrals reach here. A mixed pass (even a
	// successful attempt after a deferral) already returned above.
	// Keep admission blocked, but let one fenced collection progress.
	if ctx.Err() != nil {
		return true, errors.Join(deferred, ctx.Err())
	}
	return true, errors.Join(deferred, c.collectPublication(ctx, node, settings, false))
}
