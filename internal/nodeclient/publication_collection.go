package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/snapshotstore"
)

// MultipartJanitor is implemented by storage adapters that can abort stale,
// installation-owned multipart uploads. It is optional.
type MultipartJanitor interface {
	AbortStaleMultipartUploads(context.Context, time.Duration) (snapshotstore.MultipartCleanup, error)
}

const (
	publicationMultipartMinAge   = 24 * time.Hour
	publicationMultipartInterval = 6 * time.Hour
)

func samePublicationBackend(a, b machines.PublicationBackend) bool {
	return a.ID == b.ID && a.ConfigSHA256 == b.ConfigSHA256 && a.Scope == b.Scope
}

// collectPublication executes at most one bounded run of one control-plane
// fenced collection. The plan arrives in bounded pages that must reassemble
// into exactly the plan digest every page names, so no request or response
// exceeds the node's 64 KiB bound however many protectors the plan has. The
// run resumes from durable progress the control plane recorded for that exact
// plan, and checkpoints its own progress there; a refused checkpoint stops all
// further deletion. Idempotent manifest-last deletion allows replay of the
// same plan after a lost reply. Callers hold publicationMu. Collection
// needs no journal record or local source. Only idle passes sweep multipart.
//
// The run is bounded by machines.PublicationCollectionRunLimit, measured from
// before the plan is requested. The control plane holds a longer lease from
// the hand-out, and reassigns a started collection to another node only after
// that lease expires, so this node's run cannot overlap another collector's.
// Monotonic and wall clocks both enforce PublicationCollectionReportReserve
// for the final report. The wall clock advances even while suspended.
func (c *Client) collectPublication(ctx context.Context, node string, settings publicationBackendSettings, idle bool) error {
	if !settings.Identity.Enabled || settings.Open == nil {
		return nil
	}
	// Plan fetch, slot contention and backend setup consume the same work
	// budget as deletion. Only reports can use the reserved tail of the run.
	start := time.Now()
	deleteBound := collectionWorkBudget(idle)
	wallDeadline := collectionWallClock().Round(0).Add(deleteBound)
	ctx, cancel := context.WithDeadline(ctx, start.Add(deleteBound+machines.PublicationCollectionReportReserve))
	defer cancel()
	work, stopWork := context.WithDeadline(ctx, start.Add(deleteBound))
	defer stopWork()
	var reply struct {
		Page *machines.PublicationCollectionPage `json:"collection_page"`
	}
	identity := settings.Identity
	request := struct {
		Backend           *machines.PublicationBackend `json:"backend"`
		Paged             bool                         `json:"paged"`
		CredentialRole    string                       `json:"credential_role,omitempty"`
		AccessKeyIDSHA256 string                       `json:"access_key_id_sha256,omitempty"`
	}{Backend: &identity, Paged: true, CredentialRole: settings.Role}
	if read := settings.accessKeyIDSHA256; read != nil {
		if err := work.Err(); err != nil {
			return err
		}
		digest, err := read()
		if err != nil || !machines.ValidPublicationCredentialRole(settings.Role) || !qualificationHex64.MatchString(digest) {
			// Neither the reader error nor a partial report may leave this process.
			return errors.New("publication credential report unavailable")
		}
		request.AccessKeyIDSHA256 = digest
	}
	if e := c.publicationPost(work, "collection-next", request, &reply); e != nil {
		return e
	}
	if reply.Page == nil {
		if !idle {
			return nil
		}
		return c.sweepPublicationMultipart(ctx, settings)
	}
	if reply.Page.NodeID != node || !samePublicationBackend(reply.Page.Backend, settings.Identity) {
		return errors.New("assigned publication collection binding mismatch")
	}
	run, e := c.fetchPublicationCollection(work, *reply.Page)
	if e != nil {
		return e
	}
	collection := run.Collection
	release, e := c.acquirePublicationTransfer(work)
	if e != nil {
		return e
	}
	defer release()
	if !collectionWallClock().Round(0).Before(wallDeadline) {
		return errCollectionRunExpired
	}
	backend, closeBackend, e := settings.Open(work)
	if e != nil {
		return errors.New("publication backend unavailable; collection retained")
	}
	if closeBackend != nil {
		defer closeBackend()
	}
	remover, ok := backend.(snapshotpublication.Remover)
	if !ok {
		return errors.New("publication backend cannot delete; collection retained")
	}
	if _, ok = backend.(snapshotpublication.Lister); collection.Plan.Sweep && !ok {
		return errors.New("publication backend cannot list; canceled upload debt retained")
	}
	engine, e := snapshotpublication.New(backend)
	if e != nil {
		return e
	}
	// Progress reports use the run context, which outlives the deletion
	// context by the report reserve.
	checkpoint := func(progress snapshotpublication.CollectionProgress) error {
		var ack struct {
			Progress snapshotpublication.CollectionProgress `json:"progress"`
			Replayed bool                                   `json:"replayed"`
		}
		report := machines.PublicationCollectionProgressReport{PublicationID: collection.PublicationID, TombstoneOperationID: collection.TombstoneOperationID, PlanSHA256: collection.PlanSHA256, Attempt: run.Attempt, Progress: progress}
		if e := c.publicationPost(ctx, "collection-progress", report, &ack); e != nil {
			return e
		}
		got, _ := json.Marshal(ack.Progress)
		want, _ := json.Marshal(progress)
		if !bytes.Equal(got, want) {
			return errors.New("publication collection progress acknowledgement mismatch")
		}
		return nil
	}
	report, e := engine.CollectRun(work, boundedCollectionRemover(remover, wallDeadline, collectionWallClock), collection.Plan, snapshotpublication.CollectionRun{From: run.Progress, Checkpoint: checkpoint})
	if e != nil {
		if errors.Is(e, snapshotpublication.ErrRetained) {
			return errors.New("publication collection retained uncertain references")
		}
		if snapshotpublication.IsCheckpointError(e) {
			return errors.New("publication collection progress refused; run stopped")
		}
		return errors.New("publication collection incomplete; progress recorded and tombstone retained")
	}
	result := machines.PublicationCollectionResult{PublicationID: collection.PublicationID, TombstoneOperationID: collection.TombstoneOperationID, PlanSHA256: collection.PlanSHA256, Report: report}
	if !result.ValidFor(collection) {
		return errors.New("publication collection report invalid")
	}
	var ack collectionAcknowledgement
	if e = c.publicationPost(ctx, "collection-complete", result, &ack); e != nil {
		return e
	}
	if !ack.matches(collection, result) {
		return errors.New("publication collection acknowledgement mismatch")
	}
	return nil
}

type collectionAcknowledgement struct {
	Tombstone machines.PublicationTombstone `json:"tombstone"`
	Replayed  bool                          `json:"replayed"`
}

// Both fresh and replayed completions must confirm the exact submitted result.
// Reassignment can leave the original publication node distinct from the collector.
func (a collectionAcknowledgement) matches(c machines.PublicationCollection, result machines.PublicationCollectionResult) bool {
	t := a.Tombstone
	return t.PublicationID == c.PublicationID && t.OperationID == c.TombstoneOperationID &&
		t.ProjectID == c.ProjectID && t.CollectorNodeID == c.NodeID &&
		t.RevokedAt == nil && t.RevokeOperationID == "" &&
		t.CollectedAt != nil && !t.CollectedAt.IsZero() &&
		t.Collection != nil && *t.Collection == result
}

// fetchPublicationCollection fetches the remaining pages of one hand-out in
// order and assembles them. Any discontinuity, or a plan that does not match
// the digest every page names, is refused before anything is deleted.
func (c *Client) fetchPublicationCollection(ctx context.Context, first machines.PublicationCollectionPage) (machines.PublicationCollectionRun, error) {
	run, err := machines.ReadPublicationCollection(first, func(i int) (machines.PublicationCollectionPage, error) {
		var reply struct {
			Page *machines.PublicationCollectionPage `json:"collection_page"`
		}
		request := machines.PublicationCollectionPageRequest{PublicationID: first.PublicationID, TombstoneOperationID: first.TombstoneOperationID, PlanSHA256: first.PlanSHA256, Attempt: first.Attempt, Index: i}
		if e := c.publicationPost(ctx, "collection-page", request, &reply); e != nil {
			return machines.PublicationCollectionPage{}, e
		}
		if reply.Page == nil {
			return machines.PublicationCollectionPage{}, machines.ErrInvalid
		}
		return *reply.Page, nil
	})
	if errors.Is(err, machines.ErrInvalid) {
		return machines.PublicationCollectionRun{}, errors.New("assigned publication collection binding mismatch")
	}
	return run, err
}

// collectionWallClock is replaced by tests to simulate a suspended host.
var collectionWallClock = time.Now

var errCollectionRunExpired = errors.New("publication collection run exceeded its wall-clock bound")

// wallClockRemover refuses every deletion once the run's wall-clock deadline
// has passed. Context deadlines use the monotonic clock, which on Linux does
// not advance while the host is suspended or its VM is paused. The control
// plane's reassignment lease runs on its own clock, so a collector that resumes
// after a long pause could otherwise keep deleting for a plan that another
// collector has since completed, after new uploads were admitted again. A
// request already signed before the pause is bounded by the provider's
// request-time skew check.
type wallClockRemover struct {
	remover  snapshotpublication.Remover
	deadline time.Time // wall clock only: no monotonic reading
	now      func() time.Time
}

func (r wallClockRemover) Delete(ctx context.Context, key string) error {
	if !r.now().Round(0).Before(r.deadline) {
		return errCollectionRunExpired
	}
	return r.remover.Delete(ctx, key)
}

// wallClockListingRemover keeps the Lister capability a sweep needs.
type wallClockListingRemover struct {
	wallClockRemover
	lister snapshotpublication.Lister
}

func (r wallClockListingRemover) List(ctx context.Context, prefix, startAfter string, limit int) ([]string, bool, error) {
	return r.lister.List(ctx, prefix, startAfter, limit)
}

func boundedCollectionRemover(remover snapshotpublication.Remover, deadline time.Time, now func() time.Time) snapshotpublication.Remover {
	bounded := wallClockRemover{remover: remover, deadline: deadline.Round(0), now: now}
	if lister, ok := remover.(snapshotpublication.Lister); ok {
		return wallClockListingRemover{wallClockRemover: bounded, lister: lister}
	}
	return bounded
}

// sweepPublicationMultipart aborts stale owned multipart uploads at a bounded
// cadence. Failure is retried at the next interval and never blocks publication.
func (c *Client) sweepPublicationMultipart(ctx context.Context, settings publicationBackendSettings) error {
	// A publisher credential has no multipart abort permission (design
	// §3.2): only collectors, and nodes that name no role, sweep.
	if settings.Role == machines.PublicationRolePublisher {
		return nil
	}
	now := time.Now()
	if !c.publicationMultipartSweep.IsZero() && now.Sub(c.publicationMultipartSweep) < publicationMultipartInterval {
		return nil
	}
	release, e := c.acquirePublicationTransfer(ctx)
	if e != nil {
		return e
	}
	defer release()
	// Only a backend attempt consumes the interval. A canceled waiter
	// never acquired the slot and must remain due on the next idle pass.
	c.publicationMultipartSweep = time.Now()
	backend, closeBackend, e := settings.Open(ctx)
	if e != nil {
		return errors.New("publication backend unavailable; multipart sweep deferred")
	}
	if closeBackend != nil {
		defer closeBackend()
	}
	janitor, ok := backend.(MultipartJanitor)
	if !ok {
		return nil
	}
	var sweep snapshotstore.MultipartCleanup
	if pager, ok := janitor.(interface {
		SweepMultipart(context.Context, time.Duration, *snapshotstore.MultipartCursor) (snapshotstore.MultipartCleanup, error)
	}); ok {
		sweep, e = pager.SweepMultipart(ctx, publicationMultipartMinAge, &c.publicationMultipartCursor)
	} else {
		c.publicationMultipartCursor = snapshotstore.MultipartCursor{}
		sweep, e = janitor.AbortStaleMultipartUploads(ctx, publicationMultipartMinAge)
	}
	if e != nil || sweep.Truncated {
		return errors.New("publication multipart sweep incomplete")
	}
	return nil
}

// While holding publicationMu with a pending upload, limit new work to
// one initial byte backoff interval. Retain the normal reporting tail
// so already completed deletes can still be checkpointed.
func collectionWorkBudget(idle bool) time.Duration {
	const normal = machines.PublicationCollectionRunLimit - machines.PublicationCollectionReportReserve
	if idle {
		return normal
	}
	return min(normal, publicationPublishBackoffBase)
}
