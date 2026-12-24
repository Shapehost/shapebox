package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Collection plans are handed out in pages so that no node request or response
// exceeds the 64 KiB node bound, however many protectors a plan names. Each
// page repeats the plan's identity (tombstone, attempt, digest of the WHOLE
// plan) and carries a contiguous slice of its protectors. The node assembles
// the pages in order and recomputes the plan digest before it deletes anything.
const (
	// publicationCollectionPageBytes bounds the encoded protectors of one page.
	// Identity, target and progress (at most about 14 KiB, sweep window bitmap
	// included) stay well inside the 64 KiB response bound.
	publicationCollectionPageBytes = 32 << 10
	// MaxPublicationCollectionPages is reached only if every page held one
	// protector; real pages hold dozens.
	MaxPublicationCollectionPages = snapshotpublication.MaxCollectionProtectors + 1
)

// PublicationCollectionPage is one bounded page of the plan handed out to the
// collector for one attempt. Page 0 also carries the durable progress recorded
// for this exact plan by earlier attempts.
type PublicationCollectionPage struct {
	PublicationID        string                                  `json:"publication_id"`
	TombstoneOperationID string                                  `json:"tombstone_operation_id"`
	ProjectID            string                                  `json:"project_id"`
	NodeID               string                                  `json:"node_id"`
	Backend              PublicationBackend                      `json:"backend"`
	Attempt              int                                     `json:"attempt"`
	PlanSHA256           string                                  `json:"plan_sha256"`
	Index                int                                     `json:"index"`
	Pages                int                                     `json:"pages"`
	Offset               int                                     `json:"offset"`
	ProtectorCount       int                                     `json:"protector_count"`
	Target               snapshotpublication.ManifestRef         `json:"target"`
	Sweep                bool                                    `json:"sweep,omitempty"`
	Protectors           []snapshotpublication.ManifestRef       `json:"protectors"`
	Progress             *snapshotpublication.CollectionProgress `json:"progress,omitempty"`
}

// PublicationCollectionPageRequest fetches page Index (1..Pages-1) of the plan
// handed out for Attempt.
type PublicationCollectionPageRequest struct {
	PublicationID        string `json:"publication_id"`
	TombstoneOperationID string `json:"tombstone_operation_id"`
	PlanSHA256           string `json:"plan_sha256"`
	Attempt              int    `json:"attempt"`
	Index                int    `json:"index"`
}

// PublicationCollectionProgressReport records durable progress of the plan
// handed out for Attempt.
type PublicationCollectionProgressReport struct {
	PublicationID        string                                 `json:"publication_id"`
	TombstoneOperationID string                                 `json:"tombstone_operation_id"`
	PlanSHA256           string                                 `json:"plan_sha256"`
	Attempt              int                                    `json:"attempt"`
	Progress             snapshotpublication.CollectionProgress `json:"progress"`
}

// PublicationCollectionRun is an assembled hand-out: the exact plan, the
// attempt that authorizes pages and progress, and the progress to resume from.
type PublicationCollectionRun struct {
	Collection PublicationCollection
	Attempt    int
	Progress   snapshotpublication.CollectionProgress
}

func collectionPageStarts(protectors []snapshotpublication.ManifestRef) []int {
	starts, size := []int{0}, 0
	for i, ref := range protectors {
		raw, _ := json.Marshal(ref)
		n := len(raw) + 1
		if size+n > publicationCollectionPageBytes && i > starts[len(starts)-1] {
			starts, size = append(starts, i), 0
		}
		size += n
	}
	return starts
}

func collectionPage(c PublicationCollection, attempt int, starts []int, index int, progress *snapshotpublication.CollectionProgress) PublicationCollectionPage {
	end := len(c.Plan.Protectors)
	if index+1 < len(starts) {
		end = starts[index+1]
	}
	page := PublicationCollectionPage{PublicationID: c.PublicationID, TombstoneOperationID: c.TombstoneOperationID, ProjectID: c.ProjectID, NodeID: c.NodeID, Backend: c.Backend, Attempt: attempt, PlanSHA256: c.PlanSHA256, Index: index, Pages: len(starts), Offset: starts[index], ProtectorCount: len(c.Plan.Protectors), Target: c.Plan.Target, Sweep: c.Plan.Sweep, Protectors: append([]snapshotpublication.ManifestRef{}, c.Plan.Protectors[starts[index]:end]...)}
	if index == 0 {
		page.Progress = progress
	}
	return page
}

// PublicationCollectionPages splits one hand-out into its pages. Page 0
// carries progress.
func PublicationCollectionPages(c PublicationCollection, attempt int, progress *snapshotpublication.CollectionProgress) []PublicationCollectionPage {
	starts := collectionPageStarts(c.Plan.Protectors)
	pages := make([]PublicationCollectionPage, len(starts))
	for i := range starts {
		pages[i] = collectionPage(c, attempt, starts, i, progress)
	}
	return pages
}

func sameCollectionPageIdentity(a, b PublicationCollectionPage) bool {
	return a.PublicationID == b.PublicationID && a.TombstoneOperationID == b.TombstoneOperationID && a.ProjectID == b.ProjectID && a.NodeID == b.NodeID && a.Backend.ID == b.Backend.ID && a.Backend.ConfigSHA256 == b.Backend.ConfigSHA256 && a.Backend.Scope == b.Backend.Scope && a.Attempt == b.Attempt && a.PlanSHA256 == b.PlanSHA256 && a.Pages == b.Pages && a.ProtectorCount == b.ProtectorCount && a.Target == b.Target && a.Sweep == b.Sweep
}

// AssemblePublicationCollection verifies that pages are the complete, ordered,
// contiguous pages of one hand-out and that they reassemble into exactly the
// plan whose digest every page names. Nothing may be deleted on any doubt.
func AssemblePublicationCollection(pages []PublicationCollectionPage) (PublicationCollectionRun, error) {
	if len(pages) == 0 || pages[0].Pages != len(pages) {
		return PublicationCollectionRun{}, ErrInvalid
	}
	return ReadPublicationCollection(pages[0], func(i int) (PublicationCollectionPage, error) {
		return pages[i], nil
	})
}

// ReadPublicationCollection validates each page before requesting another.
// Retain at most the advertised protector count and hash the full plan once.
// The caller supplies page zero and next supplies pages one through Pages-1.
func ReadPublicationCollection(first PublicationCollectionPage, next func(int) (PublicationCollectionPage, error)) (PublicationCollectionRun, error) {
	var run PublicationCollectionRun
	if first.Pages < 1 || first.Pages > MaxPublicationCollectionPages || first.Pages > 1 && next == nil ||
		first.Attempt < 1 || first.Attempt > 1000000 || first.ProtectorCount < 0 || first.ProtectorCount > snapshotpublication.MaxCollectionProtectors ||
		!commandHash.MatchString(first.PlanSHA256) || !commandID.MatchString(first.PublicationID) || !commandID.MatchString(first.TombstoneOperationID) ||
		!text(first.ProjectID, 128) || !text(first.NodeID, 128) || !first.Backend.valid() ||
		first.Target.ID != first.PublicationID || first.Target.Source.ProjectID != first.ProjectID {
		return run, ErrInvalid
	}
	progress := snapshotpublication.CollectionProgress{Sweep: first.Sweep}
	if first.Progress != nil {
		progress = *first.Progress
	}
	if !progress.ValidFor(first.Sweep, first.ProjectID) {
		return run, ErrInvalid
	}
	protectors := make([]snapshotpublication.ManifestRef, 0, first.ProtectorCount)
	seen := make(map[string]bool, first.ProtectorCount)
	page := first
	for i := 0; i < first.Pages; i++ {
		if i > 0 {
			var err error
			page, err = next(i)
			if err != nil {
				return run, err
			}
		}
		if !sameCollectionPageIdentity(first, page) || page.Index != i || page.Offset != len(protectors) || i > 0 && page.Progress != nil {
			return run, ErrInvalid
		}
		// Every remaining page must carry at least one protector. Only
		// an entire plan with no protectors can have an empty first page.
		left := first.ProtectorCount - len(protectors)
		if len(page.Protectors) > left-(first.Pages-i-1) || len(page.Protectors) == 0 && first.ProtectorCount != 0 {
			return run, ErrInvalid
		}
		part := snapshotpublication.CollectionPlan{Target: first.Target, Protectors: page.Protectors, Sweep: first.Sweep}
		if !part.Valid() {
			return run, ErrInvalid
		}
		// A page can be valid by itself yet repeat an earlier protector.
		for _, ref := range page.Protectors {
			if seen[ref.ID] {
				return run, ErrInvalid
			}
			seen[ref.ID] = true
		}
		protectors = append(protectors, page.Protectors...)
	}
	if len(protectors) != first.ProtectorCount {
		return run, ErrInvalid
	}
	c := PublicationCollection{PublicationID: first.PublicationID, TombstoneOperationID: first.TombstoneOperationID, ProjectID: first.ProjectID, NodeID: first.NodeID, Backend: first.Backend, Plan: snapshotpublication.CollectionPlan{Target: first.Target, Protectors: protectors, Sweep: first.Sweep}, PlanSHA256: first.PlanSHA256}
	if !c.Valid() {
		return run, ErrInvalid
	}
	return PublicationCollectionRun{Collection: c, Attempt: first.Attempt, Progress: progress}, nil
}

// collectionRun is the stored hand-out of one tombstone.
type collectionRun struct {
	sweep       bool
	attempt     int
	planSHA256  string
	plan        []byte
	progress    *snapshotpublication.CollectionProgress
	collectedAt *time.Time
}

func loadCollectionRun(ctx context.Context, tx *sql.Tx, tombstone string) (*collectionRun, error) {
	var r collectionRun
	var progress []byte
	e := tx.QueryRowContext(ctx, `SELECT sweep,attempt,plan_sha256,plan,progress,collected_at FROM snapshot_publication_collection_runs WHERE tombstone_operation_id=$1 FOR UPDATE`, tombstone).Scan(&r.sweep, &r.attempt, &r.planSHA256, &r.plan, &progress, &r.collectedAt)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	if progress != nil {
		var p snapshotpublication.CollectionProgress
		d := json.NewDecoder(bytes.NewReader(progress))
		d.DisallowUnknownFields()
		if d.Decode(&p) != nil {
			return nil, ErrConflict
		}
		r.progress = &p
	}
	return &r, nil
}

// recordCollectionHandout stores the plan computed for this attempt. Progress
// survives only while the recomputed plan is byte-identical.
func recordCollectionHandout(ctx context.Context, tx *sql.Tx, t PublicationTombstone, c PublicationCollection, attempt, pages int) (*snapshotpublication.CollectionProgress, error) {
	plan, e := json.Marshal(c.Plan)
	if e != nil {
		return nil, e
	}
	if sum := sha256.Sum256(plan); hex.EncodeToString(sum[:]) != c.PlanSHA256 {
		return nil, ErrConflict
	}
	var progress []byte
	e = tx.QueryRowContext(ctx, `INSERT INTO snapshot_publication_collection_runs(tombstone_operation_id,sweep,attempt,plan_sha256,plan,pages,handed_out_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp())
 ON CONFLICT(tombstone_operation_id) DO UPDATE SET sweep=EXCLUDED.sweep,attempt=EXCLUDED.attempt,plan=EXCLUDED.plan,pages=EXCLUDED.pages,handed_out_at=EXCLUDED.handed_out_at,plan_sha256=EXCLUDED.plan_sha256,
 progress=CASE WHEN snapshot_publication_collection_runs.plan_sha256=EXCLUDED.plan_sha256 THEN snapshot_publication_collection_runs.progress END,
 progress_attempt=CASE WHEN snapshot_publication_collection_runs.plan_sha256=EXCLUDED.plan_sha256 THEN snapshot_publication_collection_runs.progress_attempt END,
 progress_at=CASE WHEN snapshot_publication_collection_runs.plan_sha256=EXCLUDED.plan_sha256 THEN snapshot_publication_collection_runs.progress_at END
 RETURNING progress`, t.OperationID, c.Plan.Sweep, attempt, c.PlanSHA256, plan, pages).Scan(&progress)
	if e != nil || progress == nil {
		return nil, e
	}
	var p snapshotpublication.CollectionProgress
	if json.Unmarshal(progress, &p) != nil || !p.ValidFor(c.Plan.Sweep, c.ProjectID) {
		return nil, ErrConflict
	}
	return &p, nil
}

// recordCollectorRequest records, for an authenticated node, the identity it
// reported with this request, so publication-retention can say why a due
// tombstone it is not handed stays uncollected. It grants nothing.
func (s *Store) recordCollectorRequest(ctx context.Context, leaf *x509.Certificate, reported *PublicationBackend, role, accessKeyIDSHA256 string) error {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return e
	}
	if e = recordCollectorReport(ctx, tx, node, reported, role, accessKeyIDSHA256); e != nil {
		return e
	}
	return tx.Commit()
}

// handOutPublicationCollection is the shared hand-out. pageLimit 0 hands out
// a plan of any size (in-process callers); otherwise a plan needing more pages
// than pageLimit is not started or renewed and nothing is handed out.
func (s *Store) handOutPublicationCollection(ctx context.Context, leaf *x509.Certificate, backend PublicationBackend, reported *PublicationBackend, role, accessKeyIDSHA256 string, pageLimit int) (*PublicationCollectionPage, *PublicationCollection, error) {
	if role != "" && !ValidPublicationCredentialRole(role) {
		return nil, nil, ErrInvalid
	}
	if accessKeyIDSHA256 != "" && (pageLimit != 0 || !commandHash.MatchString(accessKeyIDSHA256) ||
		reported == nil || !reported.valid() || role == "") {
		return nil, nil, ErrInvalid
	}
	if e := s.recordCollectorRequest(ctx, leaf, reported, role, accessKeyIDSHA256); e != nil {
		return nil, nil, e
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, nil, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return nil, nil, e
	}
	// Only tombstones this request can be handed are selected: one whose
	// destination identity the node does not report (or, reporting none, one
	// reassigned away from its source node) is skipped without any write.
	// Selecting it would end the request with no work and, under LIMIT 1, be
	// selected again on every request, starving every later collection
	// assigned to this node (SNP-09). The locked re-check below still refuses
	// a mismatch.
	var reportedID, reportedConfig, reportedScope any
	if reported != nil {
		reportedID, reportedConfig, reportedScope = reported.ID, reported.ConfigSHA256, reported.Scope
	}
	//
	// Under "enforce" (S3) only an eligible collector is handed anything: the
	// request must report an identity and credential_role collector, and the
	// node must hold a live collector holder row for the publication's
	// identity in its project's pool (design §3.1). Ineligible tombstones are
	// skipped the same way, without a write, and show a stranded reason.
	enforce := s.collectorHoldersEnforce
	holder := "TRUE"
	if enforce {
		holder = collectorHolderSQL("$1", "t.project_id")
	}
	var publication, pickedOperation string
	if reported != nil && !reported.valid() {
		// The publication columns' CHECK constraints are exactly valid(), so no
		// tombstone matches. The node-supplied values never reach SQL: a NUL
		// byte there is an error, not "no work" as the locked re-check answers.
		e = sql.ErrNoRows
	} else if enforce && (reported == nil || role != PublicationRoleCollector) {
		// Not an eligible collector of any publication (design §6: a REV_S3
		// node reports no role).
		e = sql.ErrNoRows
	} else {
		e = tx.QueryRowContext(ctx, `SELECT t.publication_id,t.operation_id FROM snapshot_publication_tombstones t JOIN snapshot_publications p ON p.id=t.publication_id WHERE t.collector_node_id=$1 AND t.revoked_at IS NULL AND t.collected_at IS NULL AND t.grace_until<=clock_timestamp() AND (t.collection_started_at IS NOT NULL OR t.next_check_at<=clock_timestamp())
 AND CASE WHEN $2::text IS NULL THEN t.collector_node_id=t.node_id ELSE p.backend_id=$2::text AND p.backend_config_sha256=$3::text AND p.backend_scope=$4::text END AND `+holder+`
 ORDER BY t.collection_started_at NULLS LAST,t.next_check_at,t.publication_id LIMIT 1`, node, reportedID, reportedConfig, reportedScope).Scan(&publication, &pickedOperation)
	}
	if errors.Is(e, sql.ErrNoRows) || !backend.Enabled || !backend.valid() {
		if e = authenticate(ctx, tx, leaf, node); e != nil {
			return nil, nil, e
		}
		return nil, nil, tx.Commit()
	}
	if e != nil {
		return nil, nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, nil, e
	}
	tx, e = s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, nil, e
	}
	defer tx.Rollback()
	t, p, e := s.lockCollection(ctx, tx, leaf, node, publication)
	if errors.Is(e, errCollectorChanged) || errors.Is(e, errCollectorNotHolder) {
		// Reassigned, or its holder row withdrawn, since the unlocked lookup.
		return nil, nil, nil
	}
	if errors.Is(e, ErrConflict) && p.ID == publication {
		// An undo can commit while lockCollection waits for the project.
		// Do not hide a conflict decoding a still-live collection.
		var revoked bool
		if err := tx.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL FROM snapshot_publication_tombstones WHERE operation_id=$1`, pickedOperation).Scan(&revoked); err != nil {
			return nil, nil, err
		}
		if revoked {
			return nil, nil, tx.Commit()
		}
	}
	if e != nil {
		return nil, nil, e
	}
	if t.CollectedAt != nil || t.OperationID != pickedOperation {
		return nil, nil, tx.Commit()
	}
	// The first query only selected a candidate. Another poll may have
	// deferred it before we took the locks. Recheck the schedule against
	// database time before changing a deferral or starting any work.
	var due bool
	if e = tx.QueryRowContext(ctx, `SELECT grace_until<=clock_timestamp()
		AND (collection_started_at IS NOT NULL OR next_check_at<=clock_timestamp())
		FROM snapshot_publication_tombstones WHERE operation_id=$1`, pickedOperation).Scan(&due); e != nil {
		return nil, nil, e
	}
	if !due {
		return nil, nil, tx.Commit()
	}
	if (reported == nil && t.CollectorNodeID != t.NodeID) || (reported != nil && (reported.ID != p.Backend.ID || reported.ConfigSHA256 != p.Backend.ConfigSHA256 || reported.Scope != p.Backend.Scope)) {
		// This node has not shown it reaches the publication's destination
		// identity. Nothing is recorded; an operator can reassign again.
		// (Under "enforce" the request's role was checked before the lookup,
		// and lockCollection re-checked the holder row.)
		return nil, nil, tx.Commit()
	}
	fenced, e := publicationRebootFenced(ctx, tx, p.ID)
	if e != nil {
		return nil, nil, e
	}
	reason := ""
	if fenced {
		reason = "reboot_fenced"
	} else if backend.ID != p.Backend.ID || backend.ConfigSHA256 != p.Backend.ConfigSHA256 || backend.Scope != p.Backend.Scope {
		reason = "backend_unavailable"
	} else if reason, e = collectionFence(ctx, tx, t, p); e != nil {
		return nil, nil, e
	}
	if reason != "" {
		if t.CollectionStartedAt != nil {
			// Started collections are fenced against every new reference; a new
			// one here means an invariant broke. Keep everything, fail loudly.
			return nil, nil, ErrConflict
		}
		if _, e = tx.ExecContext(ctx, `UPDATE snapshot_publication_tombstones SET deferred_reason=$2,next_check_at=clock_timestamp()+$3*interval '1 second' WHERE operation_id=$1`, t.OperationID, reason, int64(publicationCollectionRecheck/time.Second)); e != nil {
			return nil, nil, e
		}
		return nil, nil, tx.Commit()
	}
	c, e := collectionPlan(ctx, tx, t, p)
	if e != nil {
		return nil, nil, e
	}
	starts := collectionPageStarts(c.Plan.Protectors)
	if pageLimit > 0 && len(starts) > pageLimit {
		// A node that cannot fetch pages would fail on this plan; starting it
		// would fence the project's uploads for nothing.
		return nil, nil, tx.Commit()
	}
	var attempt int
	if e = tx.QueryRowContext(ctx, `UPDATE snapshot_publication_tombstones SET collection_started_at=COALESCE(collection_started_at,clock_timestamp()),collection_attempts=collection_attempts+1,collection_lease_until=clock_timestamp()+$2*interval '1 second',deferred_reason=NULL WHERE operation_id=$1 RETURNING collection_attempts`, t.OperationID, int64(PublicationCollectionLease/time.Second)).Scan(&attempt); e != nil {
		return nil, nil, e
	}
	progress, e := recordCollectionHandout(ctx, tx, t, c, attempt, len(starts))
	if e != nil {
		return nil, nil, e
	}
	page := collectionPage(c, attempt, starts, 0, progress)
	if e = tx.Commit(); e != nil {
		return nil, nil, e
	}
	return &page, &c, nil
}

// NextPublicationCollectionPage hands the authenticated collector the first
// page of at most one fenced collection, with the progress recorded for its
// exact plan. Every hand-out is a new attempt and renews the lease.
func (s *Store) NextPublicationCollectionPage(ctx context.Context, leaf *x509.Certificate, backend PublicationBackend, reported *PublicationBackend) (*PublicationCollectionPage, error) {
	return s.NextPublicationCollectionPageWithRole(ctx, leaf, backend, reported, "")
}

// NextPublicationCollectionPageWithRole also records the credential role the
// node's backend file names ("" for none). The role is evidence only: it is
// shown next to the administrator's holder record and changes no hand-out.
func (s *Store) NextPublicationCollectionPageWithRole(ctx context.Context, leaf *x509.Certificate, backend PublicationBackend, reported *PublicationBackend, role string) (*PublicationCollectionPage, error) {
	return s.NextPublicationCollectionPageWithCredentialReport(ctx, leaf, backend, reported, role, "")
}

// NextPublicationCollectionPageWithCredentialReport stores optional node-reported
// evidence for administrators. It never authenticates the credential, authorizes
// a collector or establishes that the provider disabled an earlier credential.
func (s *Store) NextPublicationCollectionPageWithCredentialReport(ctx context.Context, leaf *x509.Certificate, backend PublicationBackend, reported *PublicationBackend, role, accessKeyIDSHA256 string) (*PublicationCollectionPage, error) {
	page, _, e := s.handOutPublicationCollection(ctx, leaf, backend, reported, role, accessKeyIDSHA256, 0)
	return page, e
}

// NextPublicationCollectionSinglePage serves nodes that cannot fetch pages:
// only a plan that fits one page is handed out (as a whole collection).
func (s *Store) NextPublicationCollectionSinglePage(ctx context.Context, leaf *x509.Certificate, backend PublicationBackend, reported *PublicationBackend) (*PublicationCollection, error) {
	return s.NextPublicationCollectionSinglePageWithRole(ctx, leaf, backend, reported, "")
}

// NextPublicationCollectionSinglePageWithRole is NextPublicationCollectionSinglePage
// that also records the reported credential role (evidence only).
func (s *Store) NextPublicationCollectionSinglePageWithRole(ctx context.Context, leaf *x509.Certificate, backend PublicationBackend, reported *PublicationBackend, role string) (*PublicationCollection, error) {
	_, c, e := s.handOutPublicationCollection(ctx, leaf, backend, reported, role, "", 1)
	return c, e
}

// collectionAuthority locks a started, uncollected collection for the caller
// and checks that attempt and plan are the current hand-out and its lease has
// not expired.
func (s *Store) collectionAuthority(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate, publication, tombstone, plan string, attempt int) (PublicationTombstone, SnapshotPublication, *collectionRun, error) {
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return PublicationTombstone{}, SnapshotPublication{}, nil, e
	}
	t, p, e := s.lockCollection(ctx, tx, leaf, node, publication)
	if e != nil {
		return t, p, nil, e
	}
	if t.OperationID != tombstone || t.CollectionStartedAt == nil || t.CollectedAt != nil || t.CollectionAttempts != attempt || t.CollectionLease == nil {
		return t, p, nil, ErrConflict
	}
	var live bool
	if e = tx.QueryRowContext(ctx, `SELECT $1::timestamptz>clock_timestamp()`, *t.CollectionLease).Scan(&live); e != nil {
		return t, p, nil, e
	}
	if !live {
		return t, p, nil, ErrConflict
	}
	if fenced, e := publicationRebootFenced(ctx, tx, p.ID); e != nil {
		return t, p, nil, e
	} else if fenced {
		return t, p, nil, ErrConflict
	}
	run, e := loadCollectionRun(ctx, tx, t.OperationID)
	if e != nil {
		return t, p, nil, e
	}
	if run == nil || run.attempt != attempt || run.planSHA256 != plan || run.plan == nil {
		return t, p, nil, ErrConflict
	}
	return t, p, run, nil
}

// PublicationCollectionPage serves one further page of the plan handed out for
// the current attempt, from the plan bytes recorded at that hand-out.
func (s *Store) PublicationCollectionPage(ctx context.Context, leaf *x509.Certificate, in PublicationCollectionPageRequest) (PublicationCollectionPage, error) {
	var empty PublicationCollectionPage
	if !commandID.MatchString(in.PublicationID) || !commandID.MatchString(in.TombstoneOperationID) || !commandHash.MatchString(in.PlanSHA256) || in.Attempt < 1 || in.Attempt > 1000000 || in.Index < 1 || in.Index >= MaxPublicationCollectionPages {
		return empty, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	t, p, run, e := s.collectionAuthority(ctx, tx, leaf, in.PublicationID, in.TombstoneOperationID, in.PlanSHA256, in.Attempt)
	if e != nil {
		return empty, e
	}
	var plan snapshotpublication.CollectionPlan
	d := json.NewDecoder(bytes.NewReader(run.plan))
	d.DisallowUnknownFields()
	if d.Decode(&plan) != nil || planDigest(plan) != run.planSHA256 {
		return empty, ErrConflict
	}
	c := PublicationCollection{PublicationID: t.PublicationID, TombstoneOperationID: t.OperationID, ProjectID: t.ProjectID, NodeID: t.CollectorNodeID, Backend: p.Backend, Plan: plan, PlanSHA256: run.planSHA256}
	starts := collectionPageStarts(plan.Protectors)
	if !c.Valid() || in.Index >= len(starts) {
		return empty, ErrConflict
	}
	if e = tx.Commit(); e != nil {
		return empty, e
	}
	return collectionPage(c, in.Attempt, starts, in.Index, nil), nil
}

// ReportPublicationCollectionProgress records progress of the current attempt
// of the exact plan it was handed. Progress never moves backwards; an exact
// repeat is a replay. A refusal tells the collector to stop deleting.
func (s *Store) ReportPublicationCollectionProgress(ctx context.Context, leaf *x509.Certificate, in PublicationCollectionProgressReport) (snapshotpublication.CollectionProgress, bool, error) {
	var empty snapshotpublication.CollectionProgress
	if !commandID.MatchString(in.PublicationID) || !commandID.MatchString(in.TombstoneOperationID) || !commandHash.MatchString(in.PlanSHA256) || in.Attempt < 1 || in.Attempt > 1000000 {
		return empty, false, ErrInvalid
	}
	raw, e := json.Marshal(in.Progress)
	if e != nil || len(raw) > 32768 {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	t, _, run, e := s.collectionAuthority(ctx, tx, leaf, in.PublicationID, in.TombstoneOperationID, in.PlanSHA256, in.Attempt)
	if e != nil {
		return empty, false, e
	}
	if !in.Progress.ValidFor(run.sweep, t.ProjectID) {
		return empty, false, ErrInvalid
	}
	old := snapshotpublication.CollectionProgress{Sweep: run.sweep}
	if run.progress != nil {
		old = *run.progress
	}
	if previous, _ := json.Marshal(old); bytes.Equal(previous, raw) {
		return confirmedRelease(old, true, tx.Commit())
	}
	if !in.Progress.Follows(old) {
		return empty, false, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_publication_collection_runs SET progress=$2,progress_attempt=$3,progress_at=clock_timestamp(),progress_reports=progress_reports+1 WHERE tombstone_operation_id=$1`, t.OperationID, string(raw), in.Attempt); e != nil {
		return empty, false, e
	}
	return confirmedRelease(in.Progress, false, tx.Commit())
}

// consistentWithProgress requires a completion of a plan with recorded
// progress to account for at least the work that progress recorded.
func (r PublicationCollectionResult) consistentWithProgress(p snapshotpublication.CollectionProgress) bool {
	report := r.Report
	if p.Sweep {
		return report.TargetChunks >= p.ListedChunks && report.DeletedChunks >= p.DeletedChunks && report.RetainedSharedChunks >= p.RetainedSharedChunks
	}
	return report.ManifestAbsentBefore || report.DeletedChunks >= p.DeletedChunks
}

// completeCollectionRun checks a completion against recorded progress for the
// same plan and drops the stored plan bytes.
func completeCollectionRun(ctx context.Context, tx *sql.Tx, t PublicationTombstone, result PublicationCollectionResult, now time.Time) error {
	run, e := loadCollectionRun(ctx, tx, t.OperationID)
	if e != nil || run == nil {
		return e
	}
	if run.planSHA256 == result.PlanSHA256 && run.progress != nil && !result.consistentWithProgress(*run.progress) {
		return ErrConflict
	}
	_, e = tx.ExecContext(ctx, `UPDATE snapshot_publication_collection_runs SET plan=NULL,collected_at=$2 WHERE tombstone_operation_id=$1`, t.OperationID, now)
	return e
}
