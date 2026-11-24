//go:build integration

package enrollment

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// Anchor retention (docs/qualification-anchor-retention.md, migration 0070):
// the prune compacts generation anchors into node_qualification_anchors and
// removes retired rows after 7 days. Each test keeps an independent oracle of
// every accepted (generation, host_generation) pair (retentionNode.pairs) and
// checks it against live rows plus the ledger.

// anchorGeneration is the node's generation on boot with the delegated
// cgroup inode: every inode is a new generation and so a new anchor.
func anchorGeneration(boot string, inode uint64) hostruntime.HostGeneration {
	g := retentionGeneration(boot)
	g.CgroupDevice, g.CgroupInode = 4, inode
	return g
}

func bootID(i int) string {
	return fmt.Sprintf("%08x-89ab-cdef-0123-456789abcdef", i)
}

// newAnchorNode is newRetentionNode with a longer deadline for the long
// virtual runs.
func newAnchorNode(t *testing.T, d time.Duration) *retentionNode {
	t.Helper()
	r := newRetentionNode(t)
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	r.ctx = ctx
	return r
}

// seedAnchors inserts n settled, accepted rows for r's node, each of its own
// generation (cgroup inode base+i, one boot), issued one cycle apart and
// ending ago. Every row is the anchor of its pair. The oracle learns each
// pair. It returns their IDs oldest first.
func seedAnchors(r *retentionNode, n int, base uint64, boot, tag string, ago time.Duration) []string {
	r.t.Helper()
	ids := make([]string, n)
	gens := make([]string, n)
	hgs := make([]string, n)
	for i := 0; i < n; i++ {
		g := anchorGeneration(boot, base+uint64(i))
		ids[i] = retentionKey(tag+"-id", i)
		gens[i] = retentionDigest(g)
		hgs[i] = hostGenerationJSON(r.t, g)
	}
	rows, e := r.db.QueryContext(r.ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until)
 SELECT x.id,$1,md5(x.id||'key'),$2,x.g,t,t+interval '5 minutes',encode(sha256(convert_to(x.id,'UTF8')),'hex'),jsonb_build_object('host_generation',x.hg::jsonb),t+interval '16 seconds',t+interval '15 minutes 16 seconds'
 FROM unnest($3::text[],$4::text[],$5::text[]) WITH ORDINALITY x(id,g,hg,i), LATERAL (SELECT clock_timestamp()-$6::double precision*interval '1 second'-($7-x.i)*interval '867 seconds' AS t) tt
 RETURNING generation_sha256||'|'||(receipt->'host_generation')::text`, r.node, r.epoch, ids, gens, hgs, ago.Seconds(), n)
	if e != nil {
		r.t.Fatal(e)
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		if e = rows.Scan(&p); e != nil {
			r.t.Fatal(e)
		}
		r.pairs[p] = true
	}
	if e = rows.Err(); e != nil {
		r.t.Fatal(e)
	}
	return ids
}

// vacuum reclaims the row versions the virtual clock leaves behind: every
// renewal rewrites all live rows, and the lab PostgreSQL runs on a small
// tmpfs.
func (r *retentionNode) vacuum() {
	r.t.Helper()
	if _, e := r.db.ExecContext(r.ctx, `VACUUM node_qualifications`); e != nil {
		r.t.Fatal(e)
	}
}

func ledgerCount(t *testing.T, ctx context.Context, db *sql.DB, node string) int {
	t.Helper()
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM node_qualification_anchors WHERE node_id=$1`, node).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

// historySnapshot is every row of the node's history, tombstones and ledger.
func historySnapshot(t *testing.T, ctx context.Context, db *sql.DB, node string) string {
	t.Helper()
	var out string
	if e := db.QueryRowContext(ctx, `SELECT COALESCE((SELECT jsonb_agg(to_jsonb(q) ORDER BY q.id)::text FROM node_qualifications q WHERE node_id=$1),'')||COALESCE((SELECT jsonb_agg(to_jsonb(t) ORDER BY t.id)::text FROM node_qualification_tombstones t WHERE node_id=$1),'')||COALESCE((SELECT jsonb_agg(to_jsonb(a) ORDER BY a.challenge_id)::text FROM node_qualification_anchors a WHERE node_id=$1),'')`, node).Scan(&out); e != nil {
		t.Fatal(e)
	}
	return out
}

// TestQualificationAnchorCrashLoopThirtyDays is §5 item 2: a crash loop at
// the rate limit for 30 virtual days, every challenge on a new generation and
// accepted (more than 7,000 anchors). Live rows stay at most about 300, the
// rate limit is the only refusal and never qualification_history_full, and
// the pair set over live rows and the ledger equals the oracle every day.
func TestQualificationAnchorCrashLoopThirtyDays(t *testing.T) {
	r := newAnchorNode(t, 25*time.Minute)
	const spacing = 330 * time.Second // slightly faster than 256 a day
	boot := bootID(1)
	day := time.Duration(0)
	elapsed := time.Duration(0)
	maxLive, limited, inode := 0, 0, uint64(100)
	for elapsed < 30*24*time.Hour {
		inode++
		r.switchGeneration(anchorGeneration(boot, inode))
		key := retentionKey(r.node+"-loop", int(inode))
		var q QualificationChallenge
		for {
			if _, e := r.db.ExecContext(r.ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id=$1`, r.node); e != nil {
				t.Fatal(e)
			}
			var e error
			q, e = r.s.Challenge(r.ctx, r.cert, key, r.digest)
			if e == nil {
				break
			}
			if !errors.Is(e, ErrQualificationRateLimited) {
				t.Fatalf("day %.1f: refusal other than the rate limit: %v", elapsed.Hours()/24, e)
			}
			limited++
			r.age(time.Minute)
			elapsed += time.Minute
		}
		r.n++
		entry := &retentionEntry{order: len(r.ledger), id: q.ID, key: key, epoch: q.Epoch, generation: q.GenerationSHA256}
		r.ledger = append(r.ledger, entry)
		r.byID[q.ID] = entry
		a, e := r.s.AcceptQualification(r.ctx, r.cert, retentionReceipt(q, r.gen))
		if e != nil {
			t.Fatal(e)
		}
		entry.accepted, entry.receipt, entry.pair = true, a.ReceiptSHA256, r.digest+"|"+r.pairText
		r.pairs[entry.pair] = true
		r.age(spacing)
		elapsed += spacing
		if len(r.ledger)%50 == 0 {
			r.vacuum()
		}
		if elapsed-day >= 24*time.Hour {
			day = elapsed
			live, _ := r.check(fmt.Sprintf("day %.0f", elapsed.Hours()/24))
			if live > maxLive {
				maxLive = live
			}
		}
	}
	live, tomb := r.check("end")
	ledger := ledgerCount(t, r.ctx, r.db, r.node)
	t.Logf("issued %d, live %d (max %d), tombstones %d, ledger %d, rate-limited %d", len(r.ledger), live, maxLive, tomb, ledger, limited)
	if maxLive > 330 || limited == 0 || ledger < 7000 || ledger != len(r.ledger)-live {
		t.Fatalf("crash loop: max live %d, rate-limited %d, ledger %d", maxLive, limited, ledger)
	}
}

// TestQualificationAnchorUpgradeFullNode is §5 item 3: a node at 1,024 live
// rows, 900 of them anchors, as the 0069 code left it (no anchor was ever
// pruned). The first challenge compacts 64 rows and is issued; later
// challenges converge to the steady state, and a legacy host_generation
// spelling keeps its own ledger row.
func TestQualificationAnchorUpgradeFullNode(t *testing.T) {
	r := newAnchorNode(t, 10*time.Minute)
	ctx, db := r.ctx, r.db
	legacy := anchorGeneration(bootID(7), 9)
	legacySpelling := legacy
	legacySpelling.PreflightPolicySHA256 = ""
	legacyDigest := retentionDigest(legacy)
	// Two spellings of one generation, the legacy one older: both anchors.
	seedQualificationsEnding(t, ctx, db, r.node, r.epoch, legacyDigest, hostGenerationJSON(t, legacySpelling), 2, "legacy", 40*24*time.Hour)
	seedQualificationsEnding(t, ctx, db, r.node, r.epoch, legacyDigest, hostGenerationJSON(t, legacy), 2, "modern", 39*24*time.Hour)
	for _, g := range []hostruntime.HostGeneration{legacySpelling, legacy} {
		var text string
		raw, _ := json.Marshal(g)
		if e := db.QueryRowContext(ctx, `SELECT $1::jsonb::text`, string(raw)).Scan(&text); e != nil {
			t.Fatal(e)
		}
		r.pairs[legacyDigest+"|"+text] = true
	}
	seedAnchors(r, 898, 1000, bootID(8), "upgrade", 30*time.Hour)
	seedQualifications(t, ctx, db, r.node, r.epoch, r.digest, hostGenerationJSON(t, r.gen), 1024-902, "upgrade-renewals")
	if live, _ := counts(t, ctx, db, r.node); live != 1024 {
		t.Fatal("seed", live)
	}
	r.pairs[r.digest+"|"+r.pairText] = true
	q, _ := r.challenge()
	live, tomb := counts(t, ctx, db, r.node)
	// 4 legacy-generation rows (2 anchors, one per spelling) and 60 anchors.
	if live != 1024-64+1 || tomb != 64 || ledgerCount(t, ctx, db, r.node) != 62 {
		t.Fatalf("first challenge after upgrade: live %d tombstones %d ledger %d", live, tomb, ledgerCount(t, ctx, db, r.node))
	}
	var spellings int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM node_qualification_anchors WHERE node_id=$1 AND generation_sha256=$2`, r.node, legacyDigest).Scan(&spellings); e != nil || spellings != 2 {
		t.Fatal("legacy spelling ledger rows", spellings, e)
	}
	a, e := r.s.AcceptQualification(ctx, r.cert, retentionReceipt(q, r.gen))
	if e != nil {
		t.Fatal(e)
	}
	r.byID[q.ID].accepted, r.byID[q.ID].receipt, r.byID[q.ID].pair = true, a.ReceiptSHA256, r.digest+"|"+r.pairText
	for i := 0; i < 120; i++ {
		r.renew(false)
	}
	r.checkPairs("converged")
	live, _ = counts(t, ctx, db, r.node)
	if live > 160 || ledgerCount(t, ctx, db, r.node) != 900 {
		t.Fatalf("not converged: live %d ledger %d", live, ledgerCount(t, ctx, db, r.node))
	}
}

// TestQualificationAnchorFullAndRateLimitedHeals is §2.3's review case: a
// node at 1,024 live rows that is also at the daily rate limit (a crash loop
// that just ended). Each challenge is refused qualification_rate_limited and
// its compaction rolls back with it: no row changes. Once the 24-h window
// rolls, the next challenge compacts and is issued, with no operator step.
func TestQualificationAnchorFullAndRateLimitedHeals(t *testing.T) {
	r := newAnchorNode(t, 5*time.Minute)
	ctx, db := r.ctx, r.db
	seedAnchors(r, 1024-QualificationDailyChallenges, 1, bootID(2), "full-old", 26*time.Hour+256*867*time.Second)
	// 256 anchors of the crash loop, all within the last 24 h.
	for i, id := range seedAnchors(r, QualificationDailyChallenges, 5000, bootID(2), "full-loop", time.Minute) {
		if _, e := db.ExecContext(ctx, `UPDATE node_qualifications SET issued_at=clock_timestamp()-$2::double precision*interval '1 second',expires_at=clock_timestamp()-$2::double precision*interval '1 second'+interval '5 minutes',accepted_at=clock_timestamp()-$2::double precision*interval '1 second'+interval '16 seconds',valid_until=clock_timestamp()-$2::double precision*interval '1 second'+interval '15 minutes 16 seconds' WHERE id=$1`, id, float64(QualificationDailyChallenges-i)*330+60); e != nil {
			t.Fatal(e)
		}
	}
	if live, _ := counts(t, ctx, db, r.node); live != 1024 {
		t.Fatal("seed", live)
	}
	before := historySnapshot(t, ctx, db, r.node)
	for i := 0; i < 3; i++ {
		if _, e := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id=$1`, r.node); e != nil {
			t.Fatal(e)
		}
		_, e := r.s.Challenge(ctx, r.cert, retentionKey("heal", 0), r.digest)
		if !errors.Is(e, ErrQualificationRateLimited) || errors.Is(e, ErrQualificationHistoryFull) {
			t.Fatal("full and rate-limited node", e)
		}
		if historySnapshot(t, ctx, db, r.node) != before {
			t.Fatal("refused challenge kept its compaction")
		}
	}
	r.age(24*time.Hour + 21*time.Minute)
	r.pairs[r.digest+"|"+r.pairText] = true
	q, _ := r.challenge()
	if live, tomb := counts(t, ctx, db, r.node); live != 1024-64+1 || tomb != 64 || ledgerCount(t, ctx, db, r.node) != 64 {
		t.Fatalf("healed challenge: live %d tombstones %d", live, tomb)
	}
	a, e := r.s.AcceptQualification(ctx, r.cert, retentionReceipt(q, r.gen))
	if e != nil {
		t.Fatal(e)
	}
	r.byID[q.ID].accepted, r.byID[q.ID].receipt, r.byID[q.ID].pair = true, a.ReceiptSHA256, r.digest+"|"+r.pairText
	r.checkPairs("healed")
}

// TestQualificationAnchorPruneSharesOneVictimList is §5 item 6's boundary
// case: between the ledger statement and the move into tombstones, a row
// turns 24 h old (here: the hook moves an anchor past the boundary inside the
// prune's transaction). Both statements act on the victim list read once, so
// that row is neither copied nor removed, and the commit succeeds. The
// tombstones carry the one clock read taken before the victims.
func TestQualificationAnchorPruneSharesOneVictimList(t *testing.T) {
	r := newAnchorNode(t, 3*time.Minute)
	ctx, db := r.ctx, r.db
	seedAnchors(r, 30, 1, bootID(3), "boundary-old", 48*time.Hour)
	young := seedAnchors(r, 30, 100, bootID(3), "boundary-young", 16*time.Hour)
	seedQualificationsEnding(t, ctx, db, r.node, r.epoch, r.digest, hostGenerationJSON(t, r.gen), 40, "boundary-keep", time.Hour)
	r.pairs[r.digest+"|"+r.pairText] = true
	var victims []string
	var hookAt time.Time
	pruneHook = func(ctx context.Context, tx *sql.Tx, step string, ids []string) error {
		switch step {
		case "victims":
			victims = append([]string(nil), ids...)
			if e := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&hookAt); e != nil {
				return e
			}
		case "anchors":
			// young[0] crosses the 24-h boundary now.
			_, e := tx.ExecContext(ctx, `UPDATE node_qualifications SET issued_at=issued_at-interval '2 hours',expires_at=expires_at-interval '2 hours',accepted_at=accepted_at-interval '2 hours',valid_until=valid_until-interval '2 hours' WHERE id=$1`, young[0])
			return e
		}
		return nil
	}
	t.Cleanup(func() { pruneHook = nil })
	r.challenge()
	pruneHook = nil
	tombs := r.tombstones()
	if len(victims) != 30 || len(tombs) != 30 || tombs[young[0]] {
		t.Fatalf("victims %d, tombstones %d, boundary row removed %v", len(victims), len(tombs), tombs[young[0]])
	}
	for _, id := range victims {
		if !tombs[id] {
			t.Fatal("victim not removed", id)
		}
	}
	if ledgerCount(t, ctx, db, r.node) != 30 {
		t.Fatal("ledger rows")
	}
	var distinct int
	var removedBeforeHook bool
	if e := db.QueryRowContext(ctx, `SELECT count(DISTINCT removed_at),bool_and(removed_at<$2) FROM node_qualification_tombstones WHERE node_id=$1`, r.node, hookAt).Scan(&distinct, &removedBeforeHook); e != nil || distinct != 1 || !removedBeforeHook {
		t.Fatal("tombstones do not carry the prune's one clock read", distinct, removedBeforeHook, e)
	}
}

// TestQualificationAnchorPruneIsAtomic is §5 item 6: injected failures after
// the ledger statement, after the move into tombstones and at the new row's
// INSERT, and a pending refusal, each leave the history, the tombstones and
// the ledger exactly as they were.
func TestQualificationAnchorPruneIsAtomic(t *testing.T) {
	r := newAnchorNode(t, 3*time.Minute)
	ctx, db := r.ctx, r.db
	seedAnchors(r, 100, 1, bootID(4), "atomic", 48*time.Hour)
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id=$1`, r.node); e != nil {
		t.Fatal(e)
	}
	before := historySnapshot(t, ctx, db, r.node)
	injected := errors.New("injected prune failure")
	for _, step := range []string{"anchors", "tombstones"} {
		pruneHook = func(_ context.Context, _ *sql.Tx, s string, _ []string) error {
			if s == step {
				return injected
			}
			return nil
		}
		if _, e := r.s.Challenge(ctx, r.cert, retentionKey("atomic-"+step, 0), r.digest); !errors.Is(e, injected) {
			t.Fatal("failure after", step, e)
		}
		pruneHook = nil
		if historySnapshot(t, ctx, db, r.node) != before {
			t.Fatal("failure after", step, "kept part of the prune")
		}
	}
	if _, e := db.ExecContext(ctx, `CREATE FUNCTION anchor_test_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.receipt IS NULL THEN RAISE EXCEPTION 'injected insert'; END IF; RETURN NEW; END $$`); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `CREATE TRIGGER anchor_test_fail BEFORE INSERT ON node_qualifications FOR EACH ROW EXECUTE FUNCTION anchor_test_fail()`); e != nil {
		t.Fatal(e)
	}
	if _, e := r.s.Challenge(ctx, r.cert, retentionKey("atomic-insert", 0), r.digest); e == nil || !strings.Contains(e.Error(), "injected insert") {
		t.Fatal("injected insert failure", e)
	}
	if historySnapshot(t, ctx, db, r.node) != before {
		t.Fatal("failed insert kept its prune")
	}
	if _, e := db.ExecContext(ctx, `DROP TRIGGER anchor_test_fail ON node_qualifications`); e != nil {
		t.Fatal(e)
	}
	r.challenge()
	// 100 rows, the 40 newest kept: 60 anchors compacted.
	if live, tomb := counts(t, ctx, db, r.node); live != 100-60+1 || tomb != 60 || ledgerCount(t, ctx, db, r.node) != 60 {
		t.Fatalf("challenge: live %d tombstones %d", live, tomb)
	}
	// The challenge is pending: another key is refused and its prune of the
	// next anchors rolls back.
	after := historySnapshot(t, ctx, db, r.node)
	if _, e := r.s.Challenge(ctx, r.cert, retentionKey("atomic-pending", 0), r.digest); !errors.Is(e, ErrUnavailable) {
		t.Fatal("pending refusal", e)
	}
	if historySnapshot(t, ctx, db, r.node) != after {
		t.Fatal("pending refusal kept its compaction")
	}
}

// TestQualificationAnchorABAConflict: the node goes A -> B -> A. A's first
// anchor is compacted; later A's second anchor is compacted too. Its ledger
// insert conflicts on the pair and is skipped (the ledger row names the first
// challenge), the row still leaves into its tombstone, and the delete
// trigger's jsonb pair match accepts it.
func TestQualificationAnchorABAConflict(t *testing.T) {
	r := newAnchorNode(t, 3*time.Minute)
	ctx, db := r.ctx, r.db
	a := anchorGeneration(bootID(5), 1)
	aJSON := hostGenerationJSON(t, a)
	aDigest := retentionDigest(a)
	first := seedQualificationsEnding(t, ctx, db, r.node, r.epoch, aDigest, aJSON, 1, "aba-first", 5*24*time.Hour)
	seedAnchors(r, 1, 50, bootID(5), "aba-b", 4*24*time.Hour)
	second := seedQualificationsEnding(t, ctx, db, r.node, r.epoch, aDigest, aJSON, 1, "aba-second", 3*24*time.Hour)
	seedQualifications(t, ctx, db, r.node, r.epoch, r.digest, hostGenerationJSON(t, r.gen), 40, "aba-keep")
	// The first A row is superseded by the second, so only the second is
	// A's anchor today; compact the first by hand as an earlier release
	// would have, once the second did not exist: here, by making it the
	// anchor (the second is not yet accepted).
	if _, e := db.ExecContext(ctx, `UPDATE node_qualifications SET accepted_at=NULL,valid_until=NULL,receipt=NULL,receipt_sha256=NULL WHERE id=$1`, second[0]); e != nil {
		t.Fatal(e)
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(ctx, qualificationAnchorsSQL, r.node, first); e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(ctx, qualificationTombstonesSQL, r.node, first, time.Now()); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal("first compaction", e)
	}
	// Now the second A row is accepted (A again, after B).
	if _, e := db.ExecContext(ctx, `UPDATE node_qualifications SET accepted_at=issued_at+interval '16 seconds',valid_until=issued_at+interval '15 minutes 16 seconds',receipt=jsonb_build_object('host_generation',$2::jsonb),receipt_sha256=repeat('9',64) WHERE id=$1`, second[0], aJSON); e != nil {
		t.Fatal(e)
	}
	r.challenge()
	tombs := r.tombstones()
	if !tombs[second[0]] {
		t.Fatal("second A anchor not compacted")
	}
	var named string
	var n int
	if e := db.QueryRowContext(ctx, `SELECT min(challenge_id),count(*) FROM node_qualification_anchors WHERE node_id=$1 AND generation_sha256=$2`, r.node, aDigest).Scan(&named, &n); e != nil || n != 1 || named != first[0] {
		t.Fatal("A's ledger row", named, n, e)
	}
}

// TestQualificationAnchorConflictTargetIsNamed: the ledger statement names
// its conflict target. A ledger row for a victim's challenge that already
// exists under another digest (a jsonb-equal respelling of its
// host_generation, 5 vs 5.0) is a (node_id, challenge_id) duplicate, which
// must fail loudly rather than be skipped by a bare DO NOTHING.
func TestQualificationAnchorConflictTargetIsNamed(t *testing.T) {
	r := newAnchorNode(t, 3*time.Minute)
	ctx, db := r.ctx, r.db
	ids := seedAnchors(r, 1, 77, bootID(6), "conflict", 48*time.Hour)
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, `INSERT INTO node_qualification_anchors(node_id,generation_sha256,host_generation,challenge_id,receipt_sha256,accepted_at) SELECT node_id,generation_sha256,jsonb_set(receipt->'host_generation','{cgroup_inode}','77.0'::jsonb),id,receipt_sha256,accepted_at FROM node_qualifications WHERE id=$1`, ids[0]); e != nil {
		t.Fatal("respelled ledger row", e)
	}
	if _, e = tx.ExecContext(ctx, qualificationAnchorsSQL, r.node, ids); e == nil {
		t.Fatal("duplicate challenge_id skipped by the ledger statement")
	}
}

// TestQualificationAnchorRetiredAcceptedCompacted: an operator retires an
// accepted row that is the anchor of its generation. It stays live for 7
// days (rule 5′), then is compacted like any anchor: the ledger keeps its
// pair, the tombstone its retirement. Its status is pruned with no
// retirement fields on the wire, and a retire replay is ErrUnavailable.
func TestQualificationAnchorRetiredAcceptedCompacted(t *testing.T) {
	r := newAnchorNode(t, 3*time.Minute)
	ctx, db := r.ctx, r.db
	retiredGen := anchorGeneration(bootID(9), 3)
	r.switchGeneration(retiredGen)
	entry := r.renew(false)
	retirement := QualificationRetirement{Key: entry.key, RetirementKey: retentionKey("retire-accepted", 0), ChallengeID: entry.id, Epoch: entry.epoch, GenerationSHA256: entry.generation}
	if _, e := r.s.RetireQualification(ctx, r.cert, retirement); e != nil {
		t.Fatal(e)
	}
	entry.retired = true
	r.switchGeneration(retentionGeneration(bootID(10)))
	for i := 0; i < 60; i++ {
		r.renew(false)
	}
	// Three days later the retired anchor is still live.
	r.age(3 * 24 * time.Hour)
	r.renew(false)
	if !r.live()[entry.id] {
		t.Fatal("retired row pruned before 7 days")
	}
	r.check("retired, 3 days")
	r.age(5 * 24 * time.Hour)
	r.renew(false)
	if r.live()[entry.id] {
		t.Fatal("retired anchor kept after 7 days")
	}
	r.check("retired, 8 days")
	var key sql.NullString
	if e := db.QueryRowContext(ctx, `SELECT t.retirement_key FROM node_qualification_tombstones t JOIN node_qualification_anchors a ON a.node_id=t.node_id AND a.challenge_id=t.id WHERE t.id=$1`, entry.id).Scan(&key); e != nil || key.String != retirement.RetirementKey {
		t.Fatal("retired anchor's tombstone and ledger row", key, e)
	}
	st, e := r.s.QualificationStatus(ctx, r.cert, entry.key)
	if e != nil || st.Found || st.Pruned == nil || st.RetiredAt != nil || st.RetirementKey != "" || st.Pruned.ChallengeID != entry.id {
		t.Fatal("pruned retired status", st, e)
	}
	wire, _ := json.Marshal(st)
	if strings.Contains(string(wire), "retire") {
		t.Fatal("retirement fields on the wire", string(wire))
	}
	if _, e = r.s.RetireQualification(ctx, r.cert, retirement); !errors.Is(e, ErrUnavailable) {
		t.Fatal("retire replay of a pruned key", e)
	}
}

// TestQualificationAnchorWithoutHostGenerationStaysLive (rule 6′): an
// accepted anchor whose receipt has no host_generation object cannot be a
// ledger row and no reader can match it. It stays live, as under 0069, and
// the challenge still succeeds instead of failing on the ledger CHECK.
func TestQualificationAnchorWithoutHostGenerationStaysLive(t *testing.T) {
	r := newAnchorNode(t, 3*time.Minute)
	ctx, db := r.ctx, r.db
	legacy := seedQualificationsEnding(t, ctx, db, r.node, r.epoch, strings.Repeat("7", 64), hostGenerationJSON(t, r.gen), 2, "nohg", 72*time.Hour)
	if _, e := db.ExecContext(ctx, `UPDATE node_qualifications SET receipt=receipt-'host_generation' WHERE id=ANY($1::text[])`, legacy); e != nil {
		t.Fatal(e)
	}
	// Two rows of one pair whose host_generation object has no boot_id: the
	// older is superseded and may go, the newer is the pair's anchor and
	// stays (the ledger CHECK needs a boot_id).
	noBoot := seedQualificationsEnding(t, ctx, db, r.node, r.epoch, strings.Repeat("6", 64), hostGenerationJSON(t, r.gen), 2, "noboot", 70*time.Hour)
	if _, e := db.ExecContext(ctx, `UPDATE node_qualifications SET receipt=jsonb_set(receipt,'{host_generation}',(receipt->'host_generation')-'boot_id') WHERE id=ANY($1::text[])`, noBoot); e != nil {
		t.Fatal(e)
	}
	seedAnchors(r, 10, 1, bootID(11), "nohg-anchors", 48*time.Hour)
	seedQualificationsEnding(t, ctx, db, r.node, r.epoch, r.digest, hostGenerationJSON(t, r.gen), 40, "nohg-keep", time.Hour)
	r.challenge()
	live := r.live()
	// Both legacy rows are anchors: a NULL pair never has a newer row.
	if !live[legacy[0]] || !live[legacy[1]] || live[noBoot[0]] || !live[noBoot[1]] || ledgerCount(t, ctx, db, r.node) != 10 {
		t.Fatal("legacy rows without host_generation", live[legacy[0]], live[legacy[1]], live[noBoot[0]], live[noBoot[1]], ledgerCount(t, ctx, db, r.node))
	}
}

// TestQualificationAnchorCompactionLockAndConcurrency is §5 item 6's lock
// cases with anchors: the prune of 64 anchors holds the node lock briefly,
// admission's SKIP LOCKED skips the node while it is held, and 8 concurrent
// challenges compact once.
func TestQualificationAnchorCompactionLockAndConcurrency(t *testing.T) {
	r := newAnchorNode(t, 3*time.Minute)
	ctx, db := r.ctx, r.db
	// 8 challenge transactions plus admission's.
	db.SetMaxOpenConns(12)
	seedAnchors(r, 1000, 1, bootID(12), "lock", 48*time.Hour)
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id=$1`, r.node); e != nil {
		t.Fatal(e)
	}
	held := make(chan struct{}, 1)
	release := make(chan struct{})
	var once sync.Once
	pruneHook = func(_ context.Context, _ *sql.Tx, step string, _ []string) error {
		if step == "anchors" {
			once.Do(func() {
				held <- struct{}{}
				<-release
			})
		}
		return nil
	}
	t.Cleanup(func() { pruneHook = nil })
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	start := time.Now()
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, e := r.s.Challenge(ctx, r.cert, retentionKey("lock-race", i), r.digest)
			errs <- e
		}(i)
	}
	<-held
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	var got string
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE SKIP LOCKED`, r.node).Scan(&got); !errors.Is(e, sql.ErrNoRows) {
		t.Fatal("admission locked a node whose compaction holds the lock", e)
	}
	tx.Rollback()
	close(release)
	wg.Wait()
	took := time.Since(start)
	close(errs)
	ok := 0
	for e := range errs {
		switch {
		case e == nil:
			ok++
		case !errors.Is(e, ErrUnavailable):
			t.Fatal(e)
		}
	}
	pruneHook = nil
	if live, tomb := counts(t, ctx, db, r.node); ok != 1 || live != 1000-64+1 || tomb != 64 || ledgerCount(t, ctx, db, r.node) != 64 {
		t.Fatalf("8 concurrent challenges: %d issued, live %d tombstones %d", ok, live, tomb)
	}
	t.Logf("8 concurrent challenges compacting 64 anchors took %v", took)
	if took > 10*time.Second {
		t.Fatalf("compaction held the node lock for %v", took)
	}
	tx, e = db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE SKIP LOCKED`, r.node).Scan(&got); e != nil {
		t.Fatal("admission cannot lock the node after the compaction", e)
	}
}
