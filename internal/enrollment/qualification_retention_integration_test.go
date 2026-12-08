//go:build integration

package enrollment

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The renewal cycle observed at M-B (design §2): about 99.6 rows a day.
const retentionCycle = 867500 * time.Millisecond

func retentionGeneration(boot string) hostruntime.HostGeneration {
	g := qualificationGeneration()
	g.BootID = boot
	return g
}
func retentionDigest(g hostruntime.HostGeneration) string {
	b, _ := json.Marshal(g)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
func retentionReceipt(q QualificationChallenge, g hostruntime.HostGeneration) hostruntime.Receipt {
	r := qualificationReceipt(q)
	r.HostGeneration = &g
	r.ProfileSHA256 = g.ProfileSHA256
	r.Evidence.GuestBootID = g.BootID
	return r
}
func retentionKey(prefix string, i int) string {
	s := sha256.Sum256([]byte(fmt.Sprintf("%s-%d", prefix, i)))
	return hex.EncodeToString(s[:16])
}

// retentionNode drives one enrolled node's renewals on a virtual clock: after
// every renewal all of the node's live rows are moved one cycle into the
// past, so the history ages as on a real node while the test runs in
// seconds. Tombstones are immutable and keep the time they were removed at.
type retentionNode struct {
	t        *testing.T
	s        *Store
	db       *sql.DB
	ctx      context.Context
	cert     *x509.Certificate
	node     string
	seq      int64
	n        int
	ledger   []*retentionEntry
	byID     map[string]*retentionEntry
	gen      hostruntime.HostGeneration
	digest   string
	epoch    int64
	pairSeen map[string]bool
	// pairs is the independent oracle of every accepted (generation,
	// host_generation) pair, keyed generation|jsonb text; pairText is the
	// current generation's jsonb text.
	pairs    map[string]bool
	pairText string
}
type retentionEntry struct {
	order      int
	id, key    string
	epoch      int64
	generation string
	accepted   bool
	receipt    string
	retired    bool
	pair       string
}

func newRetentionNode(t *testing.T) *retentionNode {
	t.Helper()
	s, db, _, _, _, identity := enrolled(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	t.Cleanup(cancel)
	r := &retentionNode{t: t, s: s, db: db, ctx: ctx, cert: leaf(t, identity), node: identity.NodeID, byID: map[string]*retentionEntry{}, pairSeen: map[string]bool{}, pairs: map[string]bool{}}
	r.switchGeneration(retentionGeneration("01234567-89ab-cdef-0123-456789abcdef"))
	return r
}
func (r *retentionNode) switchGeneration(g hostruntime.HostGeneration) {
	r.t.Helper()
	r.gen, r.digest = g, retentionDigest(g)
	raw, _ := json.Marshal(g)
	if e := r.db.QueryRowContext(r.ctx, `SELECT $1::jsonb::text`, string(raw)).Scan(&r.pairText); e != nil {
		r.t.Fatal(e)
	}
	r.seq++
	if _, e := r.s.Heartbeat(r.ctx, r.cert, r.seq, qualificationCaps(r.digest)); e != nil {
		r.t.Fatal(e)
	}
	if e := r.db.QueryRowContext(r.ctx, `SELECT qualification_epoch FROM nodes WHERE id=$1`, r.node).Scan(&r.epoch); e != nil {
		r.t.Fatal(e)
	}
}

// challenge asks for a new key, keeping the heartbeat fresh.
func (r *retentionNode) challenge() (QualificationChallenge, string) {
	r.t.Helper()
	if _, e := r.db.ExecContext(r.ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id=$1`, r.node); e != nil {
		r.t.Fatal(e)
	}
	r.n++
	key := retentionKey(r.node, r.n)
	q, e := r.s.Challenge(r.ctx, r.cert, key, r.digest)
	if e != nil {
		r.t.Fatalf("challenge %d: %v", r.n, e)
	}
	entry := &retentionEntry{order: len(r.ledger), id: q.ID, key: key, epoch: q.Epoch, generation: q.GenerationSHA256}
	r.ledger = append(r.ledger, entry)
	r.byID[q.ID] = entry
	return q, key
}

// renew is one renewal: a challenge, its acceptance unless expire is set,
// and one cycle of virtual time.
func (r *retentionNode) renew(expire bool) *retentionEntry {
	r.t.Helper()
	q, _ := r.challenge()
	entry := r.byID[q.ID]
	if !expire {
		a, e := r.s.AcceptQualification(r.ctx, r.cert, retentionReceipt(q, r.gen))
		if e != nil {
			r.t.Fatalf("accept %d: %v", r.n, e)
		}
		entry.accepted, entry.receipt = true, a.ReceiptSHA256
		entry.pair = r.digest + "|" + r.pairText
		r.pairSeen[r.digest] = true
		r.pairs[entry.pair] = true
	}
	r.age(retentionCycle)
	return entry
}
func (r *retentionNode) age(d time.Duration) {
	r.t.Helper()
	ageQualifications(r.t, r.ctx, r.db, d, `node_id=$2`, r.node)
}
func (r *retentionNode) ids(query string) map[string]bool {
	r.t.Helper()
	rows, e := r.db.QueryContext(r.ctx, query, r.node)
	if e != nil {
		r.t.Fatal(e)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			r.t.Fatal(e)
		}
		out[id] = true
	}
	if e = rows.Err(); e != nil {
		r.t.Fatal(e)
	}
	return out
}
func (r *retentionNode) live() map[string]bool {
	return r.ids(`SELECT id FROM node_qualifications WHERE node_id=$1`)
}
func (r *retentionNode) tombstones() map[string]bool {
	return r.ids(`SELECT id FROM node_qualification_tombstones WHERE node_id=$1`)
}

// check verifies every keep-rule and every reader of docs §4 against the
// ledger, with anchors compacted into node_qualification_anchors and retired
// rows removed after 7 days (docs/qualification-anchor-retention.md §2). It
// returns the live and tombstone counts.
func (r *retentionNode) check(label string) (int, int) {
	t := r.t
	t.Helper()
	live, tomb := r.live(), r.tombstones()
	if len(live)+len(tomb) != len(r.ledger) {
		t.Fatalf("%s: live %d + tombstones %d != issued %d", label, len(live), len(tomb), len(r.ledger))
	}
	for id := range live {
		if tomb[id] || r.byID[id] == nil {
			t.Fatalf("%s: row %s is live and tombstoned, or unknown", label, id)
		}
	}
	// Tombstones keep every field but the body, retirement included.
	rows, e := r.db.QueryContext(r.ctx, `SELECT id,request_key,epoch,generation_sha256,COALESCE(receipt_sha256,''),accepted_at IS NOT NULL,retired_at IS NOT NULL,retirement_key IS NOT NULL,removed_at-GREATEST(expires_at,accepted_at,valid_until,retired_at)>interval '24 hours',accepted_at IS NOT NULL OR expires_at<=removed_at,retired_at IS NULL OR removed_at-retired_at>interval '7 days' FROM node_qualification_tombstones WHERE node_id=$1`, r.node)
	if e != nil {
		t.Fatal(e)
	}
	for rows.Next() {
		var id, key, generation, receipt string
		var epoch int64
		var accepted, retired, retirementKey, old, settled, retiredOld bool
		if e = rows.Scan(&id, &key, &epoch, &generation, &receipt, &accepted, &retired, &retirementKey, &old, &settled, &retiredOld); e != nil {
			t.Fatal(e)
		}
		l := r.byID[id]
		if l == nil || l.key != key || l.epoch != epoch || l.generation != generation || l.receipt != receipt || l.accepted != accepted || l.retired != retired || retired != retirementKey {
			t.Fatalf("%s: tombstone %s does not match its row", label, id)
		}
		if !old || !settled || !retiredOld {
			t.Fatalf("%s: tombstone %s broke a keep-rule: old=%v settled=%v retired_old=%v", label, id, old, settled, retiredOld)
		}
	}
	rows.Close()
	// Every ledger row is a tombstoned, accepted challenge of this node.
	rows, e = r.db.QueryContext(r.ctx, `SELECT challenge_id,generation_sha256,receipt_sha256,host_generation::text FROM node_qualification_anchors WHERE node_id=$1`, r.node)
	if e != nil {
		t.Fatal(e)
	}
	for rows.Next() {
		var id, generation, receipt, hg string
		if e = rows.Scan(&id, &generation, &receipt, &hg); e != nil {
			t.Fatal(e)
		}
		l := r.byID[id]
		if l == nil || !tomb[id] || !l.accepted || l.generation != generation || l.receipt != receipt || l.pair != generation+"|"+hg {
			t.Fatalf("%s: ledger row %s is not a compacted accepted challenge", label, id)
		}
	}
	rows.Close()
	// The 40 newest and the current row stay.
	for i := len(r.ledger) - 1; i >= 0 && i >= len(r.ledger)-QualificationKeepNewest; i-- {
		if !live[r.ledger[i].id] {
			t.Fatalf("%s: row %d of the 40 newest was pruned", label, i)
		}
	}
	var current sql.NullString
	if e = r.db.QueryRowContext(r.ctx, `SELECT qualification_id FROM nodes WHERE id=$1`, r.node).Scan(&current); e != nil {
		t.Fatal(e)
	}
	if current.Valid && !live[current.String] {
		t.Fatalf("%s: current row pruned", label)
	}
	// Rows younger than 24 h, unsettled rows and retirements under 7 days.
	var young, unsettled, retiredYoung int
	if e = r.db.QueryRowContext(r.ctx, `SELECT count(*) FILTER (WHERE GREATEST(expires_at,accepted_at,valid_until,retired_at)>=clock_timestamp()-interval '24 hours'),count(*) FILTER (WHERE accepted_at IS NULL AND expires_at>clock_timestamp()),count(*) FILTER (WHERE retired_at>=clock_timestamp()-interval '7 days') FROM node_qualifications WHERE node_id=$1`, r.node).Scan(&young, &unsettled, &retiredYoung); e != nil {
		t.Fatal(e)
	}
	r.checkPairs(label)
	// observe-qualification.sh:591 reads exactly the 40 newest issued rows.
	rows, e = r.db.QueryContext(r.ctx, `SELECT q.id FROM node_qualifications q JOIN nodes n ON n.id = q.node_id WHERE q.node_id = $1 ORDER BY q.issued_at DESC LIMIT 40`, r.node)
	if e != nil {
		t.Fatal(e)
	}
	i := len(r.ledger) - 1
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			t.Fatal(e)
		}
		if id != r.ledger[i].id {
			t.Fatalf("%s: observe row %d is %s, want %s", label, len(r.ledger)-1-i, id, r.ledger[i].id)
		}
		i--
	}
	rows.Close()
	// Bounded: one day of renewals, the keep window, young retirements and
	// unsettled rows, plus at most one prune batch of backlog. Anchors no
	// longer count once they are a day old.
	if limit := young + QualificationKeepNewest + retiredYoung + unsettled + QualificationPruneBatch; len(r.ledger) > 300 && len(live) > limit {
		t.Fatalf("%s: %d live rows, above %d", label, len(live), limit)
	}
	return len(live), len(tomb)
}

// checkPairs verifies that the pair set over live rows and the ledger equals
// the oracle: no accepted pair was lost and none invented.
// restart_generation.go, reboot_ownership.go,
// checkpoint_transition_preparation.go and the multi-generation set read
// exactly this set (internal/machines tests run the readers themselves).
func (r *retentionNode) checkPairs(label string) {
	t := r.t
	t.Helper()
	pairs := r.ids(`SELECT generation_sha256||'|'||(receipt->'host_generation')::text FROM node_qualifications WHERE node_id=$1 AND accepted_at IS NOT NULL AND jsonb_typeof(receipt->'host_generation')='object' UNION SELECT generation_sha256||'|'||host_generation::text FROM node_qualification_anchors WHERE node_id=$1`)
	if len(pairs) != len(r.pairs) {
		t.Fatalf("%s: accepted pair set has %d pairs, oracle %d", label, len(pairs), len(r.pairs))
	}
	for p := range r.pairs {
		if !pairs[p] {
			t.Fatalf("%s: accepted pair %s lost", label, p[:8])
		}
	}
	distinct := r.ids(`SELECT generation_sha256 FROM node_qualifications WHERE node_id=$1 AND accepted_at IS NOT NULL AND jsonb_typeof(receipt->'host_generation')='object' UNION SELECT generation_sha256 FROM node_qualification_anchors WHERE node_id=$1`)
	generations := map[string]bool{}
	for p := range r.pairs {
		generations[p[:64]] = true
	}
	if len(distinct) != len(generations) {
		t.Fatalf("%s: accepted generation set changed: %d != %d", label, len(distinct), len(generations))
	}
}

// TestQualificationRetentionElevenDayHistory is design §6 "Tests": a node
// that keeps renewing for 11.5 virtual days (more than 1,100 challenges,
// past the old 1,024 lifetime cap) through generation changes (A→B→A→C),
// unaccepted expiries and an explicit retirement. After every 100 renewals
// every keep-rule and every reader holds, and at the end every pruned key is
// refused on replay without a new row and answers status as typed pruned.
func TestQualificationRetentionElevenDayHistory(t *testing.T) {
	r := newRetentionNode(t)
	genA := r.gen
	genB := retentionGeneration("11111111-2222-3333-4444-555555555555")
	genC := retentionGeneration("66666666-7777-8888-9999-aaaaaaaaaaaa")
	var retiredEntry *retentionEntry
	maxLive := 0
	for i := 1; i <= 1150; i++ {
		switch i {
		case 300:
			r.switchGeneration(genB)
		case 600:
			r.switchGeneration(genA)
		case 900:
			r.switchGeneration(genC)
		}
		expire := i%97 == 0
		if i == 400 {
			// An operator recovery retires the newest challenge.
			q, key := r.challenge()
			entry := r.byID[q.ID]
			if _, e := r.s.RetireQualification(r.ctx, r.cert, QualificationRetirement{Key: key, RetirementKey: retentionKey("retire", i), ChallengeID: q.ID, Epoch: q.Epoch, GenerationSHA256: q.GenerationSHA256}); e != nil {
				t.Fatal(e)
			}
			entry.retired = true
			retiredEntry = entry
			r.age(retentionCycle)
			continue
		}
		r.renew(expire)
		if i%200 == 0 {
			if _, e := r.db.ExecContext(r.ctx, `VACUUM node_qualifications`); e != nil {
				t.Fatal(e)
			}
		}
		if i%100 == 0 {
			live, _ := r.check(fmt.Sprintf("renewal %d", i))
			if live > maxLive {
				maxLive = live
			}
		}
	}
	live, tomb := r.check("end")
	t.Logf("issued %d, live %d (max %d), tombstones %d", len(r.ledger), live, maxLive, tomb)
	if len(r.ledger) <= 1100 || tomb < len(r.ledger)-260 || maxLive > 260 {
		t.Fatalf("retention did not bound the history: issued %d live %d max %d tombstones %d", len(r.ledger), live, maxLive, tomb)
	}
	// The retirement happened about 7.5 virtual days before the end: its row
	// is pruned, and its tombstone keeps the retirement (rule 5′).
	var retirementKey sql.NullString
	if e := r.db.QueryRowContext(r.ctx, `SELECT retirement_key FROM node_qualification_tombstones WHERE id=$1 AND removed_at-retired_at>interval '7 days'`, retiredEntry.id).Scan(&retirementKey); e != nil || !retirementKey.Valid || retirementKey.String != retentionKey("retire", 400) {
		t.Fatal("retired row not pruned into its tombstone after 7 days", retirementKey, e)
	}
	// Replay every pruned key: refused like an expired key (ErrConflict for an
	// earlier epoch, ErrUnavailable for this one), never a new row.
	tombs := r.tombstones()
	before := len(r.live())
	sameEpoch, otherEpoch := 0, 0
	for i, l := range r.ledger {
		if !tombs[l.id] {
			continue
		}
		if i%100 == 0 {
			if _, e := r.db.ExecContext(r.ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id=$1`, r.node); e != nil {
				t.Fatal(e)
			}
		}
		_, e := r.s.Challenge(r.ctx, r.cert, l.key, r.digest)
		switch {
		case l.epoch == r.epoch && errors.Is(e, ErrUnavailable):
			sameEpoch++
		case l.epoch != r.epoch && errors.Is(e, ErrConflict):
			otherEpoch++
		default:
			t.Fatalf("replayed pruned key %d (epoch %d, now %d): %v", l.order, l.epoch, r.epoch, e)
		}
	}
	if sameEpoch == 0 || otherEpoch == 0 || len(r.live()) != before {
		t.Fatalf("replay coverage %d/%d or rows changed %d -> %d", sameEpoch, otherEpoch, before, len(r.live()))
	}
	// Status of a pruned key is typed: not found, with its tombstone.
	for _, l := range r.ledger {
		if !tombs[l.id] || !l.accepted {
			continue
		}
		st, e := r.s.QualificationStatus(r.ctx, r.cert, l.key)
		if e != nil || st.Found || st.Challenge != nil || st.Pruned == nil || st.Pruned.ChallengeID != l.id || st.Pruned.ReceiptSHA256 != l.receipt || st.Pruned.Epoch != l.epoch || st.Pruned.AcceptedAt == nil || st.Pruned.RemovedAt.IsZero() {
			t.Fatalf("pruned status: %+v %v", st, e)
		}
		if _, e = r.s.RetireQualification(r.ctx, r.cert, QualificationRetirement{Key: l.key, RetirementKey: retentionKey("late", l.order), ChallengeID: l.id, Epoch: l.epoch, GenerationSHA256: l.generation}); !errors.Is(e, ErrUnavailable) {
			t.Fatal("pruned key retired", e)
		}
		break
	}
	unknown, e := r.s.QualificationStatus(r.ctx, r.cert, retentionKey("never", 0))
	if e != nil || unknown.Found || unknown.Pruned != nil {
		t.Fatal("unknown key status", unknown, e)
	}
	// A pruned challenge's result is refused like an expired one.
	for _, l := range r.ledger {
		if tombs[l.id] && l.epoch == r.epoch {
			if _, e = r.s.AcceptQualification(r.ctx, r.cert, retentionReceipt(QualificationChallenge{ID: l.id, NodeID: r.node, Epoch: l.epoch, GenerationSHA256: l.generation, IssuedAt: time.Now().Add(-time.Second)}, r.gen)); !errors.Is(e, ErrUnavailable) {
				t.Fatal("pruned challenge result", e)
			}
			break
		}
	}
	// The node renews normally afterwards.
	r.renew(false)
	r.check("after replays")
}

// seedQualifications inserts n settled, accepted rows for node, issued one
// cycle apart and ending two days ago, all of one generation and
// host_generation. It returns their IDs oldest first.
func seedQualifications(t *testing.T, ctx context.Context, db *sql.DB, node string, epoch int64, generation, hostGeneration string, n int, tag string) []string {
	t.Helper()
	return seedQualificationsEnding(t, ctx, db, node, epoch, generation, hostGeneration, n, tag, 48*time.Hour)
}
func seedQualificationsEnding(t *testing.T, ctx context.Context, db *sql.DB, node string, epoch int64, generation, hostGeneration string, n int, tag string, ago time.Duration) []string {
	t.Helper()
	return seedQualificationRows(t, ctx, db, node, epoch, generation, hostGeneration, n, tag, ago, qualificationSeed{})
}

// qualificationSeed builds seeded rows in their final state: 0072 refuses
// rewriting an accepted row, or back-dating a retirement, by UPDATE.
type qualificationSeed struct {
	// receipt is a SQL expression over $4 (the host_generation JSON); the
	// default is jsonb_build_object('host_generation',$4::jsonb).
	receipt string
	// retiredAgo > 0 builds every row retired that long ago, each with its
	// own retirement key (md5 of its ID).
	retiredAgo time.Duration
	// tied accepts every row at one instant (valid for the same 15 min).
	tied bool
}

func seedQualificationRows(t *testing.T, ctx context.Context, db *sql.DB, node string, epoch int64, generation, hostGeneration string, n int, tag string, ago time.Duration, seed qualificationSeed) []string {
	t.Helper()
	receipt := seed.receipt
	if receipt == "" {
		receipt = `jsonb_build_object('host_generation',$4::jsonb)`
	}
	rows, e := db.QueryContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until,retired_at,retirement_key)
 SELECT md5($1||$6||'id'||i),$1,md5($1||$6||'key'||i),$2,$3,t,t+interval '5 minutes',encode(sha256(convert_to($1||$6||i,'UTF8')),'hex'),`+receipt+`,a+interval '16 seconds',a+interval '15 minutes 16 seconds',r,CASE WHEN r IS NOT NULL THEN md5(md5($1||$6||'id'||i)) END
 FROM generate_series(1,$5) i, LATERAL (SELECT clock_timestamp()-$7::double precision*interval '1 second'-($5-i)*interval '867 seconds' AS t) x,
 LATERAL (SELECT CASE WHEN $9 THEN now()-$7::double precision*interval '1 second' ELSE x.t END AS a,CASE WHEN $8::double precision>0 THEN clock_timestamp()-$8::double precision*interval '1 second' END AS r) y
 RETURNING id,issued_at`, node, epoch, generation, hostGeneration, n, tag, ago.Seconds(), seed.retiredAgo.Seconds(), seed.tied)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	type row struct {
		id string
		at time.Time
	}
	var out []row
	for rows.Next() {
		var x row
		if e = rows.Scan(&x.id, &x.at); e != nil {
			t.Fatal(e)
		}
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].at.Before(out[j].at) })
	ids := make([]string, len(out))
	for i, x := range out {
		ids[i] = x.id
	}
	return ids
}
func hostGenerationJSON(t *testing.T, g hostruntime.HostGeneration) string {
	b, e := json.Marshal(g)
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}
func counts(t *testing.T, ctx context.Context, db *sql.DB, node string) (int, int) {
	t.Helper()
	var live, tomb int
	if e := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM node_qualifications WHERE node_id=$1),(SELECT count(*) FROM node_qualification_tombstones WHERE node_id=$1)`, node).Scan(&live, &tomb); e != nil {
		t.Fatal(e)
	}
	return live, tomb
}

// TestQualificationRetentionUpgradeBacklogPairAnchors is the upgrade case: a
// node at the old 1,024 cap, all rows older than a day. Each challenge prunes
// exactly 64 rows, oldest first, so the first challenge after the upgrade
// succeeds instead of being refused. A legacy receipt with another
// host_generation for the same generation (as a policy upgrade rewrote, see
// TestLegacyQualificationIsNotCurrentAfterPolicyUpgrade) is its own anchor:
// since 0071 it is compacted into its own ledger row, with its own spelling.
func TestQualificationRetentionUpgradeBacklogPairAnchors(t *testing.T) {
	r := newRetentionNode(t)
	ctx, db := r.ctx, r.db
	g := hostGenerationJSON(t, r.gen)
	legacy := r.gen
	legacy.PreflightPolicySHA256 = ""
	legacyIDs := seedQualificationsEnding(t, ctx, db, r.node, r.epoch, r.digest, hostGenerationJSON(t, legacy), 4, "legacy", 48*time.Hour+1020*867*time.Second+time.Hour)
	ids := seedQualifications(t, ctx, db, r.node, r.epoch, r.digest, g, 1020, "seed")
	if live, _ := counts(t, ctx, db, r.node); live != 1024 {
		t.Fatal("seed", live)
	}
	start := time.Now()
	q, _ := r.challenge()
	took := time.Since(start)
	live, tomb := counts(t, ctx, db, r.node)
	if live != 1024-64+1 || tomb != 64 {
		t.Fatalf("first challenge after upgrade: live %d tombstones %d", live, tomb)
	}
	t.Logf("challenge pruning 64 of 1,024 rows took %v", took)
	if took > 5*time.Second {
		t.Fatalf("prune held the node lock for %v", took)
	}
	// Oldest first: the 4 legacy rows go first, their anchor (the newest
	// legacy row) into the ledger; then 60 seed rows, which are superseded by
	// the seed's newer rows and get no ledger row.
	tombs := r.tombstones()
	for i, id := range legacyIDs {
		if !tombs[id] {
			t.Fatalf("legacy row %d kept", i)
		}
	}
	for i, id := range ids {
		if tombs[id] != (i < 60) {
			t.Fatalf("seed row %d tombstoned=%v", i, tombs[id])
		}
	}
	var anchor string
	if e := db.QueryRowContext(ctx, `SELECT challenge_id FROM node_qualification_anchors WHERE node_id=$1 AND generation_sha256=$2 AND host_generation=$3::jsonb`, r.node, r.digest, hostGenerationJSON(t, legacy)).Scan(&anchor); e != nil || anchor != legacyIDs[3] {
		t.Fatal("legacy anchor not compacted into its own ledger row", anchor, e)
	}
	var ledger int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM node_qualification_anchors WHERE node_id=$1`, r.node).Scan(&ledger); e != nil || ledger != 1 {
		t.Fatal("ledger rows", ledger, e)
	}
	if _, e := r.s.AcceptQualification(ctx, r.cert, retentionReceipt(q, r.gen)); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 40; i++ {
		r.age(retentionCycle)
		r.renew(false)
	}
	live, _ = counts(t, ctx, db, r.node)
	// Pruned down to the 40 newest and the rows of the last day.
	var young int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM node_qualifications WHERE node_id=$1 AND GREATEST(expires_at,accepted_at,valid_until)>=clock_timestamp()-interval '24 hours'`, r.node).Scan(&young); e != nil {
		t.Fatal(e)
	}
	if live > QualificationKeepNewest+young+1 {
		t.Fatalf("backlog not drained: live %d young %d", live, young)
	}
	// Both spellings still answer the pair readers, live or compacted.
	for _, hg := range []string{g, hostGenerationJSON(t, legacy)} {
		var exists bool
		if e := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM node_qualifications WHERE node_id=$1 AND generation_sha256=$2 AND accepted_at IS NOT NULL AND receipt->'host_generation'=$3::jsonb) OR EXISTS(SELECT 1 FROM node_qualification_anchors WHERE node_id=$1 AND generation_sha256=$2 AND host_generation=$3::jsonb)`, r.node, r.digest, hg).Scan(&exists); e != nil || !exists {
			t.Fatal("host_generation pair lost", e)
		}
	}
}

// TestQualificationPruneIsAtomicWithChallenge: the prune commits only with
// the new row. A refused challenge (a pending one, or an INSERT that fails)
// leaves the history and the tombstones exactly as they were.
func TestQualificationPruneIsAtomicWithChallenge(t *testing.T) {
	r := newRetentionNode(t)
	ctx, db := r.ctx, r.db
	seedQualifications(t, ctx, db, r.node, r.epoch, r.digest, hostGenerationJSON(t, r.gen), 200, "atomic")
	// A failing INSERT after the prune: a test trigger in this test schema.
	if _, e := db.ExecContext(ctx, `CREATE FUNCTION retention_test_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$`); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `CREATE TRIGGER retention_test_fail BEFORE INSERT ON node_qualifications FOR EACH ROW EXECUTE FUNCTION retention_test_fail()`); e != nil {
		t.Fatal(e)
	}
	if _, e := r.s.Challenge(ctx, r.cert, retentionKey("fail", 1), r.digest); e == nil || !strings.Contains(e.Error(), "injected") {
		t.Fatal("injected insert failure", e)
	}
	if live, tomb := counts(t, ctx, db, r.node); live != 200 || tomb != 0 {
		t.Fatalf("failed challenge kept its prune: live %d tombstones %d", live, tomb)
	}
	if _, e := db.ExecContext(ctx, `DROP TRIGGER retention_test_fail ON node_qualifications`); e != nil {
		t.Fatal(e)
	}
	q, _ := r.challenge()
	if live, tomb := counts(t, ctx, db, r.node); live != 200-64+1 || tomb != 64 {
		t.Fatalf("challenge: live %d tombstones %d", live, tomb)
	}
	// q is pending: another key is refused, and its prune rolls back.
	if _, e := r.s.Challenge(ctx, r.cert, retentionKey("pending", 1), r.digest); !errors.Is(e, ErrUnavailable) {
		t.Fatal("parallel challenge", e)
	}
	if live, tomb := counts(t, ctx, db, r.node); live != 137 || tomb != 64 {
		t.Fatalf("refused challenge kept its prune: live %d tombstones %d", live, tomb)
	}
	// The pending row itself is never a victim, and its replay is idempotent.
	again, e := r.s.Challenge(ctx, r.cert, r.ledger[len(r.ledger)-1].key, r.digest)
	if e != nil || again != q {
		t.Fatal("replay of the pending key", again, e)
	}
}

// TestQualificationConcurrentChallengesPruneOnce: challenges for one node
// serialize on the nodes row lock. Distinct keys: one is issued, the rest see
// it pending, and exactly one prune committed. One key: every caller gets
// the same challenge and one row.
func TestQualificationConcurrentChallengesPruneOnce(t *testing.T) {
	r := newRetentionNode(t)
	ctx, db := r.ctx, r.db
	seedQualifications(t, ctx, db, r.node, r.epoch, r.digest, hostGenerationJSON(t, r.gen), 300, "concurrent")
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id=$1`, r.node); e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	issued := make(chan QualificationChallenge, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			q, e := r.s.Challenge(ctx, r.cert, retentionKey("race", i), r.digest)
			if e == nil {
				issued <- q
			}
			errs <- e
		}(i)
	}
	wg.Wait()
	close(errs)
	close(issued)
	ok := 0
	for e := range errs {
		switch {
		case e == nil:
			ok++
		case !errors.Is(e, ErrUnavailable):
			t.Fatal(e)
		}
	}
	if live, tomb := counts(t, ctx, db, r.node); ok != 1 || live != 300-64+1 || tomb != 64 {
		t.Fatalf("distinct keys: %d issued, live %d tombstones %d", ok, live, tomb)
	}
	q := <-issued
	if _, e := r.s.AcceptQualification(ctx, r.cert, retentionReceipt(q, r.gen)); e != nil {
		t.Fatal(e)
	}
	same := retentionKey("same", 0)
	results := make(chan QualificationChallenge, 8)
	errs = make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q, e := r.s.Challenge(ctx, r.cert, same, r.digest)
			results <- q
			errs <- e
		}()
	}
	wg.Wait()
	close(errs)
	close(results)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	var first *QualificationChallenge
	for q := range results {
		if first == nil {
			c := q
			first = &c
		} else if q != *first {
			t.Fatal("same key gave different challenges")
		}
	}
	if live, tomb := counts(t, ctx, db, r.node); live != 300-128+2 || tomb != 128 {
		t.Fatalf("same key: live %d tombstones %d", live, tomb)
	}
}

// TestQualificationPruneHoldsNodeLockAdmissionSkips: the prune runs under the
// nodes row lock that admission takes with FOR UPDATE SKIP LOCKED
// (machines/admission.go:212). While a challenge waits for or holds the lock,
// admission's statement skips the node; once it commits, the node is
// lockable again and the prune is visible with its new row.
func TestQualificationPruneHoldsNodeLockAdmissionSkips(t *testing.T) {
	r := newRetentionNode(t)
	ctx, db := r.ctx, r.db
	seedQualifications(t, ctx, db, r.node, r.epoch, r.digest, hostGenerationJSON(t, r.gen), 1000, "skip")
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id=$1`, r.node); e != nil {
		t.Fatal(e)
	}
	holder, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer holder.Rollback()
	var id string
	if e = holder.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, r.node).Scan(&id); e != nil {
		t.Fatal(e)
	}
	var holderPID int
	if e = holder.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&holderPID); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() {
		_, e := r.s.Challenge(ctx, r.cert, retentionKey("skip", 1), r.digest)
		done <- e
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting bool
		if e = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND application_name=current_setting('application_name') AND pid<>pg_backend_pid() AND wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%nodes%' AND query NOT LIKE '%pg_stat_activity%')`, holderPID).Scan(&waiting); e != nil {
			t.Fatal(e)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("challenge never waited on the node lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// admissionTry is admission's statement (machines/admission.go:212).
	admissionTry := func() (bool, error) {
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			return false, e
		}
		defer tx.Rollback()
		var got string
		e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE SKIP LOCKED`, r.node).Scan(&got)
		if errors.Is(e, sql.ErrNoRows) {
			return false, nil
		}
		return e == nil, e
	}
	admission := func() bool {
		ok, e := admissionTry()
		if e != nil {
			t.Fatal(e)
		}
		return ok
	}
	if admission() {
		t.Fatal("admission locked a node whose lock is held")
	}
	if live, tomb := counts(t, ctx, db, r.node); live != 1000 || tomb != 0 {
		t.Fatal("prune ran before the node lock", live, tomb)
	}
	if e = holder.Commit(); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	if live, tomb := counts(t, ctx, db, r.node); live != 1000-64+1 || tomb != 64 {
		t.Fatal("challenge after the lock", live, tomb)
	}
	if !admission() {
		t.Fatal("admission cannot lock the node after the challenge")
	}
	// While challenges keep pruning 64 rows each, admission's statement
	// still finds the node unlocked between them.
	stop := make(chan struct{})
	got := make(chan int, 1)
	failed := make(chan error, 1)
	go func() {
		n := 0
		for {
			select {
			case <-stop:
				got <- n
				return
			default:
			}
			ok, e := admissionTry()
			if e != nil {
				failed <- e
				got <- n
				return
			}
			if ok {
				n++
			}
		}
	}()
	for i := 2; i < 8; i++ {
		// Six minutes pass: the last challenge's window closes.
		ageQualifications(t, ctx, db, 6*time.Minute, `node_id=$2 AND accepted_at IS NULL`, r.node)

		if _, e = db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id=$1`, r.node); e != nil {
			t.Fatal(e)
		}
		start := time.Now()
		if _, e = r.s.Challenge(ctx, r.cert, retentionKey("skip", i), r.digest); e != nil {
			t.Fatal(e)
		}
		if took := time.Since(start); took > 5*time.Second {
			t.Fatalf("challenge %d took %v", i, took)
		}
	}
	close(stop)
	n := <-got
	select {
	case e = <-failed:
		t.Fatal(e)
	default:
	}
	if n == 0 {
		t.Fatal("admission never locked the node between challenges")
	}
	if _, tomb := counts(t, ctx, db, r.node); tomb != 7*64 {
		t.Fatal("tombstones", tomb)
	}
}

// TestQualificationHistoryFullAndRateLimitAreTyped: the 1,024 backstop and the
// daily rate refuse with their own errors, never ErrUnavailable, after
// the prune (rolled back with the refusal). A replay of an issued key is
// never limited.
func TestQualificationHistoryFullAndRateLimitAreTyped(t *testing.T) {
	r := newRetentionNode(t)
	ctx, db := r.ctx, r.db
	// 1,024 rows retired two days ago: recovery evidence, kept for 7 days.
	ids := seedQualificationRows(t, ctx, db, r.node, r.epoch, r.digest, hostGenerationJSON(t, r.gen), QualificationHistoryCap, "full", 48*time.Hour, qualificationSeed{retiredAgo: 48 * time.Hour})
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id=$1`, r.node); e != nil {
		t.Fatal(e)
	}
	_, e := r.s.Challenge(ctx, r.cert, retentionKey("full", 1), r.digest)
	if !errors.Is(e, ErrQualificationHistoryFull) || errors.Is(e, ErrUnavailable) {
		t.Fatal("history full", e)
	}
	if live, tomb := counts(t, ctx, db, r.node); live != QualificationHistoryCap || tomb != 0 {
		t.Fatal("history full changed rows", live, tomb)
	}
	// The database refuses to remove a retired row under 7 days old even
	// with its exact tombstone.
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(ctx, `WITH d AS (DELETE FROM node_qualifications WHERE id=$1 RETURNING *) INSERT INTO node_qualification_tombstones(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at,retirement_key) SELECT id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at,retirement_key FROM d`, ids[0]); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(); !constraintError(e, "node_qualification_tombstone_required") {
		t.Fatal("retired row removed", e)
	}
	// The daily rate, on a node at the cap whose rows are not retired and
	// whose newest 255 were issued within the last 24 h (0072 refuses
	// un-retiring or moving the rows above, so this is a second node).
	r = newRetentionNode(t)
	ctx, db = r.ctx, r.db
	seedQualifications(t, ctx, db, r.node, r.epoch, r.digest, hostGenerationJSON(t, r.gen), QualificationHistoryCap-(QualificationDailyChallenges-1), "rate-old")
	if _, e = db.ExecContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until)
 SELECT md5($1||'rate-recent-id'||i),$1,md5($1||'rate-recent-key'||i),$2,$3,clock_timestamp()-interval '30 minutes',clock_timestamp()-interval '25 minutes',encode(sha256(convert_to($1||'rate-recent'||i,'UTF8')),'hex'),jsonb_build_object('host_generation',$4::jsonb),clock_timestamp()-interval '29 minutes',clock_timestamp()-interval '14 minutes'
 FROM generate_series(1,$5) i`, r.node, r.epoch, r.digest, hostGenerationJSON(t, r.gen), QualificationDailyChallenges-1); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id=$1`, r.node); e != nil {
		t.Fatal(e)
	}

	q, key := r.challenge() // the 256th within 24 h
	if _, e = r.s.AcceptQualification(ctx, r.cert, retentionReceipt(q, r.gen)); e != nil {
		t.Fatal(e)
	}
	live, tomb := counts(t, ctx, db, r.node)
	_, e = r.s.Challenge(ctx, r.cert, retentionKey("rate", 1), r.digest)
	if !errors.Is(e, ErrQualificationRateLimited) || errors.Is(e, ErrUnavailable) || errors.Is(e, ErrQualificationHistoryFull) {
		t.Fatal("rate limit", e)
	}
	if l, tb := counts(t, ctx, db, r.node); l != live || tb != tomb {
		t.Fatal("rate-limited challenge changed rows", l, tb)
	}
	if replay, e := r.s.Challenge(ctx, r.cert, key, r.digest); e != nil || replay != q {
		t.Fatal("replay of an issued key was limited", e)
	}
	var recent int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM node_qualifications WHERE node_id=$1 AND issued_at>clock_timestamp()-interval '24 hours'`, r.node).Scan(&recent); e != nil || recent != QualificationDailyChallenges {
		t.Fatal("recent", recent, e)
	}
	r.age(24*time.Hour + time.Minute)
	if _, e = r.s.Challenge(ctx, r.cert, retentionKey("rate", 2), r.digest); e != nil {
		t.Fatal("challenge after the window", e)
	}
}

func constraintError(e error, name string) bool {
	var pg *pgconn.PgError
	return errors.As(e, &pg) && pg.ConstraintName == name
}

// TestQualificationTombstoneDatabaseGuards: migration 0069 keeps "one key,
// one challenge" and the tombstone record in the database itself.
func TestQualificationTombstoneDatabaseGuards(t *testing.T) {
	r := newRetentionNode(t)
	ctx, db := r.ctx, r.db
	ids := seedQualifications(t, ctx, db, r.node, r.epoch, r.digest, hostGenerationJSON(t, r.gen), 100, "guard")
	r.challenge()
	tombs := r.tombstones()
	if len(tombs) != 60 || !tombs[ids[0]] || tombs[ids[60]] {
		t.Fatal("tombstones", len(tombs))
	}
	var key string
	if e := db.QueryRowContext(ctx, `SELECT request_key FROM node_qualification_tombstones WHERE id=$1`, ids[0]).Scan(&key); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256) VALUES(md5('fresh'),$1,$2,$3,$4)`, r.node, key, r.epoch, r.digest); !constraintError(e, "node_qualification_key_tombstoned") {
		t.Fatal("tombstoned key reinserted", e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256) VALUES($2,$1,md5('fresh'),$3,$4)`, r.node, ids[0], r.epoch, r.digest); !constraintError(e, "node_qualification_key_tombstoned") {
		t.Fatal("tombstoned id reinserted", e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE node_qualification_tombstones SET receipt_sha256=repeat('0',64) WHERE id=$1`, ids[0]); !constraintError(e, "node_qualification_tombstone_immutable") {
		t.Fatal("tombstone updated", e)
	}
	if _, e := db.ExecContext(ctx, `DELETE FROM node_qualification_tombstones WHERE id=$1`, ids[0]); !constraintError(e, "node_qualification_tombstone_immutable") {
		t.Fatal("tombstone deleted", e)
	}
	if _, e := db.ExecContext(ctx, `DELETE FROM node_qualifications WHERE id=$1`, ids[80]); !constraintError(e, "node_qualification_tombstone_required") {
		t.Fatal("row deleted without a tombstone", e)
	}
	// A tombstone that does not match its row is no tombstone.
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(ctx, `WITH d AS (DELETE FROM node_qualifications WHERE id=$1 RETURNING *) INSERT INTO node_qualification_tombstones(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until) SELECT id,node_id,request_key,epoch,generation_sha256,repeat('0',64),issued_at,expires_at,accepted_at,valid_until FROM d`, ids[80]); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(); !constraintError(e, "node_qualification_tombstone_required") {
		t.Fatal("mismatched tombstone accepted", e)
	}
	// The keep-rules hold in the database for any code path: a move with an
	// exact tombstone is refused for an anchor (ids[99], the newest accepted
	// row of the pair) and for an unsettled row under 24 h (the new
	// challenge), and allowed for a superseded old row (ids[80], rolled back).
	pending := ""
	if e = db.QueryRowContext(ctx, `SELECT id FROM node_qualifications WHERE node_id=$1 AND accepted_at IS NULL`, r.node).Scan(&pending); e != nil {
		t.Fatal(e)
	}
	move := func(id string) error {
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		if _, e = tx.ExecContext(ctx, `WITH d AS (DELETE FROM node_qualifications WHERE id=$1 RETURNING *) INSERT INTO node_qualification_tombstones(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until) SELECT id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until FROM d`, id); e != nil {
			t.Fatal(e)
		}
		_, e = tx.ExecContext(ctx, `SET CONSTRAINTS node_qualification_tombstone_required IMMEDIATE`)
		return e
	}
	if e = move(ids[99]); !constraintError(e, "node_qualification_tombstone_required") {
		t.Fatal("anchor removed", e)
	}
	if e = move(pending); !constraintError(e, "node_qualification_tombstone_required") {
		t.Fatal("pending row removed", e)
	}
	if e = move(ids[80]); e != nil {
		t.Fatal("superseded row with its exact tombstone refused", e)
	}
	// No live row is renamed to a tombstoned key or ID, and the tombstones
	// cannot be truncated.
	if _, e = db.ExecContext(ctx, `UPDATE node_qualifications SET request_key=$2 WHERE id=$1`, ids[80], key); !constraintError(e, "node_qualification_key_tombstoned") {
		t.Fatal("live row renamed to a tombstoned key", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_qualifications SET id=$2 WHERE id=$1`, ids[81], ids[1]); !constraintError(e, "node_qualification_key_tombstoned") {
		t.Fatal("live row renamed to a tombstoned id", e)
	}
	// Since 0071 the anchor ledger references the tombstones, so the FK
	// refuses a plain TRUNCATE before the trigger does; with CASCADE both
	// tables' triggers refuse (migrations' TRUNCATE guard test).
	var pg *pgconn.PgError
	if _, e = db.ExecContext(ctx, `TRUNCATE node_qualification_tombstones`); !constraintError(e, "node_qualification_tombstone_immutable") && !(errors.As(e, &pg) && pg.Code == "0A000") {
		t.Fatal("tombstones truncated", e)
	}
	if _, e = db.ExecContext(ctx, `TRUNCATE node_qualification_tombstones CASCADE`); !constraintError(e, "node_qualification_tombstone_immutable") && !constraintError(e, "node_qualification_anchor_immutable") {
		t.Fatal("tombstones truncated with CASCADE", e)
	}
	if live, tomb := counts(t, ctx, db, r.node); live != 41 || tomb != 60 {
		t.Fatal("guards changed rows", live, tomb)
	}
}

// TestQualificationPruneKeepsCurrentRowExplicitly (rule 1): the current row
// is kept even when it is old and a newer accepted row of its pair exists, so
// it is neither among the newest rows nor an anchor. Without the explicit
// check the nodes FK would fail the whole challenge.
func TestQualificationPruneKeepsCurrentRowExplicitly(t *testing.T) {
	r := newRetentionNode(t)
	ctx, db := r.ctx, r.db
	ids := seedQualifications(t, ctx, db, r.node, r.epoch, r.digest, hostGenerationJSON(t, r.gen), 100, "current")
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET qualification_id=$2,qualification_valid_until=clock_timestamp()+interval '1 minute' WHERE id=$1`, r.node, ids[10]); e != nil {
		t.Fatal(e)
	}
	r.challenge()
	tombs := r.tombstones()
	if len(tombs) != 59 || tombs[ids[10]] || !tombs[ids[9]] || !tombs[ids[59]] {
		t.Fatalf("current row: %d tombstones, current pruned %v", len(tombs), tombs[ids[10]])
	}
}

// TestQualificationPruneAnchorTieBreak (rule 6, review of #632): two accepted
// rows of one pair with the same accepted_at, both old and outside the 40
// newest. machines/restart_generation.go reads the first by (accepted_at
// DESC, id), so the smaller ID is the anchor: since 0071 both are removed and
// the ledger row names the anchor, in the same order as the 0069 predicate.
func TestQualificationPruneAnchorTieBreak(t *testing.T) {
	r := newRetentionNode(t)
	ctx, db := r.ctx, r.db
	old := retentionGeneration("fedcba98-7654-3210-fedc-ba9876543210")
	oldDigest := retentionDigest(old)
	tied := seedQualificationRows(t, ctx, db, r.node, r.epoch, oldDigest, hostGenerationJSON(t, old), 2, "tie", 10*24*time.Hour, qualificationSeed{tied: true})
	seedQualifications(t, ctx, db, r.node, r.epoch, r.digest, hostGenerationJSON(t, r.gen), 60, "tie-newer")

	keep, drop := tied[0], tied[1]
	if drop < keep {
		keep, drop = drop, keep
	}
	r.challenge()
	tombs := r.tombstones()
	if !tombs[keep] || !tombs[drop] {
		t.Fatalf("tie: anchor %s pruned=%v, other %s pruned=%v", keep, tombs[keep], drop, tombs[drop])
	}
	var id string
	if e := db.QueryRowContext(ctx, `SELECT challenge_id FROM node_qualification_anchors WHERE node_id=$1 AND generation_sha256=$2 ORDER BY accepted_at DESC,challenge_id LIMIT 1`, r.node, oldDigest).Scan(&id); e != nil || id != keep {
		t.Fatal("ledger row of the tied pair", id, e)
	}
}
