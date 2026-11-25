//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/enrollment"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// Historical qualification readers after anchor compaction
// (docs/qualification-anchor-retention.md §2.4, §5).

// compactQualificationForTest moves one row as the prune does: its
// timestamps are first moved back by age (so it is old enough for the 0071
// keep-rules), an accepted row is copied into the anchor ledger, and the row
// moves into its tombstone, in one transaction.
func compactQualificationForTest(t *testing.T, ctx context.Context, db *sql.DB, id string, age time.Duration) {
	t.Helper()
	if age > 0 {
		if _, e := db.ExecContext(ctx, `UPDATE node_qualifications SET issued_at=issued_at-$2::double precision*interval '1 second',expires_at=expires_at-$2::double precision*interval '1 second',accepted_at=accepted_at-$2::double precision*interval '1 second',valid_until=valid_until-$2::double precision*interval '1 second',retired_at=retired_at-$2::double precision*interval '1 second' WHERE id=$1`, id, age.Seconds()); e != nil {
			t.Fatal(e)
		}
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, `INSERT INTO node_qualification_anchors(node_id,generation_sha256,host_generation,challenge_id,receipt_sha256,accepted_at) SELECT node_id,generation_sha256,receipt->'host_generation',id,receipt_sha256,accepted_at FROM node_qualifications WHERE id=$1 AND accepted_at IS NOT NULL ON CONFLICT (node_id,generation_sha256,host_generation_digest) DO NOTHING`, id); e != nil {
		t.Fatal("ledger copy", e)
	}
	if _, e = tx.ExecContext(ctx, `WITH d AS (DELETE FROM node_qualifications WHERE id=$1 RETURNING *) INSERT INTO node_qualification_tombstones(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at,retirement_key) SELECT id,node_id,request_key,epoch,generation_sha256,receipt_sha256,issued_at,expires_at,accepted_at,valid_until,retired_at,retirement_key FROM d`, id); e != nil {
		t.Fatal("tombstone move", e)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal("compaction commit", e)
	}
}

func qualificationLive(t *testing.T, ctx context.Context, db *sql.DB, id string) bool {
	t.Helper()
	var live bool
	if e := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM node_qualifications WHERE id=$1)`, id).Scan(&live); e != nil {
		t.Fatal(e)
	}
	return live
}

// TestRestartPriorGenerationReadOrder is §5 item 4's read-order race: a
// compaction commits right after restart's first read (restartReadHook, from
// another connection, under READ COMMITTED). Reading the live row first, the
// reader either saw the row or, its row gone, sees the committed ledger row;
// reading the ledger first would see neither.
func TestRestartPriorGenerationReadOrder(t *testing.T) {
	for _, compactedBefore := range []bool{false, true} {
		t.Run(fmt.Sprintf("compacted_before_%v", compactedBefore), func(t *testing.T) {
			s, db, ctx, _ := admissionFixture(t)
			_ = s
			prior := restartReceiptFixture(t)
			prior.OperationID = strings.Repeat("a", 32)
			raw, digest := sealRestartReceipt(t, &prior)
			if _, e := db.ExecContext(ctx, `UPDATE node_qualifications SET generation_sha256=$1,receipt=$2::jsonb,receipt_sha256=$3,issued_at=issued_at-interval '3 days',expires_at=expires_at-interval '3 days',accepted_at=accepted_at-interval '3 days',valid_until=valid_until-interval '3 days' WHERE id=$4`, prior.GenerationSHA256, string(raw), digest, prior.OperationID); e != nil {
				t.Fatal(e)
			}
			// A current row so the prior one may leave.
			if _, e := db.ExecContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,receipt,accepted_at,valid_until) VALUES(repeat('b',32),'node-a',repeat('b',32),2,repeat('d',64),repeat('e',64),'{}',clock_timestamp(),clock_timestamp()+interval '15 minutes')`); e != nil {
				t.Fatal(e)
			}
			if _, e := db.ExecContext(ctx, `UPDATE nodes SET qualification_id=repeat('b',32) WHERE id='node-a'`); e != nil {
				t.Fatal(e)
			}
			if compactedBefore {
				compactQualificationForTest(t, ctx, db, prior.OperationID, 0)
			}
			reads := 0
			restartReadHook = func() {
				reads++
				if !compactedBefore {
					compactQualificationForTest(t, ctx, db, prior.OperationID, 0)
				}
			}
			t.Cleanup(func() { restartReadHook = nil })
			tx, e := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
			if e != nil {
				t.Fatal(e)
			}
			defer tx.Rollback()
			g, e := restartPriorGeneration(ctx, tx, "node-a", prior.GenerationSHA256)
			restartReadHook = nil
			if e != nil || !reflect.DeepEqual(g, *prior.HostGeneration) || reads != 1 {
				t.Fatal("prior generation lost across a concurrent compaction", e, reads)
			}
			if qualificationLive(t, ctx, db, prior.OperationID) {
				t.Fatal("compaction did not commit")
			}
		})
	}
}

// TestTransitionDeliveryAfterSourceCompaction is §5 item 1's R3 case at
// delivery: the transition is prepared while its source qualification row is
// live, the row is then compacted into the anchor ledger, and admission,
// preparation and authorization at delivery
// (checkpoint_transition_delivery.go) still find the source pair.
func TestTransitionDeliveryAfterSourceCompaction(t *testing.T) {
	s, db, ctx, cert, old, p, ev, artifact := transitionPreparationFixture(t)
	if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "policy", p); e != nil {
		t.Fatal(e)
	}
	prep, _, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, old.MachineID, "prep", p.PolicyID, artifact, ev)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AcceptCheckpointTransitionPreparation(ctx, cert, prep.ID, ev.SHA256()); e != nil {
		t.Fatal(e)
	}
	source := strings.Repeat("a", 32)
	compactQualificationForTest(t, ctx, db, source, 2*24*time.Hour)
	var ledger bool
	sourceRaw, _ := json.Marshal(ev.Source.Qualification)
	if e = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM node_qualification_anchors WHERE node_id=$1 AND generation_sha256=$2 AND host_generation=$3::jsonb)`, ev.NodeID, ev.SourceNodeGenerationSHA256, string(sourceRaw)).Scan(&ledger); e != nil || !ledger || qualificationLive(t, ctx, db, source) {
		t.Fatal("source not compacted", ledger, e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles_generation_sha256',$1::text,'runtime_profiles',jsonb_build_array($2::text)) WHERE id=$3`, ev.TargetNodeGenerationSHA256, old.Template.EffectiveRuntimeProfile().SHA256(), old.NodeID); e != nil {
		t.Fatal(e)
	}
	admitted, _, e := admitTransitionTest(ctx, s, db, old.MachineID, "admit", prep.ID)
	if e != nil {
		t.Fatal("admission after compaction", e)
	}
	c := admitted.Command
	q, _, e := s.prepareTransitionResume(ctx, cert, admitted.CheckpointID, c.SHA256())
	if e != nil {
		t.Fatal("delivery preparation after compaction", e)
	}
	pin := hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("2", 32), SourceProvenanceSHA256: ev.Source.ProvenanceSHA256, TargetProvenanceSHA256: ev.Target.ProvenanceSHA256, CurrentRootSHA256: transitionTestHash(ev.Target.Root), CurrentLaneSHA256: c.NodeGeneration, PayloadInventorySHA256: strings.Repeat("3", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	if _, e = s.authorizeTransitionResume(ctx, cert, hostruntime.TransitionResumeExecution{Version: 1, Request: q, Preparation: pin}); e != nil {
		t.Fatal("delivery authorization after compaction", e)
	}
	// Without the source pair anywhere, the same reader refuses: a
	// different source spelling is not in the ledger.
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	other := ev.Source.Qualification
	other.CgroupInode++
	otherRaw, _ := json.Marshal(other)
	if found, e := acceptedQualificationPair(ctx, tx, ev.NodeID, ev.SourceNodeGenerationSHA256, otherRaw); e != nil || found {
		t.Fatal("pair reader answered an unaccepted pair", found, e)
	}
}

// anchorSimulation is one node renewing on a virtual clock through
// enrollment's real Heartbeat, Challenge, AcceptQualification and
// RetireQualification, with the machines readers checked against an
// independent oracle of every accepted pair.
type anchorSimulation struct {
	t         *testing.T
	s         *Store
	es        *enrollment.Store
	db        *sql.DB
	ctx       context.Context
	cert      *x509.Certificate
	template  hostruntime.Receipt
	seq       int64
	n         int
	gen       hostruntime.HostGeneration
	digest    string
	pairs     map[string]hostruntime.HostGeneration // generation -> preimage
	boots     map[string]map[string]bool
	history   []string // generations in the order the node first reported them
	lastID    string
	lastKey   string
	lastEpoch int64
}

func newAnchorSimulation(t *testing.T, d time.Duration) *anchorSimulation {
	t.Helper()
	s, db, _, policy := admissionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	template := restartReceiptFixture(t)
	var manifest []byte
	if e := db.QueryRowContext(ctx, `SELECT manifest FROM node_artifact_policies WHERE id=$1`, policy).Scan(&manifest); e != nil {
		t.Fatal(e)
	}
	var artifacts hostruntime.RuntimeArtifacts
	if e := json.Unmarshal(manifest, &artifacts); e != nil {
		t.Fatal(e)
	}
	template.HostGeneration.Artifacts = &artifacts
	template.HostGeneration.HelperSHA256 = artifacts.Helper
	return &anchorSimulation{t: t, s: s, es: enrollment.NewStore(db, nil), db: db, ctx: ctx, cert: deliveryCert(t, db, ctx, "node-a"), template: template, seq: 10, pairs: map[string]hostruntime.HostGeneration{}, boots: map[string]map[string]bool{}}
}

func (a *anchorSimulation) generation(boot string, inode uint64) hostruntime.HostGeneration {
	g := *a.template.HostGeneration
	g.BootID, g.CgroupInode = boot, inode
	return g
}

func (a *anchorSimulation) switchTo(g hostruntime.HostGeneration) {
	a.t.Helper()
	a.gen, a.digest = g, g.SHA256()
	if _, ok := a.pairs[a.digest]; !ok {
		a.history = append(a.history, a.digest)
	}
	a.seq++
	caps, _ := json.Marshal(map[string]string{"host_generation_sha256": a.digest})
	if _, e := a.es.Heartbeat(a.ctx, a.cert, a.seq, caps); e != nil {
		a.t.Fatal("heartbeat", e)
	}
}

// renew is one renewal: a challenge on the current generation, its
// acceptance, and the readers' Ready window; age moves the clock after it.
func (a *anchorSimulation) renew() {
	a.t.Helper()
	if _, e := a.db.ExecContext(a.ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id='node-a'`); e != nil {
		a.t.Fatal(e)
	}
	a.n++
	key := fmt.Sprintf("%032x", 0xc000000+a.n)
	q, e := a.es.Challenge(a.ctx, a.cert, key, a.digest)
	if e != nil {
		a.t.Fatalf("challenge %d: %v", a.n, e)
	}
	r := a.template
	g := a.gen
	r.HostGeneration = &g
	r.GenerationSHA256 = a.digest
	r.ProfileSHA256 = g.ProfileSHA256
	r.OperationID = q.ID
	r.Evidence.GuestBootID = g.BootID
	r.StartedAt = q.IssuedAt.Add(time.Millisecond)
	r.CompletedAt = q.IssuedAt.Add(2 * time.Millisecond)
	if _, e = a.es.AcceptQualification(a.ctx, a.cert, r); e != nil {
		a.t.Fatalf("accept %d: %v", a.n, e)
	}
	a.pairs[a.digest] = g
	if a.boots[g.BootID] == nil {
		a.boots[g.BootID] = map[string]bool{}
	}
	a.boots[g.BootID][a.digest] = true
	a.lastID, a.lastKey, a.lastEpoch = q.ID, key, q.Epoch
}

func (a *anchorSimulation) age(d time.Duration) {
	a.t.Helper()
	if _, e := a.db.ExecContext(a.ctx, `UPDATE node_qualifications SET issued_at=issued_at-$1::double precision*interval '1 second',expires_at=expires_at-$1::double precision*interval '1 second',accepted_at=accepted_at-$1::double precision*interval '1 second',valid_until=valid_until-$1::double precision*interval '1 second',retired_at=retired_at-$1::double precision*interval '1 second' WHERE node_id='node-a' AND id<>repeat('a',32)`, d.Seconds()); e != nil {
		a.t.Fatal(e)
	}
}

// check runs every historical reader against the oracle, right after an
// acceptance (the node is Ready on its current generation).
func (a *anchorSimulation) check(label string) {
	t := a.t
	t.Helper()
	tx, e := a.db.BeginTx(a.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	// R2 and R3: every accepted pair, live or compacted; never another.
	compacted := 0
	for generation, g := range a.pairs {
		raw, _ := json.Marshal(g)
		found, e := acceptedQualificationPair(a.ctx, tx, "node-a", generation, raw)
		if e != nil || !found {
			t.Fatalf("%s: pair reader lost %s: %v", label, generation[:8], e)
		}
		var live bool
		if e = tx.QueryRowContext(a.ctx, `SELECT EXISTS(SELECT 1 FROM node_qualifications WHERE node_id='node-a' AND generation_sha256=$1 AND accepted_at IS NOT NULL)`, generation).Scan(&live); e != nil {
			t.Fatal(e)
		}
		if !live {
			compacted++
		}
	}
	never := a.generation(a.gen.BootID, 999999)
	neverRaw, _ := json.Marshal(never)
	if found, e := acceptedQualificationPair(a.ctx, tx, "node-a", never.SHA256(), neverRaw); e != nil || found {
		t.Fatalf("%s: pair reader invented a pair: %v", label, e)
	}
	// The pair set over live rows and the ledger equals the oracle.
	var pairs int
	if e = tx.QueryRowContext(a.ctx, `SELECT count(*) FROM (SELECT generation_sha256,receipt->'host_generation' FROM node_qualifications WHERE node_id='node-a' AND accepted_at IS NOT NULL AND generation_sha256<>repeat('d',64) UNION SELECT generation_sha256,host_generation FROM node_qualification_anchors WHERE node_id='node-a') x`).Scan(&pairs); e != nil || pairs != len(a.pairs) {
		t.Fatalf("%s: pair set %d, oracle %d: %v", label, pairs, len(a.pairs), e)
	}
	// R4: the old-boot generation set, per boot, equals the oracle.
	for boot, set := range a.boots {
		got, e := rebootOldBootGenerations(a.ctx, tx, "node-a", boot, a.gen.WorkspaceDevice, a.gen.WorkspaceInode)
		if e != nil {
			t.Fatal(e)
		}
		want := make([]string, 0, len(set))
		for g := range set {
			want = append(want, g)
		}
		sort.Strings(want)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: generation set of boot %s: %d, oracle %d", label, boot[:8], len(got), len(want))
		}
	}
	if got, e := rebootOldBootGenerations(a.ctx, tx, "node-a", a.gen.BootID, a.gen.WorkspaceDevice, a.gen.WorkspaceInode+1); e != nil || len(got) != 0 {
		t.Fatalf("%s: generation set of another workspace: %v %v", label, got, e)
	}
	// R1: the oldest same-boot generation (compacted once it is a day old)
	// differs only in the cgroup inode and is honoured; a generation of an
	// earlier boot never is.
	sameBoot, otherBoot := "", ""
	for _, generation := range a.history {
		g := a.pairs[generation]
		if generation == a.digest || g.BootID == "" {
			continue
		}
		if g.BootID == a.gen.BootID && sameBoot == "" {
			sameBoot = generation
		}
		if g.BootID != a.gen.BootID {
			otherBoot = generation
		}
	}
	if sameBoot != "" {
		if e = authorizeRestartGeneration(a.ctx, tx, Command{NodeID: "node-a", NodeGeneration: sameBoot}, a.digest); e != nil {
			t.Fatalf("%s: restart refused a same-boot generation: %v", label, e)
		}
	}
	if otherBoot != "" {
		if e = authorizeRestartGeneration(a.ctx, tx, Command{NodeID: "node-a", NodeGeneration: otherBoot}, a.digest); !errors.Is(e, ErrNoCapacity) {
			t.Fatalf("%s: restart honoured an earlier boot's generation: %v", label, e)
		}
	}
	if len(a.pairs) > 30 && compacted == 0 {
		t.Fatalf("%s: nothing compacted", label)
	}
}

// TestQualificationAnchorHourlySixtyDays is §5 item 1: 60 virtual days of
// renewals every 867.5 s, a new delegated cgroup inode every hour, a reboot
// every 7 days, an A -> B -> A handoff every 10 hours and two retirements of
// accepted anchors. Every simulated day: live rows stay at about one day of
// renewals plus the keep window, the cap is never met, and restart (R1),
// the pair reader of reboot ownership and transitions (R2, R3) and the
// multi-generation set (R4) answer exactly the oracle, compacted pairs
// included. The retired anchors are compacted after 7 days and still answer.
func TestQualificationAnchorHourlySixtyDays(t *testing.T) {
	a := newAnchorSimulation(t, 30*time.Minute)
	const cycle = 867500 * time.Millisecond
	boot := func(i int) string { return fmt.Sprintf("%08x-89ab-cdef-0123-456789abcdef", 0x10+i) }
	bootIndex, inode := 0, uint64(10)
	a.switchTo(a.generation(boot(0), inode))
	elapsed, lastHour, lastDay := time.Duration(0), time.Duration(0), time.Duration(0)
	retired := map[string]string{} // retired challenge ID -> generation
	maxLive := 0
	for elapsed < 60*24*time.Hour {
		if elapsed-lastHour >= time.Hour {
			lastHour = elapsed
			hour := int(elapsed / time.Hour)
			switch {
			case int(elapsed/(7*24*time.Hour)) > bootIndex:
				bootIndex++
				inode++
				a.switchTo(a.generation(boot(bootIndex), inode))
			case hour%10 == 5 && inode > 10:
				// A -> B -> A: back to the previous inode's generation.
				a.switchTo(a.generation(boot(bootIndex), inode-1))
			default:
				inode++
				a.switchTo(a.generation(boot(bootIndex), inode))
			}
		}
		a.renew()
		day := int(elapsed / (24 * time.Hour))
		if (day == 10 && len(retired) == 0) || (day == 30 && len(retired) == 1) {
			// An operator retires the accepted current row. The node moves to
			// a new generation that no handoff returns to, so the retired row
			// stays the anchor of its generation.
			if _, e := a.es.RetireQualification(a.ctx, a.cert, enrollment.QualificationRetirement{Key: a.lastKey, RetirementKey: fmt.Sprintf("%032x", 0xd000000+day), ChallengeID: a.lastID, Epoch: a.lastEpoch, GenerationSHA256: a.digest}); e != nil {
				t.Fatal("retire", e)
			}
			retired[a.lastID] = a.digest
			inode += 2
			a.switchTo(a.generation(boot(bootIndex), inode))
			a.renew()
		}
		if elapsed-lastDay >= 24*time.Hour {
			lastDay = elapsed
			a.check(fmt.Sprintf("day %d", day))
			var live, recent, retiredYoung int
			if e := a.db.QueryRowContext(a.ctx, `SELECT count(*),count(*) FILTER (WHERE issued_at>clock_timestamp()-interval '24 hours 20 minutes'),count(*) FILTER (WHERE retired_at>clock_timestamp()-interval '7 days') FROM node_qualifications WHERE node_id='node-a' AND id<>repeat('a',32)`).Scan(&live, &recent, &retiredYoung); e != nil {
				t.Fatal(e)
			}
			if live > 40+recent+1+retiredYoung+1 {
				t.Fatalf("day %d: %d live rows, %d of the last 24 h 20 min, %d retired under 7 days", day, live, recent, retiredYoung)
			}
			if live > maxLive {
				maxLive = live
			}
		}
		a.age(cycle)
		elapsed += cycle
		if a.n%50 == 0 {
			// Every renewal rewrites all live rows; the lab PostgreSQL runs on
			// a small tmpfs.
			if _, e := a.db.ExecContext(a.ctx, `VACUUM node_qualifications`); e != nil {
				t.Fatal(e)
			}
		}
	}
	// Both retired anchors were compacted after 7 days and still answer.
	for id, generation := range retired {
		var key sql.NullString
		if e := a.db.QueryRowContext(a.ctx, `SELECT t.retirement_key FROM node_qualification_tombstones t JOIN node_qualification_anchors l ON l.node_id=t.node_id AND l.challenge_id=t.id WHERE t.id=$1 AND l.generation_sha256=$2`, id, generation).Scan(&key); e != nil || !key.Valid {
			t.Fatal("retired anchor not compacted with its retirement", id[:8], e)
		}
	}
	var ledger int
	if e := a.db.QueryRowContext(a.ctx, `SELECT count(*) FROM node_qualification_anchors WHERE node_id='node-a'`).Scan(&ledger); e != nil {
		t.Fatal(e)
	}
	t.Logf("renewals %d, generations %d, boots %d, max live %d, ledger %d", a.n, len(a.pairs), len(a.boots), maxLive, ledger)
	if len(retired) != 2 || len(a.boots) < 9 || ledger < 1000 || maxLive > 170 {
		t.Fatalf("simulation shape: retired %d boots %d ledger %d max live %d", len(retired), len(a.boots), ledger, maxLive)
	}
}

// TestHistoricalQualificationReadersAreNodeScoped: a generation compacted
// into another node's ledger answers none of node-a's historical readers
// (R1's ledger path, the R2/R3 pair reader, the R4 set), and answers node-b's.
func TestHistoricalQualificationReadersAreNodeScoped(t *testing.T) {
	_, db, ctx, _ := admissionFixture(t)
	prior := restartReceiptFixture(t)
	prior.HostGeneration.CgroupInode = 424242
	prior.OperationID = strings.Repeat("c", 32)
	raw, digest := sealRestartReceipt(t, &prior)
	hg, e := json.Marshal(prior.HostGeneration)
	if e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after,last_sequence,capabilities) VALUES('node-b','lab','node-b-serial',decode(repeat('cd',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour',7,'{"os":"linux"}')`,
		`INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until) VALUES($1,'node-b',$1,1,$2,clock_timestamp()-interval '3 days',clock_timestamp()-interval '3 days'+interval '5 minutes',$3,$4::jsonb,clock_timestamp()-interval '3 days'+interval '16 seconds',clock_timestamp()-interval '3 days'+interval '15 minutes')`,
	} {
		args := []any{}
		if strings.Contains(q, "$1") {
			args = []any{prior.OperationID, prior.GenerationSHA256, digest, string(raw)}
		}
		if _, e = db.ExecContext(ctx, q, args...); e != nil {
			t.Fatal(e)
		}
	}
	compactQualificationForTest(t, ctx, db, prior.OperationID, 0)
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	g := *prior.HostGeneration
	for node, want := range map[string]bool{"node-a": false, "node-b": true} {
		got, e := restartPriorGeneration(ctx, tx, node, prior.GenerationSHA256)
		if want != (e == nil) || (want && !reflect.DeepEqual(got, g)) || (!want && !errors.Is(e, ErrNoCapacity)) {
			t.Fatal("R1 ledger path", node, e)
		}
		pair, e := acceptedQualificationPair(ctx, tx, node, prior.GenerationSHA256, hg)
		if e != nil || pair != want {
			t.Fatal("R2/R3 pair reader", node, pair, e)
		}
		set, e := rebootOldBootGenerations(ctx, tx, node, g.BootID, g.WorkspaceDevice, g.WorkspaceInode)
		found := false
		for _, x := range set {
			found = found || x == prior.GenerationSHA256
		}
		if e != nil || found != want {
			t.Fatal("R4 set", node, set, e)
		}
	}
}

// TestRestartPriorGenerationLiveIntegrity: restart's live path keeps its
// receipt integrity checks (§1.2). A live prior row whose receipt hash or
// operation ID does not bind its stored receipt is refused, not read as its
// host_generation and not passed on to the ledger read.
func TestRestartPriorGenerationLiveIntegrity(t *testing.T) {
	for _, tc := range []struct {
		name    string
		id, sum string
		ok      bool
	}{{"bound", "", "", true}, {"receipt_hash", "", strings.Repeat("f", 64), false}, {"operation_id", strings.Repeat("f", 32), "", false}} {
		t.Run(tc.name, func(t *testing.T) {
			_, db, ctx, _ := admissionFixture(t)
			prior := restartReceiptFixture(t)
			prior.HostGeneration.CgroupInode = 616161
			prior.OperationID = strings.Repeat("e", 32)
			raw, digest := sealRestartReceipt(t, &prior)
			id := prior.OperationID
			if tc.id != "" {
				id = tc.id
			}
			if tc.sum != "" {
				digest = tc.sum
			}
			if _, e := db.ExecContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,receipt,accepted_at,valid_until) VALUES($1,'node-a',$1,1,$2,$3,$4::jsonb,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '14 minutes')`, id, prior.GenerationSHA256, digest, string(raw)); e != nil {
				t.Fatal(e)
			}
			tx, e := db.BeginTx(ctx, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer tx.Rollback()
			g, e := restartPriorGeneration(ctx, tx, "node-a", prior.GenerationSHA256)
			if tc.ok != (e == nil) || (tc.ok && !reflect.DeepEqual(g, *prior.HostGeneration)) || (!tc.ok && !errors.Is(e, ErrNoCapacity)) {
				t.Fatal("live prior row integrity", tc.name, e)
			}
		})
	}
}
