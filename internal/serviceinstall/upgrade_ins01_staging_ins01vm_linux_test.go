//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestINS01StageDecision(t *testing.T) {
	a, review, _ := writerIntentFixture(t)
	pub, signer, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	defer clear(signer)
	p := writerIntentPermit{approval: a, key: [32]byte(pub), slot: hash([]byte("slot"))}
	p.signature = [64]byte(ed25519.Sign(signer, p.message()))
	next := review.proposal
	s, err := deriveInstalledScope(a.journal, next.Plan, next.Observation, a.forward, p)
	journalOK(t, err)
	var proof upgradeHistoricalProof
	journalOK(t, decode([]byte(next.Observation), &proof.upgradePlanEvidence))
	proof.IntentTime = time.Now().UTC()
	receipt := reservedUpgradeIntent{1, s.node, s.reviewed, hash(s.admissionTicket(a.trust)),
		s.observation, hash(upgradeJSON(t, proof)), proof.IntentTime}
	prefix := []byte("shapebox/ins01-writer-prefix/v1\x00first-plan-backups-retained-intent-stop\x00" + hash([]byte("ticket")) + p.slot + hash([]byte("binding")))
	d := ins01StageCommitment{hash(prefix), hash([]byte("intent")), hash([]byte("staged")), hash([]byte("pins")), receipt}
	msg := d.message(s, proof)
	sig := ed25519.Sign(signer, msg)
	if !d.verifies(s, proof, sig) || d.verifies(s, proof, p.signature[:]) ||
		d.verifies(s, proof, ed25519.Sign(signer, prefix)) || d.verifies(s, proof, nil) {
		t.Fatal("wrong staging signature boundary")
	}
	for _, name := range []string{"claim", "intent", "staged", "pins", "receipt", "time", "history", "key", "scope", "expired"} {
		t.Run(name, func(t *testing.T) {
			got, scope, history := d, s, proof
			switch name {
			case "claim":
				got.prefix = got.files
			case "intent":
				got.intent = got.staged
			case "staged":
				got.staged = got.intent
			case "pins":
				got.files = got.prefix
			case "receipt":
				got.receipt.Admission = got.receipt.Plan
			case "time":
				history.IntentTime = history.IntentTime.Add(time.Nanosecond)
			case "history":
				history.NodeID += "x"
			case "key":
				scope.intent.key[0] ^= 1
			case "scope":
				scope.intent = writerIntentPermit{}
			case "expired":
				scope.forward = time.Now().UTC().Add(-time.Second)
			}
			if got.verifies(scope, history, sig) {
				t.Fatal("accepted altered staging decision")
			}
		})
	}
}

func TestINS01StageSpend(t *testing.T) {
	for _, redirect := range []bool{false, true} {
		g := &ins01StageGate{writer: new(ins01InstalledWriter)}
		other := &ins01StageGate{writer: new(ins01InstalledWriter)}
		ctx := context.WithValue(t.Context(), ins01StageKey{}, g)
		c := &writerJournalClaim{ctx: ctx}
		first := g
		if redirect {
			first = other
		}
		if first.authorize(c, ins01StageDecisionInput{}, nil) != ErrRecoveryRequired || !g.used.Load() ||
			!g.writer.failed.Load() || other.used.Load() || g.active(c) || g.mirror.Load() != nil ||
			g.authorize(c, ins01StageDecisionInput{}, nil) != ErrRecoveryRequired || g.message(c, ins01StageDecisionInput{}) != nil {
			t.Fatal("refusal or redirection left the stage permit reusable")
		}
	}
}

// Exercise the real linked record writer on disposable DATA. No candidate,
// running services, occupied owner or authority are simulated by this test.
func TestINS01StageMirror(t *testing.T) {
	t.Setenv("TMPDIR", rootFixture(t))
	c, next, a, _ := writerCatalog(t, true)
	ctx, data := t.Context(), c.j.data
	var plan upgradeJournalPlan
	var proof upgradeHistoricalProof
	if !next.canonicalRecords(&plan, &proof.upgradePlanEvidence) {
		t.Fatal("invalid fixture")
	}
	check := func(context.Context) error { return nil }
	staging, parent, err := prepareUpgradeRoots(ctx, data, check, (*os.File).Sync)
	journalOK(t, err)
	defer staging.Close()
	defer parent.Close()
	before, err := scanUpgradeJournal(data, nil)
	journalOK(t, err)
	planned, err := publishUpgradePlan(ctx, data, before, next.Plan, func(created bool) bool { return created }, check, (*os.File).Sync)
	journalOK(t, err)
	stage, err := pinTerminalStage(data, staging)
	journalOK(t, err)
	proof.IntentTime = time.Now().UTC()
	intent, err := recordUpgradeIntent(ctx, stage, planned, proof, plan, check, (*os.File).Sync)
	journalOK(t, err)
	dir, raw, err := nextStartRecord(data, intent, proof, plan, 1)
	journalOK(t, err)
	base, err := scanUpgradeJournal(data, nil)
	journalOK(t, err)
	root, err := lockedUpgradeDataStamp(data)
	journalOK(t, err)
	newMirror := func() *ins01StageMirror {
		return &ins01StageMirror{
			base:  &ins01WriterView{root, base, ins01IntentOnly},
			files: &ins01WriterResult{reviewed: a.journal},
			decision: ins01StageCommitment{
				intent: hash([]byte(intent.records[dir]["intent.json"])), staged: hash(raw),
			},
		}
	}
	m := newMirror()
	inspect := func(step context.Context, expected *upgradeJournalSnapshot) error {
		current, err := scanUpgradeJournal(data, nil)
		if err != nil || !m.observe(data, expected, current) {
			return ErrRecoveryRequired
		}
		return nil
	}
	advanced, marker, err := appendCheckedJournal(ctx, stage, intent, proof, plan, 1, false, inspect, (*os.File).Sync, nil)
	journalOK(t, err)
	got, err := stagedAdmission(data, before, proof, plan)
	journalOK(t, err)
	if marker != nil || !reflect.DeepEqual(got, advanced) || m.after.Load() == nil || inspect(ctx, got) != nil ||
		m.observe(data, intent, base) || m.base.accepts(&ins01WriterView{root, m.after.Load(), ins01IntentOnly + 1}, data.Name(), next.Plan, "") {
		t.Fatal("wrong stage, reversion or legacy acceptance")
	}
	for _, name := range []string{"unwitnessed", "bytes", "plan-inode", "worker", "terminal", "parent", "extra", "remaining", "stage-inode"} {
		t.Run(name, func(t *testing.T) {
			full, err := scanUpgradeJournal(data, nil)
			journalOK(t, err)
			expected, err := scanUpgradeRecords(data)
			journalOK(t, err)
			attempt := filepath.Join(data.Name(), "service-upgrade", dir)
			mutate := func(s *upgradeJournalSnapshot, path string) {
				stamp := s.stamps[path]
				stamp.Ino++
				s.stamps[path] = stamp
			}
			for _, j := range []*upgradeJournalSnapshot{full, expected} {
				switch name {
				case "unwitnessed":
					expected = intent
				case "bytes":
					j.records[dir]["staged.json"] = j.records[dir]["intent.json"]
				case "plan-inode":
					mutate(j, filepath.Join(attempt, "plan.json"))
				case "worker":
					if j == full {
						mutate(j, filepath.Join(data.Name(), "service-agent"))
					}
				case "terminal":
					if j == full {
						mutate(j, filepath.Join(data.Name(), terminalStageName))
					}
				case "parent":
					mutate(j, attempt)
				case "extra":
					j.records[dir]["admission_closed.json"] = "extra"
				case "remaining":
					j.remaining++
				case "stage-inode":
					if j == full {
						mutate(j, filepath.Join(attempt, "staged.json"))
					}
				}
			}
			if newMirror().observe(data, expected, full) || m.observe(data, expected, full) {
				t.Fatal("accepted changed journal")
			}
		})
	}
}
