//go:build linux && integration && ins01vm && ins01cycle && ins01writer

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestINS01WriterReceipt(t *testing.T) {
	a, review, _ := writerIntentFixture(t)
	public, signer, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	defer clear(signer)
	pin := upgradeOwnerPin{
		dir:   upgradeJournalStamp{Dev: 1, Ino: 2},
		file:  upgradeJournalStamp{Dev: 1, Ino: 3},
		empty: upgradeJournalStamp{Dev: 1, Ino: 4},
	}
	p := writerIntentPermit{approval: a, key: [32]byte(public), slot: intentSlotDigest(pin.dir, pin.file, pin.empty)}
	p.signature = [64]byte(ed25519.Sign(signer, p.message()))
	next := review.proposal
	s, err := deriveInstalledScope(a.journal, next.Plan, next.Observation, a.forward, p)
	journalOK(t, err)
	var proof upgradeHistoricalProof
	journalOK(t, decode([]byte(next.Observation), &proof.upgradePlanEvidence))
	at := time.Now().UTC()
	stamped := proof
	stamped.IntentTime = at
	want := reservedUpgradeIntent{1, s.node, s.reviewed, hash(s.admissionTicket(a.trust)), s.observation, hash(upgradeJSON(t, stamped)), at}
	if !checkINS01WriterReceipt(s, proof, want, at, at) {
		t.Fatal("refused exact reservation")
	}
	for _, name := range []string{"version", "node", "plan", "admission", "observation", "proof", "time", "zone", "future", "earlier", "preselected", "ordinary"} {
		t.Run(name, func(t *testing.T) {
			scope, history, got := s, proof, want
			start, finish := at, at
			switch name {
			case "version":
				got.Version++
			case "node":
				got.Node += "x"
			case "plan":
				got.Plan = got.Observation
			case "admission":
				got.Admission = hash(scope.ticket())
			case "observation":
				got.Observation = got.Historical
			case "proof":
				got.Historical = got.Observation
			case "time":
				finish = at.Add(time.Nanosecond)
				got.At = finish
			case "zone":
				got.At = at.In(time.FixedZone("other", 0))
			case "future":
				finish = at.Add(-time.Nanosecond)
			case "earlier":
				start = at.Add(time.Nanosecond)
			case "preselected":
				history.IntentTime = at
			case "ordinary":
				scope.intent = writerIntentPermit{}
			}
			if checkINS01WriterReceipt(scope, history, got, start, finish) {
				t.Fatal("accepted a different reservation or time window")
			}
		})
	}
}

func TestINS01WriterRefusedAttempt(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	peer := ins01WriterPeer{
		check: func(context.Context) error {
			t.Fatal("checked peer")
			return nil
		},
		reserve: func(context.Context) (reservedUpgradeIntent, error) {
			t.Fatal("contacted custodian")
			return reservedUpgradeIntent{}, nil
		},
	}
	bound, other := new(ins01WriterPrefix), new(ins01WriterPrefix)
	wrong := &writerJournalClaim{ctx: context.WithValue(t.Context(), ins01WriterPrefixKey{}, bound)}
	if _, err := other.write(t.Context(), wrong, writerJournalSource{}, nil, peer); err != ErrRecoveryRequired ||
		!bound.used.Load() || !bound.failed.Load() || other.used.Load() {
		t.Fatal("redirected one-use latch")
	}
	for _, c := range []*writerJournalClaim{nil, {}, {ctx: ctx}} {
		p := new(ins01WriterPrefix)
		if ins01WriterMessage(c) != nil {
			t.Fatal("authorized absent claim")
		}
		for _, window := range []context.Context{ctx, t.Context()} {
			at, err := p.write(window, c, writerJournalSource{}, nil, peer)
			if err != ErrRecoveryRequired || !at.IsZero() || !p.used.Load() || !p.failed.Load() || p.result.Load() != nil {
				t.Fatal("did not consume refused attempt")
			}
		}
	}
}

// Exercise the observer's transition checks with real journal publishers
// under temporary DATA. This is a file test only. No live owner, service
// observation, reservation, or installed writer is simulated here.
func TestINS01WriterPrefixFiles(t *testing.T) {
	t.Setenv("TMPDIR", rootFixture(t))
	for _, name := range []string{"exact", "plan", "backup", "worker", "staging", "extra", "premature", "install"} {
		t.Run(name, func(t *testing.T) {
			c, next, a, _ := writerCatalog(t, true)
			ctx, data := t.Context(), c.j.data
			var plan upgradeJournalPlan
			var proof upgradeHistoricalProof
			if !next.canonicalRecords(&plan, &proof.upgradePlanEvidence) {
				t.Fatal("invalid writer proposal")
			}
			root, err := freshWriterJournalRoot(data)
			journalOK(t, err)
			prior, err := scanUpgradeJournal(data, nil)
			journalOK(t, err)
			reader, err := os.Open(data.Name())
			journalOK(t, err)
			defer reader.Close()
			p := new(ins01WriterPrefix)
			p.used.Store(true)
			guard := func(context.Context) error { return p.guard(reader) }
			staging, parent, err := prepareUpgradeRoots(ctx, data, guard, (*os.File).Sync)
			journalOK(t, err)
			defer staging.Close()
			defer parent.Close()
			before, err := scanUpgradeJournal(data, nil)
			journalOK(t, err)
			held, err := lockedUpgradeDataStamp(data)
			journalOK(t, err)
			p.view.Store(&ins01WriterView{held, before, ins01BeforeJournal})
			var phases []int
			var intent string
			advance := func(step context.Context) error {
				if err := p.advance(data, next.Plan, intent); err != nil {
					return err
				}
				phases = append(phases, p.view.Load().phase)
				return guard(step)
			}
			planned, err := publishUpgradePlan(ctx, data, before, next.Plan, func(created bool) bool { return created }, advance, (*os.File).Sync)
			journalOK(t, err)
			if !slices.Equal(slices.Compact(phases), []int{ins01BeforeJournal, ins01EmptyJournal, ins01EmptyAttempt, ins01PlanOnly}) ||
				p.changed(root, prior) || requireNoUpgradeJournal(data) == nil {
				t.Fatal("wrong plan prefix or comparison admitted journal")
			}
			attempt := filepath.Join(data.Name(), "service-upgrade", "0001-"+a.journal)
			if name == "premature" {
				journalOK(t, exclusive(filepath.Join(attempt, "intent.json"), []byte("unexpected"), 0600))
				if advance(ctx) != ErrRecoveryRequired || !p.failed.Load() {
					t.Fatal("accepted intent while only plan allowed")
				}
				return
			}
			installed := proof.Installed
			const path = configRoot + "/preflight.json"
			preflight, err := DeriveTeardownFile(installed, path, []byte(c.s.Initial.HelperPreflight))
			journalOK(t, err)
			files := *pinnedUpgradeFormFixture(t, nil, map[string]upgradeBackupFile{
				unitPath(nodeUnitName):   {body: installed.NodeUnit, mode: 0644},
				unitPath(helperUnitName): {body: installed.HelperUnit, mode: 0644},
				path:                     {body: string(preflight), mode: 0600},
			})
			dir := filepath.Join(parent.Name(), a.journal)
			journalOK(t, os.Mkdir(dir, 0700))
			files.backups, err = os.Open(dir)
			journalOK(t, err)
			defer files.backups.Close()
			forms, err := publishUpgradeBackups(ctx, files, proof, c.s.Initial, guard, (*os.File).Sync)
			journalOK(t, err)
			journalOK(t, parent.Sync())
			archive, ok := ownerDirectoryStamp(parent)
			if !ok {
				t.Fatal("lost backup root")
			}
			stage, err := pinTerminalStage(data, staging)
			journalOK(t, err)
			proof.IntentTime = time.Now().UTC()
			_, raw, err := nextStartRecord(data, planned, proof, plan, 0)
			journalOK(t, err)
			intent = string(raw)
			_, err = recordUpgradeIntent(ctx, stage, planned, proof, plan, advance, (*os.File).Sync)
			journalOK(t, err)
			p.result.Store(&ins01WriterResult{writerIntentFiles{root: root, journal: prior}, archive, forms, a.journal})
			if p.view.Load().phase != ins01IntentOnly || !p.changed(root, prior) || p.changed(root, before) || guard(ctx) != nil {
				t.Fatal("refused exact final prefix or accepted different baseline")
			}
			replace := func(path string, mode os.FileMode) {
				t.Helper()
				body, err := os.ReadFile(path)
				journalOK(t, err)
				journalOK(t, os.WriteFile(path+".new", body, mode))
				journalOK(t, os.Chmod(path+".new", mode))
				journalOK(t, os.Rename(path+".new", path))
			}
			switch name {
			case "exact":
				if at, err := p.write(ctx, nil, writerJournalSource{}, nil, ins01WriterPeer{}); err != ErrRecoveryRequired ||
					!at.IsZero() || p.failed.Load() || guard(ctx) != nil {
					t.Fatal("second call entered or disturbed completed attempt")
				}
				return
			case "plan":
				replace(filepath.Join(attempt, "plan.json"), 0600)
			case "backup":
				replace(filepath.Join(dir, nodeUnitName), 0644)
			case "worker":
				journalOK(t, exclusive(filepath.Join(data.Name(), "service-agent", "unexpected"), []byte("changed"), 0600))
			case "staging":
				journalOK(t, exclusive(filepath.Join(staging.Name(), "unexpected"), []byte("changed"), 0600))
			case "extra":
				journalOK(t, exclusive(filepath.Join(attempt, "staged.json"), []byte("unexpected"), 0600))
			case "install":
				replace(filepath.Join(data.Name(), "service-install", "intent.json"), 0600)
			}
			if guard(ctx) != ErrRecoveryRequired || !p.failed.Load() || p.changed(root, prior) {
				t.Fatal("accepted drift after the last append")
			}
		})
	}
}
