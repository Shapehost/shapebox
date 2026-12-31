//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage && ins01stop

package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestINS01StopAdmissionWindow(t *testing.T) {
	limit := time.Now().Add(20 * time.Second)
	window, cancel := context.WithDeadline(t.Context(), limit)
	defer cancel()
	w := new(ins01StopWatch)
	w.self = w
	w.window = context.WithValue(window, ins01StopWatchKey{}, w)
	original, end := context.WithTimeout(w.window, 10*time.Second)
	defer end()
	replaced := context.WithValue(original, ins01StopWatchKey{}, new(ins01StopWatch))
	unbounded := context.WithValue(context.Background(), ins01StopWatchKey{}, w)
	extended, stop := context.WithTimeout(unbounded, time.Minute)
	defer stop()
	if !w.available(original, limit) || w.available(nil, limit) || w.available(replaced, limit) ||
		w.available(unbounded, limit) || w.available(extended, limit) || w.available(original, time.Now()) {
		t.Fatal("accepted a different dispatch window")
	}
	w.used.Store(true)
	if w.available(original, limit) {
		t.Fatal("replayed a spent decision")
	}
	w.used.Store(false)
	end()
	if w.available(original, limit) {
		t.Fatal("accepted a canceled writer")
	}
}

// Use production service comparisons without starting or stopping any units.
func TestINS01StopAdmissionResult(t *testing.T) {
	f := newUpgradeFixture(t)
	p := f.e.Installed
	p.Forwarding, p.Config.ManagedIPv4Forwarding = nil, false
	node, helper, _ := expectedStoppedUnits(p)
	helper.MainPID = 41
	process := upgradeHelperProcess{pid: 41, start: 17, digest: p.Agent.SHA256, executable: upgradeJournalStamp{Dev: 1, Ino: 2, Size: 3}}
	live := runningUpgradeUnits{
		helper:  upgradeUnitObservation{ServiceState: helper, changed: 19, control: helperMemoryCgroup, invocation: "0123456789abcdef0123456789abcdef"},
		process: process, bootID: f.e.Generation.BootID,
	}
	first := stoppedUpgradeUnits{
		node:   upgradeUnitObservation{ServiceState: node, changed: 42},
		helper: live.helper, process: process, bootID: live.bootID,
	}
	for _, name := range []string{"verified", "watching", "dispatch", "exit", "lost", "unsigned", "boot", "running", "pid", "exec", "invocation", "transition"} {
		t.Run(name, func(t *testing.T) {
			w := &ins01StopWatch{live: live, phase: ins01StopVerified}
			w.self = w
			w.used.Store(true)
			w.approved.Store(name != "unsigned")
			current := first
			switch name {
			case "watching":
				w.phase = ins01StopWatching
			case "dispatch":
				w.phase = ins01StopDispatch
			case "exit":
				w.phase = ins01StopExited
			case "lost":
				w.phase = ins01StopLost
			case "boot":
				current.bootID = ""
			case "running":
				current.node.ActiveState, current.node.SubState, current.node.MainPID = "active", "running", 42
			case "pid":
				current.process.start++
			case "exec":
				current.process.executable.Ino++
			case "invocation":
				current.helper.invocation = "fedcba9876543210fedcba9876543210"
			case "transition":
				current.helper.changed++
			}
			if w.confirmedStop(p, current) != (name == "verified") {
				t.Fatal("incorrect stopped transition")
			}
		})
	}
	// Neither a pending job nor a missing agent lock can publish success.
	pending := &preparedAdmission{captured: &freezePrefix{closedDigest: "unconfirmed"}, agent: new(stoppedAgent)}
	for _, failure := range []error{ErrRecoveryRequired, nil} {
		var closed freezePrefix
		got, err := pending.finish(first, failure, &closed)
		if err != ErrRecoveryRequired || got != (stoppedUpgradeUnits{}) || closed.closedDigest != "" {
			t.Fatal("published incomplete handoff")
		}
	}
}

// Exercise the real append and absence check on the locked fixture DATA.
// This test does not have a service command, watch or deployment authority.
func TestINS01StopAdmissionPrefix(t *testing.T) {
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
	base, err := scanUpgradeJournal(data, nil)
	journalOK(t, err)
	staged, err := recordStaged(ctx, stage, intent, proof, plan, check, (*os.File).Sync)
	journalOK(t, err)
	full, err := scanUpgradeJournal(data, nil)
	journalOK(t, err)
	root, err := lockedUpgradeDataStamp(data)
	journalOK(t, err)
	dir := "0001-" + a.journal
	files := full.records[dir]
	m := &ins01StageMirror{
		base:  &ins01WriterView{root, base, ins01IntentOnly},
		files: &ins01WriterResult{reviewed: a.journal},
		decision: ins01StageCommitment{
			intent: hash([]byte(files["intent.json"])), staged: hash([]byte(files["staged.json"])),
		},
	}
	m.after.Store(full)
	if m.exactClosed(data, full, next.Plan) {
		t.Fatal("treated staging as closure")
	}
	compact, err := recordAdmissionClosed(ctx, stage, staged, proof, plan, check, (*os.File).Sync)
	journalOK(t, err)
	closed, err := captureFreezePrefix(data, a.journal)
	journalOK(t, err)
	if !m.exactClosed(data, closed.journal, next.Plan) || m.exactClosed(data, compact, next.Plan) ||
		m.exactClosed(data, closed.journal, next.Plan+"\n") || m.decision.exactStaged(closed.journal, a.journal, next.Plan) {
		t.Fatal("wrong authenticated full prefix")
	}
	path := filepath.Join(data.Name(), "service-upgrade", dir)
	file := filepath.Join(path, "admission_closed.json")
	for _, name := range []string{"plan", "intent", "staged", "link", "binding", "extra", "removed", "inode", "stage-inode", "parent", "worker", "terminal", "remaining"} {
		t.Run(name, func(t *testing.T) {
			fresh, err := scanUpgradeJournal(data, nil)
			journalOK(t, err)
			records := fresh.records[dir]
			mutate := func(path string) {
				stamp := fresh.stamps[path]
				stamp.Ino++
				fresh.stamps[path] = stamp
			}
			switch name {
			case "plan", "intent", "staged":
				records[name+".json"] += "\n"
			case "link", "binding":
				binding := closed.binding
				prev := m.decision.staged
				if name == "link" {
					prev = m.decision.intent
				} else {
					binding.PlanSHA256 = prev
				}
				records["admission_closed.json"] = string(upgradeJSON(t, upgradeJournalStage{"admission_closed", binding, prev}))
			case "extra":
				records["helper_quiescent.json"] = "unexpected"
			case "removed":
				delete(records, "admission_closed.json")
			case "inode":
				delete(fresh.stamps, file)
			case "stage-inode":
				mutate(filepath.Join(path, "staged.json"))
			case "parent":
				mutate(path)
			case "worker":
				mutate(filepath.Join(data.Name(), "service-agent"))
			case "terminal":
				mutate(filepath.Join(data.Name(), terminalStageName))
			case "remaining":
				fresh.remaining++
			}
			if m.exactClosed(data, fresh, next.Plan) {
				t.Fatal("accepted a different fourth record or inventory")
			}
		})
	}
	m.closed.Store(closed.journal)
	replaced, err := scanUpgradeJournal(data, nil)
	journalOK(t, err)
	stamp := replaced.stamps[file]
	stamp.Ino++
	replaced.stamps[file] = stamp
	if m.exactClosed(data, replaced, next.Plan) || !m.exactClosed(data, closed.journal, next.Plan) {
		t.Fatal("failed to pin the accepted fourth inode")
	}
	marker, err := os.OpenFile(filepath.Join(data.Name(), "service-agent", upgradeReportMarkerName), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
	journalOK(t, err)
	journalOK(t, marker.Close())
	if _, err := captureFreezePrefix(data, a.journal); err == nil || closed.verify(data) == nil {
		t.Fatal("accepted a pending marker")
	}
}
