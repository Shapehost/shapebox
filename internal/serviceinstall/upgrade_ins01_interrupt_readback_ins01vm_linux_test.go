//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"maps"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestINS01InterruptPrefix(t *testing.T) {
	for n, name := range upgradegrant.CompletedStages() {
		t.Run(name, func(t *testing.T) {
			_, tail := interruptedUpgradeFixture(t, newUpgradeFixture(t), n+1)
			j := &upgradeJournalSnapshot{attempts: []string{tail.Directory}, records: map[string]map[string]string{tail.Directory: tail.Records}}
			plan, last := tail.Records["plan.json"], hash([]byte(tail.Records["swapped.json"]))
			check := func() bool { return ins01InterruptPrefix(j, tail.Proof, tail.Reviewed, plan, last) }
			if check() != (name == "swapped") {
				t.Fatal("wrong interrupted stage")
			}
			if name != "swapped" {
				return
			}
			for _, extra := range []string{"rollback_intent.json", "receipt.json", "admission_reopen_intent.json", "helper_started.json"} {
				tail.Records[extra] = "{}"
				if check() {
					t.Fatal("unexpected record accepted", extra)
				}
				delete(tail.Records, extra)
			}
			for _, stage := range upgradegrant.CompletedStages()[:7] {
				key := stage + ".json"
				original := tail.Records[key]
				tail.Records[key] = original + " "
				if check() {
					t.Fatal("altered stage accepted", stage)
				}
				tail.Records[key] = original
			}
			if !check() || ins01InterruptPrefix(j, tail.Proof, tail.Reviewed, plan+" ", last) ||
				ins01InterruptPrefix(j, tail.Proof, tail.Reviewed, plan, hash(nil)) {
				t.Fatal("lost reviewed plan or observed predecessor")
			}
			j.attempts = append(j.attempts, "0002-"+tail.Reviewed)
			if check() {
				t.Fatal("second attempt accepted")
			}
		})
	}
}

func TestINS01InterruptStopped(t *testing.T) {
	at := time.Unix(100, 0).UTC()
	now := at.Add(10 * time.Second)
	for _, fault := range []string{"none", "live", "retired", "open", "rollback", "release", "candidate", "helper", "originals", "restored",
		"missing-target", "identity", "short", "wrong-intent", "late", "future", "backwards", "changed-last"} {
		t.Run(fault, func(t *testing.T) {
			o := &stageObserver{}
			o.serving.Store(true)
			o.failed.Store(true)
			o.admissionClosed.Store(true)
			o.identity.digest = hash([]byte("identity"))
			o.files.swapped, o.files.releases.targetPresent = true, true
			for i := range 7 {
				o.times = append(o.times, at.Add(time.Duration(i)*time.Second))
			}
			o.last = o.times[6]
			forward := now.Add(time.Second)
			switch fault {
			case "live":
				o.failed.Store(false)
			case "retired":
				o.retired.Store(true)
			case "open":
				o.admissionClosed.Store(false)
			case "rollback":
				o.complete = true
			case "release":
				o.released = true
			case "candidate":
				o.candidateFrom = 1
			case "helper":
				o.helperFrom = 1
			case "originals":
				o.files.swapped = false
			case "restored":
				o.files.restored = true
			case "missing-target":
				o.files.releases.targetPresent = false
			case "identity":
				o.identity = observerIdentity{}
			case "short":
				o.times = o.times[:6]
			case "wrong-intent":
				o.times[0] = at.Add(-time.Second)
			case "late":
				forward = o.last
			case "future":
				o.last = now.Add(time.Millisecond)
				o.times[6] = o.last
			case "backwards":
				o.times[5] = at
			case "changed-last":
				o.last = now
			}
			if ins01InterruptStopped(o, at, now, forward) != (fault == "none") {
				t.Fatal("incorrect stopped boundary")
			}
		})
	}
}

func TestINS01InterruptJournal(t *testing.T) {
	const root = "/fixture"
	const name = root + "/service-upgrade/0001-plan/swapped.json"
	agent := upgradeJournalStamp{Ino: 1}
	observed := &upgradeJournalSnapshot{stamps: map[string]upgradeJournalStamp{name: {Ino: 2}}}
	full := *observed
	full.stamps = maps.Clone(observed.stamps)
	full.stamps[root+"/service-agent"] = agent
	full.stamps[root+"/"+terminalStageName] = upgradeJournalStamp{Ino: 3}
	before := maps.Clone(full.stamps)
	if !ins01InterruptJournal(&full, observed, root, agent) || !maps.Equal(before, full.stamps) {
		t.Fatal("lost or changed pinned full scan")
	}
	for _, path := range []string{name, root + "/service-agent", root + "/" + terminalStageName} {
		delete(full.stamps, path)
		if ins01InterruptJournal(&full, observed, root, agent) {
			t.Fatal("missing stamp accepted", path)
		}
		full.stamps[path] = before[path]
	}
	full.stamps[name] = upgradeJournalStamp{Ino: 4}
	if ins01InterruptJournal(&full, observed, root, agent) {
		t.Fatal("same bytes on a different inode accepted")
	}
}

func TestINS01InterruptUnitContinuity(t *testing.T) {
	ctx := t.Context()
	bus := &unitRefBusStub{manager: ":1.1"}
	refs, err := holdUpgradeUnits(ctx, bus.open)
	if err != nil {
		t.Fatal(err)
	}
	sample := stoppedGroupSample{units: rollbackUnits{nodeChanged: 111, helperChanged: 120}, groups: [5]uint64{1, 2}}
	trial := &ins01SwappedTrial{before: sample}
	if trial.sameStop(ctx, sample) {
		t.Fatal("unretained units")
	}
	trial.refs = refs
	if !trial.sameStop(ctx, sample) {
		t.Fatal("original transition lost")
	}
	changed := sample
	changed.units.nodeChanged++
	if trial.sameStop(ctx, changed) {
		t.Fatal("changed node stop")
	}
	changed = sample
	changed.units.helperChanged++
	if trial.sameStop(ctx, changed) {
		t.Fatal("changed helper stop")
	}
	changed = sample
	changed.groups[3] = 30
	if trial.sameStop(ctx, changed) {
		t.Fatal("replaced helper group")
	}
	bus.manager = ":1.9"
	if trial.sameStop(ctx, sample) {
		t.Fatal("different manager accepted")
	}
	bus.manager = ":1.1"
	if trial.sameStop(ctx, sample) || refs.release() == nil || bus.closes != 1 {
		t.Fatal("lost reference was repaired")
	}
}

func TestINS01InterruptReadbackRefusesTerminal(t *testing.T) {
	trial := &ins01SwappedTrial{}
	s := &ins01LaunchSession{barrier: &ins01SupervisorBarrier{start: newINS01StartTurn()}}
	s.started.Store(true)
	s.announced.Store(true)
	s.failed.Store(true)
	lost := make(chan struct{})
	if why := trial.readback(t.Context(), s, lost, upgradegrant.Terminal{}); why != "interrupt-pins" {
		t.Fatal("missing independent pins must refuse", why)
	}
	for _, terminal := range []upgradegrant.Terminal{{Receipt: hash(nil)}, {Outcome: "rolled_back"}, {Outcome: "completed", Authorization: hash(nil), Plan: hash(nil), Receipt: hash(nil)}} {
		if why := trial.readback(t.Context(), s, lost, terminal); why != "interrupt-session" {
			t.Fatal("partial or complete terminal reached pin review", why)
		}
	}
	s.barrier.start.requested.Store(true)
	if why := trial.readback(t.Context(), s, lost, upgradegrant.Terminal{}); why != "interrupt-session" {
		t.Fatal("node start accepted", why)
	}
}
