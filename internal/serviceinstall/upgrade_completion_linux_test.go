package serviceinstall

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Exercise the actual journal and protected form readers. The fixture
// provides the running generation and the independently observed times.
func completionFixture(t *testing.T) (*nodeStartRecord, upgradeCompletionEvidence) {
	t.Helper()
	return completionFixtureAt(t, len(upgradegrant.CompletedStages()))
}

func completionFixtureAt(t *testing.T, stages int) (*nodeStartRecord, upgradeCompletionEvidence) {
	t.Helper()
	return completionFixtureWithWitness(t, stages, nil)
}

func completionFixtureWithWitness(t *testing.T, stages int, witness *forwardWitness) (*nodeStartRecord, upgradeCompletionEvidence) {
	t.Helper()
	if stages != 10 && stages != 11 && stages != 13 {
		t.Fatal("unsupported fixture stage count", stages)
	}
	return completionFromCatalog(t, newLockedCatalogFixture(t, "initial"), stages, witness)
}

func completionFromCatalog(t *testing.T, c lockedCatalogFixture, stages int, witness *forwardWitness) (*nodeStartRecord, upgradeCompletionEvidence) {
	t.Helper()
	f, data := c.f, c.j.data
	proof := upgradeHistoricalProof{f.e, f.now}
	pins, err := c.s.initialPins(t.Context(), upgradeSnapshot{
		InstallIntentSHA256:  hash(installIntentBytes(proof.Installed)),
		InstallReceiptSHA256: f.b.FromReceiptSHA256,
	})
	journalOK(t, err)
	records := upgradeRecords(t, f, upgradeReplayFixture().Attempts[1])
	var plan upgradeJournalPlan
	if !canonicalUpgradeRecord(records["plan.json"], &plan) {
		t.Fatal("invalid fixture plan")
	}
	pair := upgradegrant.Pending{Authorization: plan.Binding.AuthorizationSHA256, Plan: hash([]byte(records["plan.json"]))}
	dir := filepath.Join(data.Name(), "service-upgrade", "0001-"+pair.Plan)
	journalOK(t, os.MkdirAll(dir, 0700))
	journalOK(t, exclusive(dir+"/plan.json", []byte(records["plan.json"]), 0600))
	var observe func(string)
	if witness != nil {
		observe = observeForwardFixture(t, data, pair.Plan, proof, witness)
		observe("plan")
	}
	for _, stage := range upgradegrant.CompletedStages() {
		if stage == "node_started" {
			break
		}
		file := stage + ".json"
		journalOK(t, exclusive(dir+"/"+file, []byte(records[file]), 0600))
		if observe != nil {
			observe(stage)
			if stage == "helper_verified" {
				observe = nil
			}
		}
	}
	journalOK(t, exclusive(c.j.pending, upgradeJSON(t, pair), 0400))
	journalOK(t, os.Chown(c.j.pending, int(UID), int(GID)))
	journalOK(t, os.Mkdir(filepath.Join(data.Name(), "service-upgrade-stage"), 0700))
	snapshot, err := scanUpgradeRecords(data)
	journalOK(t, err)
	r, err := pinNodeStart(t.Context(), data, snapshot, proof, plan)
	journalOK(t, err)
	t.Cleanup(func() {
		if _, err := r.dir.Stat(); err == nil {
			journalOK(t, r.close())
		}
	})
	if stages >= 11 {
		journalOK(t, r.record(t.Context(), (*os.File).Sync))
	}
	if stages >= 12 {
		journalOK(t, r.recordVerified(t.Context(), (*os.File).Sync))
	}

	forms, err := firstReportForms(t, "stable", proof, f.initial).scan(t.Context())
	journalOK(t, err)
	path := filepath.Join(t.TempDir(), "node-agent")
	journalOK(t, exclusive(path, []byte("new"), 0555))
	var st unix.Stat_t
	journalOK(t, unix.Stat(path, &st))
	e := upgradeCompletionEvidence{
		proof: proof, pins: pins, initial: f.initial, target: interruptedStamp(st),
		forms: forms, generation: hash([]byte("running replacement")),
	}
	for i := range stages {
		e.times = append(e.times, f.now.Add(time.Duration(i)*time.Second))
	}
	e.observed = e.times[len(e.times)-1]
	return r, e
}

func TestUpgradeCompletionRecords(t *testing.T) {
	r, e := completionFixture(t)
	records := r.journal.records[r.attempt]
	before := maps.Clone(records)
	stage, receipt, err := e.build(records)
	journalOK(t, err)
	var got upgradeJournalReceipt
	if !maps.Equal(records, before) || !canonicalUpgradeRecord(string(receipt), &got) || !got.ValidCompletion() ||
		got.LastStageSHA256 != hash(stage) || got.Completion.FromManifestSHA256 != e.initial.ManifestSHA256 ||
		!slices.Equal(got.Completion.StageTimes, e.times) || len(receipt) > 16<<10 {
		t.Fatal("invalid completed receipt or input mutation")
	}
	replay := maps.Clone(records)
	replay["completed.json"], replay["receipt.json"] = string(stage), string(receipt)
	inv := upgradeInventory{NodeID: e.proof.NodeID, History: map[string]upgradeHistoricalProof{got.Binding.FromReceiptSHA256: e.proof}}
	_, err = inv.verifyRecords(replay)
	journalOK(t, err)
	stage2, receipt2, err := e.build(records)
	if err != nil || !bytes.Equal(stage, stage2) || !bytes.Equal(receipt, receipt2) {
		t.Fatal("unstable output", err)
	}
	for _, name := range []string{
		"missing_verified", "altered_started", "extra", "existing_completion", "existing_receipt",
		"intent", "short_times", "unordered", "future", "generation", "preflight",
		"unit", "missing_stamp", "alias", "target_size", "prior_plan",
	} {
		t.Run(name, func(t *testing.T) {
			input := maps.Clone(records)
			bad := e
			bad.times = slices.Clone(e.times)
			bad.forms.files[1] = maps.Clone(e.forms.files[1])
			bad.forms.stamps[1] = maps.Clone(e.forms.stamps[1])
			const preflight = configRoot + "/preflight.json"
			switch name {
			case "missing_verified":
				delete(input, nodeVerifiedName)
			case "altered_started":
				input[nodeStartedName] = input[nodeVerifiedName]
			case "extra":
				input["other.json"] = "{}"
			case "existing_completion":
				input["completed.json"] = string(stage)
			case "existing_receipt":
				input["receipt.json"] = string(receipt)
			case "intent":
				bad.times[0] = bad.times[0].Add(time.Millisecond)
			case "short_times":
				bad.times = bad.times[:len(bad.times)-1]
			case "unordered":
				bad.times[1], bad.times[2] = bad.times[2], bad.times[1]
			case "future":
				bad.observed = bad.observed.Add(-time.Nanosecond)
			case "generation":
				bad.generation = e.proof.Generation.SHA256()
			case "preflight", "unit":
				path := preflight
				if name == "unit" {
					path = unitPath(nodeUnitName)
				}
				file := bad.forms.files[1][path]
				file.body = "!" + file.body[1:]
				bad.forms.files[1][path] = file
			case "missing_stamp":
				delete(bad.forms.stamps[1], preflight)
			case "alias":
				stamp := bad.forms.stamps[1][preflight]
				bad.target.Dev, bad.target.Ino = stamp.Dev, stamp.Ino
			case "target_size":
				bad.target.Size++
			case "prior_plan":
				bad.pins.plan = hash(nil)
			}
			if a, b, err := bad.build(input); err == nil || a != nil || b != nil {
				t.Fatal("released incomplete evidence", err)
			}
		})
	}
}
