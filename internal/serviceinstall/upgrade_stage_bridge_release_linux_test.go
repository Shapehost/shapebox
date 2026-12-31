package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

const bridgeCandidateFile = "/tmp/shapebox-stage-candidate"

func stagesBridgeRelease(name string) bool {
	switch name {
	case "signed_staged", "signed_stage_sync_failure", "signed_stage_parent_loss", "signed_reservation_reply_loss":
		return true
	}
	return false
}

// The existing transport fixture requires private tmpfs mounts. Track only
// names created in this attempt, removing children before their parents.
func trackBridgePath(t *testing.T, path string) {
	t.Helper()
	stamp, err := os.Lstat(path)
	journalOK(t, err)
	t.Cleanup(func() {
		current, err := os.Lstat(path)
		if err != nil || !os.SameFile(stamp, current) {
			t.Fatal("fixture file replaced", path)
		}
		journalOK(t, os.Remove(path))
	})
}

// Extract the signed fixture agents in the parent. The child gets a
// fixed read-only input and no extra authority or archive paths.
func provisionBridgeRelease(t *testing.T, ctx context.Context, c lockedCatalogFixture) {
	t.Helper()
	if names, err := os.ReadDir("/opt"); err != nil || len(names) != 0 {
		t.Fatal("expected an empty disposable /opt")
	}
	extract := func(digest, version, agent string) []byte {
		t.Helper()
		a := c.s.Releases[digest]
		dest := filepath.Join(t.TempDir(), "release")
		want := release.Expectation{Version: version, OS: "linux", Arch: "amd64"}
		m, err := release.Extract(ctx, a.Manifest, a.Signature, a.Archive, a.Key, want, dest)
		journalOK(t, err)
		raw, err := release.Canonical(m)
		journalOK(t, err)
		body, err := os.ReadFile(filepath.Join(dest, "bin", "node-agent"))
		if err != nil || hash(raw) != digest || hash(body) != agent {
			t.Fatal("unexpected signed fixture agent", err)
		}
		return body
	}
	old := c.f.e.Installed.Agent.SHA256
	original := extract(c.s.Initial.ManifestSHA256, c.s.Initial.Version, old)
	candidate := extract(c.f.b.ManifestSHA256, c.f.e.Manifest.Version, c.f.b.TargetAgentSHA256)
	base := filepath.Join(releaseRoot, "releases")
	installed := filepath.Join(base, old)
	for _, dir := range []string{releaseRoot, base, installed} {
		journalOK(t, mkdirOwned(dir, 0755))
		trackBridgePath(t, dir)
	}
	agent := filepath.Join(installed, "node-agent")
	journalOK(t, exclusive(agent, original, 0555))
	trackBridgePath(t, agent)
	journalOK(t, exclusive(bridgeCandidateFile, candidate, 0400))
	trackBridgePath(t, bridgeCandidateFile)
}

// Follow the pre-shutdown file and journal steps of stageTarget. Keep
// using the fixture's service guard. This probe cannot establish service
// ownership or perform the subsequent admission closure.
func stageBridgeRelease(t *testing.T, ctx context.Context, name string, in upgradeCompletionInput, before, intent *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, guard func(context.Context) error) {
	t.Helper()
	data, client := in.stage.data, in.stageClock
	o := client.local
	b, old := plan.Binding, proof.Installed.Agent.SHA256
	opt, err := os.Open("/opt")
	journalOK(t, err)
	defer opt.Close()
	source, err := readRegular(bridgeCandidateFile, b.TargetAgentSize)
	journalOK(t, err)
	defer source.Close()
	pinned, err := upgradeDestination(ctx, opt, proof.Installed, b.TargetAgentSHA256, true)
	journalOK(t, err)
	writing := func(step context.Context) error {
		current, err := scanUpgradeRecords(data)
		if err != nil || !reflect.DeepEqual(current, intent) {
			return ErrRecoveryRequired
		}
		return guard(step)
	}
	syncs := 0
	syncFile := func(file *os.File) error {
		syncs++
		if name == "signed_stage_sync_failure" && syncs == 3 {
			// Fail the releases directory sync after syncing both the
			// candidate file and its containing digest directory.
			actual, err := file.Stat()
			journalOK(t, err)
			parent, err := os.Lstat(filepath.Join(releaseRoot, "releases"))
			journalOK(t, err)
			if !os.SameFile(actual, parent) {
				t.Fatal("expected the releases directory sync")
			}
			return unix.EIO
		}
		return file.Sync()
	}
	target, stageErr := stageUpgradeRelease(ctx, opt, source, proof.Installed, b.TargetAgentSHA256, b.TargetAgentSize, writing, syncFile)
	releases := interruptedReleases{opt: opt}
	records := intent.records["0001-"+client.reviewed]
	pins, err := releases.scanRecords(ctx, old, client.reviewed, records, true)
	if err != nil || !pins.targetPresent || pins.installed != pinned.installed || syncs != 3 || writing(ctx) != nil {
		t.Fatal("expected both intact release files and unchanged intent", err, syncs)
	}
	if name == "signed_stage_sync_failure" {
		if stageErr != ErrRecoveryRequired || target != (upgradeJournalStamp{}) || client.failed.Load() || client.seq != 3 ||
			len(o.times) != 1 || o.files.releases.targetPresent || !reflect.DeepEqual(o.journal, intent) {
			t.Fatal("a failed release sync advanced staging", stageErr)
		}
		if current, err := stagedAdmission(data, before, proof, plan); err != ErrRecoveryRequired || current != nil {
			t.Fatal("a copied agent without a record qualified for admission")
		}
		return
	}
	if stageErr != nil || pins.target[1] != target {
		t.Fatal("writer lost the staged agent", stageErr)
	}
	stable := func(step context.Context) error {
		current, err := releases.scanRecords(step, old, client.reviewed, records, false)
		if err != nil || current != pins {
			return ErrRecoveryRequired
		}
		return guard(step)
	}
	advanced, err := recordStaged(ctx, in.stage, intent, proof, plan, stable, (*os.File).Sync)
	journalOK(t, err)
	current, err := stagedAdmission(data, before, proof, plan)
	if err != nil || !reflect.DeepEqual(current, advanced) || stable(ctx) != nil {
		t.Fatal("wrong staged admission prefix", err)
	}
	at, err := in.recordedTime(ctx, "staged", advanced, stable)
	if name == "signed_stage_parent_loss" {
		if err != ErrRecoveryRequired || !at.IsZero() || !client.failed.Load() || client.seq != 4 ||
			len(o.times) != 1 || o.files.releases.targetPresent || !reflect.DeepEqual(o.journal, intent) {
			t.Fatal("mirror accepted staging without a supervisor reply", err)
		}
		return
	}
	if err != nil || client.seq != 4 || client.failed.Load() || len(o.times) != 2 || !at.Equal(o.times[1]) ||
		!in.prior[0].Equal(o.times[0]) || o.files.releases != pins || !reflect.DeepEqual(o.journal, advanced) {
		t.Fatal("mirror did not confirm the linked record and both release identities", err)
	}
}

// Reacquire DATA after the child exits. Use the original signed witnesses
// and independent reservation readback, never a proof made by the child.
func reviewBridgeRelease(t *testing.T, ctx context.Context, c lockedCatalogFixture, peer *stageObserver, actual *upgradeJournalSnapshot, name string, reader upgradeIntentArchive, observation, admission string) {
	t.Helper()
	data, err := lockData(c.f.e.Host.DataDir)
	journalOK(t, err)
	defer data.Close()
	dir := actual.attempts[0]
	old := c.f.e.Installed.Agent.SHA256
	releases := interruptedReleases{opt: peer.roots.opt}
	pins, err := releases.scanRecords(ctx, old, peer.reviewed, actual.records[dir], true)
	if err != nil || !pins.targetPresent || !peer.roots.intact() {
		t.Fatal("supervisor could not verify the retained agents", err)
	}
	target := filepath.Join(releaseRoot, "releases", c.f.b.TargetAgentSHA256)
	trackBridgePath(t, target)
	trackBridgePath(t, filepath.Join(target, "node-agent"))

	if peer.admissionClosed.Load() || peer.released || peer.complete || peer.journal == nil || len(peer.times) == 0 {
		t.Fatal("unexpected supervisor state after staging")
	}
	if name == "signed_staged" {
		if len(peer.times) != 2 || peer.times[1].Before(peer.times[0]) || peer.files.releases != pins {
			t.Fatal("supervisor did not pin the staged release")
		}
	} else if len(peer.times) != 1 || peer.files.releases.targetPresent {
		t.Fatal("interruption advanced the supervisor")
	}
	if name == "signed_stage_parent_loss" {
		// The staged record is durable, but the supervisor only saw intent.
		observed := peer.journal.records[dir]
		if len(observed) != 2 || observed["plan.json"] != actual.records[dir]["plan.json"] ||
			observed["intent.json"] != actual.records[dir]["intent.json"] {
			t.Fatal("supervisor lost the last confirmed prefix")
		}
	} else if !reflect.DeepEqual(actual, peer.journal) {
		t.Fatal("supervisor disagrees with durable records")
	}

	want := upgradeInspectAdmission
	if name == "signed_stage_sync_failure" {
		want = upgradeInspectStaging
	}
	review := func(observed, ticket string) (upgradeDisposition, bool, error) {
		return c.w.reviewReservedReleasesLocked(ctx, data, peer.roots.opt, c.s, c.prior, c.rows, peer.reviewed, observed, ticket, reader)
	}
	reads := *c.reads
	// The held descriptor and its contents survive a rename. A review
	// still requires the originally provisioned directory at its name.
	original, moved := reader.dir.Name(), filepath.Join(t.TempDir(), "moved")
	journalOK(t, os.Rename(original, moved))
	journalOK(t, os.Mkdir(original, 0700))
	if got, present, err := review(observation, admission); got != upgradeRetainUnknown || present || err != ErrRecoveryRequired || *c.reads != reads {
		t.Fatal("review followed a displaced reservation directory")
	}
	journalOK(t, os.Remove(original))
	journalOK(t, os.Rename(moved, original))
	for _, wrong := range [][2]string{{observation + " ", admission}, {observation, hash(nil)}} {
		got, present, err := review(wrong[0], wrong[1])
		if err != ErrRecoveryRequired || present || got != upgradeRetainUnknown || *c.reads != reads {
			t.Fatal("unbound reservation reached the signed histories")
		}
	}
	got, present, err := review(observation, admission)
	if err != nil || !present || got != want || *c.reads != reads+4 {
		t.Fatal("wrong interrupted release diagnosis", got, present, err, *c.reads-reads)
	}
	// Invalidate independent custody after the issuer and inventory
	// challenges. The final confirmation must withhold every result.
	open := reader.pin.Open
	reader.pin.Open = func(step context.Context) (*upgradegrant.CustodyStream, error) {
		if *c.reads > reads+4 {
			return nil, ErrRecoveryRequired
		}
		return open(step)
	}
	if got, present, err := review(observation, admission); got != upgradeRetainUnknown || present || err != ErrRecoveryRequired || *c.reads != reads+8 {
		t.Fatal("late custody loss exposed a partial diagnosis")
	}
	after, err := scanUpgradeRecords(data)
	if err != nil || !reflect.DeepEqual(after, actual) {
		t.Fatal("interruption review changed the retained prefix", err)
	}
}
