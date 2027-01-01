package serviceinstall

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Real signed archives, inventory and issuer under a temporary DATA lock.
// This fixture exercises comparison only. No system bus or installed paths.
type swappedTest struct {
	catalog     lockedCatalogFixture
	owner       occupiedUpgradeReview
	input       installedObservationInput
	pins        occupiedSwapped
	plan        string
	observation string
	bus         *unitRefBusStub
}

func newSwappedTest(t *testing.T) *swappedTest {
	t.Helper()
	c := buildDeclaredLockedCatalog(t, "initial", func(f *upgradeFixture) {
		// Expired at readback. The original intent was inside the grant.
		f.now = time.Now().UTC().Truncate(time.Second).Add(-35 * time.Minute)
		f.a.IssuedAt, f.a.ExpiresAt = f.now, f.now.Add(30*time.Minute)
		f.e.CertificateExpires = f.now.Add(2 * time.Hour)
		f.e.Installed.NodeCA.SHA256 = hash([]byte(admissionFixtureCA))
		f.e.Installed.Config.ResourceEnvelope = false
		f.e.Generation.ResourceEnvelope = nil
		f.b.GenerationSHA256 = f.e.Generation.SHA256()
		f.a.GenerationSHA256 = f.b.GenerationSHA256
	}, false, true, nil)
	tail := writeInterruptedPrefix(t, c, "swapped")
	e, at, root := tail.Proof.upgradePlanEvidence, tail.Proof.IntentTime, c.j.data.Name()
	journalOK(t, os.Mkdir(filepath.Join(root, terminalStageName), 0700))
	compact, err := scanUpgradeRecords(c.j.data)
	journalOK(t, err)
	full, err := scanUpgradeJournal(c.j.data, nil)
	journalOK(t, err)
	c.s.modernSources = map[string]string{c.s.Initial.ManifestSHA256: e.Installed.Agent.SHA256}
	in := installedObservationInput{catalog: c.s, witness: c.w, prior: c.prior, rows: c.rows,
		ca: []byte(admissionFixtureCA), enrolled: [32]byte{1}}
	trust := in.trustDigest(e.Installed.NodeCA.SHA256)
	observation := string(upgradeJSON(t, e))
	forward := at.Add(time.Minute)
	s := upgradeLaunchScope{node: e.NodeID, reviewed: tail.Reviewed, boot: e.Generation.BootID, installation: e.Installed.Digest,
		generation: e.Generation.SHA256(), data: e.Host.DataIdentity(), dataDir: root, observation: hash([]byte(observation)),
		forward: forward, until: forward.Add(upgradeCleanupGrace)}
	copy(s.units[:], installationUnits(e.Installed))
	pin := upgradeOwnerPin{occupied: new(atomic.Bool), dir: upgradeJournalStamp{Dev: 1, Ino: 2},
		file: upgradeJournalStamp{Dev: 1, Ino: 3}, empty: upgradeJournalStamp{Dev: 1, Ino: 4}}
	pin.occupied.Store(true)
	raw := s.ownerRecord(trust, pin.dir, pin.file, pin.empty)
	slot := ownerAttempt{stamp: pin.empty, raw: string(raw)}
	slot.stamp.Size = int64(len(raw))
	o := &stageObserver{reviewed: s.reviewed, evidence: e, roots: &in.roots,
		initial:  upgradeInitialInstall{Plan: c.s.Initial.Plan, HelperPreflight: c.s.Initial.HelperPreflight},
		previous: hash([]byte(tail.Records["swapped.json"]))}
	o.serving.Store(true)
	o.failed.Store(true)
	o.admissionClosed.Store(true)
	o.files.swapped, o.files.releases.targetPresent = true, true
	o.identity = observerIdentity{state: full.stamps[root+"/service-agent"], file: upgradeJournalStamp{Dev: 1, Ino: 8}, digest: hash(nil)}
	o.historical = string(upgradeJSON(t, tail.Proof))
	o.journal = compact
	for i := 0; i < 7; i++ {
		o.times = append(o.times, at.Add(time.Duration(i)*time.Second))
	}
	o.last = o.times[6]
	record := reservedUpgradeIntent{1, s.node, s.reviewed, hash(s.admissionTicket(trust)), s.observation, hash([]byte(o.historical)), at}
	bus := &unitRefBusStub{manager: ":1.1"}
	refs, err := holdUpgradeUnits(t.Context(), bus.open)
	journalOK(t, err)
	t.Cleanup(func() { refs.release() })
	stop := stoppedGroupSample{units: rollbackUnits{bootID: s.boot, nodeChanged: 2, helperChanged: 3}, groups: [5]uint64{1, 2}}
	p := occupiedSwapped{slot: slot, record: record, authorization: c.f.b.AuthorizationSHA256, lastStage: o.previous,
		agentDev: 1, agentIno: 5, stopped: stop, refs: refs, observer: o}
	r := occupiedUpgradeReview{scope: s, trust: trust, pin: pin}
	return &swappedTest{c, r, in, p, tail.Records["plan.json"], observation, bus}
}

func (f *swappedTest) bind(t *testing.T) swappedComparison {
	t.Helper()
	c, ok := f.pins.bind(f.owner, f.input, f.plan, f.observation, time.Now())
	if !ok {
		t.Fatal("rejected retained swapped observation")
	}
	return c
}

func TestOccupiedSwappedPins(t *testing.T) {
	f := newSwappedTest(t)
	c := f.bind(t)
	o := f.pins.observer
	for _, name := range []string{"owner", "device", "occupied", "authority", "time", "order", "forward", "future",
		"dispatch", "released", "open", "live", "restored", "agent", "stop", "record", "observation", "trust", "unit", "intent only"} {
		t.Run(name, func(t *testing.T) {
			p, r, now := f.pins, f.owner, time.Now()
			switch name {
			case "owner":
				p.slot.raw += " "
			case "device":
				p.slot.stamp.Dev++
			case "occupied":
				r.pin.occupied = new(atomic.Bool)
			case "authority":
				p.authorization = hash(nil)
			case "time":
				p.record.At = p.record.At.Add(time.Second)
			case "order":
				defer func(at time.Time) { o.times[3] = at }(o.times[3])
				o.times[3] = o.times[1]
			case "forward":
				defer func(at time.Time) { o.times[6], o.last = at, at }(o.last)
				o.times[6], o.last = r.scope.forward, r.scope.forward
			case "future":
				now = o.times[5]
			case "dispatch":
				o.candidateFrom = 1
				defer func() { o.candidateFrom = 0 }()
			case "released":
				o.released = true
				defer func() { o.released = false }()
			case "open":
				o.admissionClosed.Store(false)
				defer o.admissionClosed.Store(true)
			case "live":
				o.failed.Store(false)
				defer o.failed.Store(true)
			case "restored":
				o.files.restored = true
				defer func() { o.files.restored = false }()
			case "agent":
				p.agentIno = 0
			case "stop":
				p.stopped.units.helperChanged = 0
			case "record":
				p.record.Historical = hash(nil)
			case "observation":
				p.lastStage = hash(nil)
			case "trust":
				r.trust = hash(nil)
			case "unit":
				r.scope.units[0] = "unexpected.service"
			case "intent only":
				r.scope.intent.slot = hash(nil)
			}
			if _, ok := p.bind(r, f.input, f.plan, f.observation, now); ok {
				t.Fatal("accepted uncertain swapped pins")
			}
		})
	}
	// The owner, witnesses and custodian can run after bind returns.
	dir := o.journal.attempts[0]
	o.journal.records[dir]["swapped.json"] = ""
	o.journal.attempts[0] = ""
	f.input.rows[0] = ""
	f.input.ca[0] ^= 1
	f.input.witness.Key[0] ^= 1
	if c.journal.attempts[0] != dir || c.journal.records[dir]["swapped.json"] == "" ||
		c.in.trustDigest(c.proof.Installed.NodeCA.SHA256) != f.owner.trust {
		t.Fatal("comparison retained caller-owned evidence")
	}
}

func TestOccupiedSwappedHistory(t *testing.T) {
	f := newSwappedTest(t)
	c := f.bind(t)
	j, err := scanUpgradeJournal(f.catalog.j.data, nil)
	journalOK(t, err)
	for _, name := range []string{"valid", "broken link", "later", "reopen", "rollback", "terminal", "wrong predecessor",
		"missing issuance", "issuer", "inventory", "publisher", "target writes", "data floor", "candidate floor"} {
		t.Run(name, func(t *testing.T) {
			q, seen := c, *j
			q.in = c.in.cloneTrust()
			dir := j.attempts[0]
			files := maps.Clone(j.records[dir])
			seen.records = map[string]map[string]string{dir: files}
			switch name {
			case "broken link":
				files["helper_stopped.json"] = files["staged.json"]
			case "later":
				files["helper_started.json"] = "{}"
			case "reopen":
				files["admission_reopen_intent.json"] = ""
			case "rollback":
				files["rollback_intent.json"] = "{}"
			case "terminal":
				files["receipt.json"] = "{}"
			case "wrong predecessor":
				q.in.catalog.modernSources[q.in.catalog.Initial.ManifestSHA256] = hash(nil)
			case "missing issuance":
				q.in.rows = nil
			case "issuer":
				q.in.witness.Key[0] ^= 1
			case "inventory":
				q.in.catalog.Witness[0] ^= 1
			case "publisher":
				q.in.catalog.Releases[q.plan.Binding.ManifestSHA256].Key[0] ^= 1
			case "target writes", "candidate floor":
				compat := *q.proof.Compat
				q.proof.Compat = &compat
				if name == "target writes" {
					compat.Record.HelperStartWritesState = true
				} else {
					compat.Record.NodeRollbackFloor = "v1.4.0"
				}
			case "data floor":
				q.proof.DataFloor = "v1.4.0"
			}
			start := *f.catalog.reads
			err := q.authenticate(t.Context(), &seen, f.owner.scope.reviewed)
			if name == "valid" {
				if err != nil || *f.catalog.reads != start+4 {
					t.Fatal("expected historical grant and both challenged heads", err)
				}
			} else if err != ErrRecoveryRequired {
				t.Fatal("accepted ambiguous historical evidence")
			}
		})
	}
}

// Populate only temporary service and release directories. Pin their original
// identities before the recovery reader opens its own backup descriptor.
func (f *swappedTest) installForms(t *testing.T) (backup, live, target string) {
	t.Helper()
	ctx := t.Context()
	s, data := f.owner.scope, f.catalog.j.data
	p := f.catalog.f.e.Installed
	opt := upgradeFixtureOpt(t)
	installed := fixtureInstalledAgent(t, opt, f.catalog.f)
	digest := f.catalog.f.b.TargetAgentSHA256
	dir := filepath.Join(filepath.Dir(filepath.Dir(installed)), digest)
	upgradeFixtureReleaseDir(t, dir)
	target = filepath.Join(dir, "node-agent")
	journalOK(t, exclusive(target, []byte("new"), 0555))
	const preflight = configRoot + "/preflight.json"
	body, err := DeriveTeardownFile(p, preflight, []byte(f.catalog.s.Initial.HelperPreflight))
	journalOK(t, err)
	backups := map[string]upgradeBackupFile{
		unitPath(helperUnitName): {body: p.HelperUnit, mode: 0644},
		unitPath(nodeUnitName):   {body: p.NodeUnit, mode: 0644},
		preflight:                {body: string(body), mode: 0600},
	}
	path := filepath.Join(data.Name(), upgradeBackupRootName, s.reviewed)
	journalOK(t, os.MkdirAll(path, 0700))
	replacements := maps.Clone(backups)
	for name, file := range backups {
		journalOK(t, exclusive(filepath.Join(path, filepath.Base(name)), []byte(file.body), os.FileMode(file.mode)))
		file.body = strings.ReplaceAll(file.body, p.Agent.SHA256, digest)
		replacements[name] = file
	}
	dirs := pinnedUpgradeFormFixture(t, nil, replacements)
	roots := observationRoots{opt: opt, units: dirs.units, config: dirs.config}
	files, err := roots.openForms(data, s.reviewed, false)
	journalOK(t, err)
	forms, err := files.scan(ctx)
	journalOK(t, files.backups.Close())
	journalOK(t, err)
	o := f.pins.observer
	f.input.roots = roots
	o.roots = &f.input.roots
	o.files.releases, err = roots.scanRelease(ctx, p.Agent.SHA256, s.reviewed, o.journal, true)
	journalOK(t, err)
	o.files.backups[0], o.files.live[0], o.files.config = forms.dirs[0], forms.dirs[1], forms.dirs[2]
	for i, name := range []string{unitPath(nodeUnitName), unitPath(helperUnitName), preflight} {
		o.files.backups[i+1], o.files.live[i+1] = forms.stamps[0][name], forms.stamps[1][name]
	}
	return filepath.Join(path, helperUnitName), filepath.Join(dirs.config.Name(), "preflight.json"), target
}

func TestOccupiedSwappedEvidence(t *testing.T) {
	t.Setenv("TMPDIR", rootFixture(t))
	for _, name := range []string{"match", "slot", "changed intent", "late backup", "late preflight", "late release",
		"late pending", "late ack", "late stage", "lost owner", "unit restart", "manager change", "canceled"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			f := newSwappedTest(t)
			backup, live, target := f.installForms(t)
			c := f.bind(t)
			s, data := f.owner.scope, f.catalog.j.data
			held, err := lockUpgradeServiceRoots(data, c.in.roots.units, c.in.roots.config, c.in.roots.units.Name(), c.in.roots.config.Name())
			journalOK(t, err)
			defer held.close()
			before, err := scanUpgradeJournal(data, nil)
			journalOK(t, err)
			writer, reader, _ := intentArchiveFixture(t, s.node, s.reviewed, false)
			writer.owner, reader.owner = c.slot.commitment(), c.slot.commitment()
			admission := f.pins.record.Admission
			journalOK(t, writer.retain(ctx, s, admission, c.proof.IntentTime, c.historical, (*os.File).Sync))
			if name == "slot" {
				c.slot.stamp.Changed.Nsec++
			}
			if name == "changed intent" {
				c.historical += " "
			}
			replace := func(path string) {
				t.Helper()
				st, err := os.Stat(path)
				journalOK(t, err)
				raw, err := os.ReadFile(path)
				journalOK(t, err)
				journalOK(t, exclusive(path+".new", raw, st.Mode().Perm()))
				journalOK(t, os.Rename(path+".new", path))
			}
			var calls, samples int
			lost := false
			open := reader.pin.Open
			reader.pin.Open = func(step context.Context) (*upgradegrant.CustodyStream, error) {
				calls++
				if calls == 4 {
					switch name {
					case "late backup":
						replace(backup)
					case "late preflight":
						replace(live)
					case "late release":
						replace(target)
					case "late pending":
						journalOK(t, exclusive(f.catalog.j.pending, nil, 0600))
					case "late ack":
						journalOK(t, exclusive(filepath.Join(data.Name(), "service-agent", nodeHealthAckName+".tmp"), nil, 0600))
					case "late stage":
						journalOK(t, exclusive(filepath.Join(data.Name(), terminalStageName, "partial"), nil, 0600))
					case "lost owner":
						lost = true
					case "manager change":
						f.bus.manager = ":1.9"
					case "canceled":
						cancel()
						return nil, ErrRecoveryRequired
					}
				}
				return open(step)
			}
			stable := func() bool { return !lost && held.intact() && !upgradeReviewExpired(ctx) }
			stopped := func() bool {
				samples++
				current := f.pins.stopped
				if name == "unit restart" && samples == 2 {
					current.units.helperChanged++
				}
				return c.sameStop(ctx, current) && stable()
			}
			err = c.compareEvidence(ctx, data, s, f.observation, admission, reader, stable, stopped)
			if name == "match" {
				if err != nil || samples != 2 || calls != 4 || *f.catalog.reads != 4 {
					t.Fatal("incomplete comparison", err, samples, calls, *f.catalog.reads)
				}
				after, err := scanUpgradeJournal(data, nil)
				journalOK(t, err)
				if !reflect.DeepEqual(before, after) || !f.pins.observer.failed.Load() || !f.owner.pin.occupied.Load() {
					t.Fatal("comparison changed the attempt")
				}
				return
			}
			if err != ErrRecoveryRequired {
				t.Fatal("uncertain evidence accepted")
			}
			if name != "slot" && name != "changed intent" && calls != 4 {
				t.Fatal("missed closing challenge", calls)
			}
		})
	}
}
