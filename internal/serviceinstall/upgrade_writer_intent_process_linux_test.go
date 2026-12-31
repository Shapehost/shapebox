package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/release"
)

// Only the isolated test executable knows this private entry point. The
// supervisor still supplies the production argv, five descriptors, an
// empty environment and no supplementary groups. No test flag can inject
// a signed scope or select a service path.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[0] == "/proc/self/fd/3" {
		switch os.Args[1] {
		case writerIntentChildCommand, writerWireCommand, testPublishCommand, testReadCommand:
			testPinExec = os.Args[1] == testPublishCommand || os.Args[1] == testReadCommand
			writerWireExec = os.Args[1] == writerWireCommand
			os.Args = []string{os.Args[0], "-test.run=^TestInstalledStageTransport$", "--", "stage-transport-child", os.Args[1]}
		}
	}
	os.Exit(m.Run())
}

const writerFixtureFile = "/tmp/shapebox-test-intent-review.json"

// No private key or archive location crosses the process boundary.
// This file and all six fixture inputs are provisioned before reservation.
type writerProcessPins struct {
	Review, Expected, Mode string
	Source                 upgradeReleasePin
	Operator               upgradeProjectionApproval
	Key                    [32]byte
	Signature              [64]byte
	Dir, Lock, Empty       upgradeJournalStamp
}

func writerTestPaths(t *testing.T, digest string, source, target upgradeReleasePin) upgradeReleaseArchive {
	t.Helper()
	prefix, version := "/tmp/shapebox-test-intent-next", target.Version
	if digest == source.ManifestSHA256 {
		prefix, version = "/tmp/shapebox-test-intent-current", source.Version
	} else if digest != target.ManifestSHA256 {
		t.Fatal("foreign fixture entry")
	}
	if _, err := release.CompareVersions(version, version); err != nil || filepath.Base(version) != version {
		t.Fatal("invalid fixture version")
	}
	// The verifier binds the original archive basename as well as its hash.
	base := prefix + "/shapebox-" + version + "-linux-amd64"
	return upgradeReleaseArchive{Manifest: base + ".manifest.json", Signature: base + ".manifest.sig", Archive: base + ".tar.gz"}
}

func writerTestCopy(t *testing.T, path, dest string) {
	const bound = 1 << 20
	file, err := readRegular(path, bound)
	journalOK(t, err)
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, bound+1))
	if err != nil || len(raw) > bound || len(raw) == 0 {
		t.Fatal("invalid fixture archive entry")
	}
	journalOK(t, exclusive(dest, raw, 0400))
	trackBridgePath(t, dest)
}

func writerTestInput(t *testing.T, ctx, owner context.Context, lost <-chan struct{}, boot string, child bool) writerIntentTransport {
	p := readBridgePublic(t)
	journalOK(t, rootPath(writerFixtureFile, false))
	f, err := readRegular(writerFixtureFile, 256<<10)
	journalOK(t, err)
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (256<<10)+1))
	journalOK(t, err)
	var rec writerProcessPins
	if len(raw) > 256<<10 || decode(raw, &rec) != nil || len(p.Publishers) != 2 {
		t.Fatal("invalid fixture pins")
	}
	var e upgradePlanEvidence
	var plan upgradeJournalPlan
	journalOK(t, decode([]byte(p.Observation), &e))
	journalOK(t, decode([]byte(p.Plan), &plan))
	if e.SecurityFloor == nil || e.Installed.Config.Runtime == nil || e.Generation.BootID != boot || !strings.HasPrefix(e.Host.DataDir, "/tmp/TestInstalledStageTransport") || filepath.Clean(e.Host.DataDir) != e.Host.DataDir || time.Until(p.Forward) > time.Minute || len(p.Rows) != 1 {
		t.Fatal("unexpected fixture scope")
	}
	in := p.testInput(t, upgradeLaunchScope{node: e.NodeID})
	for digest, ar := range in.catalog.Releases {
		a := writerTestPaths(t, digest, rec.Source, rec.Operator.Release)
		a.Key = ar.Key
		in.catalog.Releases[digest] = a
	}
	pins, err := in.catalog.initialPins(ctx, upgradeSnapshot{
		InstallIntentSHA256:  hash(installIntentBytes(e.Installed)),
		InstallReceiptSHA256: plan.Binding.FromReceiptSHA256,
	})
	journalOK(t, err)
	target := in.catalog.Releases[rec.Operator.Release.ManifestSHA256]
	_, _, digests, err := release.VerifyWithDigests(ctx, target.Manifest, target.Signature, target.Archive, target.Key,
		release.Expectation{Version: rec.Operator.Release.Version, OS: "linux", Arch: "amd64", MinSecurityEpoch: *e.SecurityFloor})
	journalOK(t, err)
	if !target.matches(ctx, e) {
		t.Fatal("wrong signed candidate")
	}
	next := upgradeProposal{Plan: p.Plan, Observation: p.Observation, Review: rec.Review, Clock: func() time.Time { return time.Now().UTC() }}
	head := upgradeIssuerHead{len(p.Rows), hash([]byte(p.Rows[0]))}
	a := writerIntentApproval{
		intentOnly: true, source: rec.Source, sourceAgent: e.Installed.Agent.SHA256, targetAgent: plan.Binding.TargetAgentSHA256,
		operator: rec.Operator, signature: digests.SignatureSHA256, journal: hash([]byte(p.Plan)),
		sealed: hash([]byte(rec.Review)), observation: hash([]byte(p.Observation)), trust: in.trustDigest(e.Installed.NodeCA.SHA256),
		prior: p.Prior, head: head, forward: p.Forward,
	}
	if a.commitment().digest == "" || a.commitment().digest != rec.Expected {
		t.Fatal("fixture approval mismatch")
	}
	permit := writerIntentPermit{approval: a, key: rec.Key, slot: intentSlotDigest(rec.Dir, rec.Lock, rec.Empty), signature: rec.Signature}
	scope, err := deriveInstalledScope(a.journal, p.Plan, p.Observation, p.Forward, permit)
	journalOK(t, err)
	open := func(path string) *os.File {
		f, err := os.Open(path)
		journalOK(t, err)
		t.Cleanup(func() { f.Close() })
		return f
	}
	in.state = restoredObserverState{open(e.Host.DataDir), open(filepath.Join(e.Host.DataDir, "service-agent"))}
	in.roots = observationRoots{open("/opt"), open(TeardownUnitDir), open(configRoot)}
	in.protected = func(step context.Context) error {
		if _, err := os.Lstat(filepath.Join(e.Host.DataDir, "service-upgrade")); !os.IsNotExist(err) {
			return ErrRecoveryRequired
		}
		return step.Err()
	}
	sample := func(step context.Context) (restoredFleetSource, error) {
		dest, err := upgradeDestination(step, in.roots.opt, e.Installed, a.targetAgent, true)
		if err != nil {
			return restoredFleetSource{}, ErrRecoveryRequired
		}
		src := testStageSource()
		if child && rec.Mode == "writer_process_drift" {
			src.process.start++
		}
		src.installation, src.reviewed, src.generation, src.boot = scope.installation, scope.reviewed, scope.generation, scope.boot
		src.capacity, src.process.digest, src.process.executable = e.Installed.Config.Runtime.Capacity, a.sourceAgent, dest.installed[1]
		return src, step.Err()
	}
	src, err := sample(ctx)
	journalOK(t, err)
	return writerIntentTransport{scope: scope, pin: upgradeOwnerPin{dir: rec.Dir, file: rec.Lock, empty: rec.Empty},
		key: rec.Key, expected: a.commitment(), review: writerIntentReview{input: in, pins: pins, head: head, signature: a.signature, proposal: next, forward: a.forward},
		owner: owner, lost: lost, source: src, sample: sample}
}

func runWriterComparisonChild(t *testing.T, boot string) {
	p := readBridgePublic(t)
	owner, stop := context.WithDeadline(t.Context(), p.Forward.Add(upgradeCleanupGrace))
	defer stop()
	step, cancel := context.WithDeadline(owner, p.Forward)
	defer cancel()
	v := writerTestInput(t, step, owner, make(chan struct{}), boot, true)
	child := writerIntentChild{local: v}
	journalOK(t, child.runInherited(step, []string{writerIntentChildCommand}))
}

// Both drills use fresh, independently signed disposable fixture files.
func provisionWriterWireReleases(t *testing.T, step context.Context, c lockedCatalogFixture, next upgradeProposal, a writerIntentApproval) {
	t.Helper()
	pub := bridgePublicInput{Plan: next.Plan, Observation: next.Observation, Forward: a.forward, Initial: c.s.Initial, Issuer: c.w.Key, Inventory: c.s.Witness,
		Publishers: make(map[string]ed25519.PublicKey), Prior: c.prior, Rows: c.rows}
	for digest, x := range c.s.Releases {
		pub.Publishers[digest] = x.Key
		dest := writerTestPaths(t, digest, a.source, a.operator.Release)
		if filepath.Base(x.Archive) != filepath.Base(dest.Archive) {
			t.Fatal("unexpected signed fixture archive name")
		}
		dir := filepath.Dir(dest.Archive)
		journalOK(t, os.Mkdir(dir, 0700))
		trackBridgePath(t, dir)
		writerTestCopy(t, x.Manifest, dest.Manifest)
		writerTestCopy(t, x.Signature, dest.Signature)
		writerTestCopy(t, x.Archive, dest.Archive)
	}
	provisionStageBridge(t, c.f.e, pub, false)
	provisionBridgeRelease(t, step, c)
}

// Use both real process endpoints, signed catalog, owner reservation,
// locked DATA and installed fixture files. Process observations and service
// custody are modeled. No child has a stage client or a signing key.
func checkWriterComparison(t *testing.T, boot, mode string) {
	c, next, a, in := writerCatalogBoot(t, true, boot)
	dataPath := c.j.data.Name()
	before, err := scanUpgradeJournal(c.j.data, nil)
	journalOK(t, err)
	journalOK(t, c.j.data.Close())
	owner, stop := context.WithDeadline(t.Context(), a.forward.Add(upgradeCleanupGrace))
	defer stop()
	step, cancel := context.WithDeadline(owner, a.forward)
	defer cancel()
	provisionWriterWireReleases(t, step, c, next, a)
	root := ownerAttemptFixture(t, rootFixture(t))
	pin, err := pinUpgradeOwner(root)
	journalOK(t, err)
	key, signer, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	defer clear(signer)
	p := writerIntentPermit{approval: a, slot: intentSlotDigest(pin.dir, pin.file, pin.empty), key: [32]byte(key)}
	p.signature = [64]byte(ed25519.Sign(signer, p.message()))
	rec := writerProcessPins{Mode: mode, Review: next.Review, Expected: a.commitment().digest, Source: a.source, Operator: a.operator,
		Key: p.key, Signature: p.signature, Dir: pin.dir, Lock: pin.file, Empty: pin.empty}
	journalOK(t, exclusive(writerFixtureFile, upgradeJSON(t, rec), 0400))
	trackBridgePath(t, writerFixtureFile)
	lost := make(chan struct{})
	v := writerTestInput(t, step, owner, lost, boot, false)
	v.pin = pin
	in.protected = v.review.input.protected
	r := writerIntentInspection{root: root, pin: pin, lost: lost, check: in.protected, expected: a.commitment(), approved: a, input: in}
	r.witness = writerIntentWitness{key: key, fetch: func(ctx context.Context, challenge writerIntentChallenge) (writerIntentCommitment, []byte, error) {
		return r.expected, ed25519.Sign(signer, challenge.message(r.expected)), ctx.Err()
	}}
	probe := func(ctx context.Context) (upgradeGenesisObservation, error) {
		e := c.f.e
		o := upgradeGenesisObservation{NodeID: c.s.NodeID, RuntimeTrustSHA256: hash(e.RuntimeTrust), CertificateExpires: e.CertificateExpires, Host: e.Host,
			Helper: hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: e.Generation, SHA256: e.Generation.SHA256()}}
		o.Host.ObservedAt = time.Now().UTC()
		return o, ctx.Err()
	}
	q := writerIntentRequest{dataPath, v.review.input.roots.opt, c.w, c.s, c.prior, c.rows, next, a.forward, probe}
	if err := in.protected(step); err != nil {
		t.Fatal("fixture changed before reservation")
	}
	res, err := r.reserve(step, owner, q, p.signature[:])
	if err != nil {
		t.Fatal("signed reservation failed", err)
	}
	defer func() { journalOK(t, res.Close()) }()
	clear(signer)
	if res.life.scope != v.scope || !res.holds(res.life.forward, v) {
		t.Fatal("unbound original reservation")
	}
	data, err := lockData(dataPath)
	journalOK(t, err)
	defer data.Close()
	actual, err := r.files(step, data, q.opt, c.s, c.f.e)
	journalOK(t, err)
	if !reflect.DeepEqual(before, actual.journal) {
		t.Fatal("reservation changed the journal")
	}
	binary, err := os.Open("/proc/self/exe")
	journalOK(t, err)
	defer binary.Close()
	ticket := string(v.scope.ownerRecord(a.trust, pin.dir, pin.file, pin.empty))
	stamp, ok := readOwnerAttempt(root, ticket)
	if !ok {
		t.Fatal("missing reservation before exec")
	}
	count := 0
	observed := v.sample
	v.sample = func(check context.Context) (restoredFleetSource, error) {
		count++
		src, e := observed(check)
		if mode == "writer_process_loss" && count == 3 {
			src.process.start++
		}
		return src, e
	}
	copied := res
	err = res.exchange(binary, v)
	if mode == "writer_process_ok" {
		if err != nil || count != 4 {
			t.Fatal("comparison failed", err, count)
		}
	} else if err != ErrRecoveryRequired || count < 2 {
		t.Fatal("survived changed observation", mode, err, count)
	}
	if !res.life.started || res.life.running || res.life.waitedAt.IsZero() || !res.holds(res.life.forward, v) || copied.exchange(binary, v) != ErrRecoveryRequired {
		t.Fatal("missing child exit, lost slot or allowed replay")
	}
	final, ok := readOwnerAttempt(root, ticket)
	after, err := r.files(step, data, q.opt, c.s, c.f.e)
	if !ok || stamp != final || err != nil || !reflect.DeepEqual(actual, after) {
		t.Fatal("comparison changed the reserved installation")
	}
}
