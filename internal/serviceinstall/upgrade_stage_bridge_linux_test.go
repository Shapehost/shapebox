package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Provision this test binary before exec. The pipes carry only the public
// comparison ticket and a test-runner sentinel. Never serialize a signer,
// archive location, owner callback or operator credential.
const bridgePublicFile = "shapebox-stage-public.json"

type bridgePublicInput struct {
	Plan, Observation string
	Forward           time.Time
	Initial           upgradeInitialInstall
	Issuer, Inventory ed25519.PublicKey
	Publishers        map[string]ed25519.PublicKey
	ModernSources     map[string]string
	Prior             upgradeIssuerHead
	Rows              []string
}

// TestInstalledStageTransport has already required the dedicated tmpfs
// mounts. Never write into a populated service directory or replace a file.
func provisionStageBridge(t *testing.T, e upgradePlanEvidence, public bridgePublicInput, replaceForms bool) {
	t.Helper()
	if _, err := os.Stat("/run/systemd/system"); !os.IsNotExist(err) {
		t.Fatal("requires a disposable container without a service manager")
	}
	for _, dir := range []string{TeardownUnitDir, configRoot} {
		names, err := os.ReadDir(dir)
		if err != nil || len(names) != 0 {
			t.Fatal("expected an empty fixture directory", dir)
		}
	}
	write := func(path string, raw []byte, mode os.FileMode) {
		t.Helper()
		journalOK(t, exclusive(path, raw, mode))
		// The occupied swap fixtures track the three new live
		// inodes only after checking their contents against both plans.
		if !replaceForms || path == "/tmp/"+bridgePublicFile {
			trackBridgePath(t, path)
		}
	}
	p := e.Installed
	preflight, err := DeriveTeardownFile(p, configRoot+"/preflight.json", []byte(public.Initial.HelperPreflight))
	journalOK(t, err)
	write(unitPath(helperUnitName), []byte(p.HelperUnit), 0644)
	write(unitPath(nodeUnitName), []byte(p.NodeUnit), 0644)
	write(configRoot+"/preflight.json", preflight, 0600)
	write("/tmp/"+bridgePublicFile, upgradeJSON(t, public), 0400)
}

func prepareSignedBridge(t *testing.T, ctx context.Context, boot, name string) (lockedCatalogFixture, upgradeProposal, upgradeLaunchScope) {
	t.Helper()
	var approve fixtureSourceApproval
	replaceForms := name == "signed_owner_rollback" || name == "signed_owner_unverified"
	if stagesBridgeRelease(name) || replaceForms || name == "signed_source_drift" {
		// The disposable owner chooses one exact source. The signed
		// candidate never gains approval as a side effect of verification.
		approve = func(manifest string) modernNodeSource {
			return modernNodeSource{manifest: manifest, agent: hash([]byte("old"))}
		}
	}
	c := buildLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
		f.now = time.Now().UTC().Truncate(time.Second)
		f.a.IssuedAt, f.a.ExpiresAt = f.now, f.now.Add(30*time.Minute)
		f.e.CertificateExpires = f.now.Add(time.Hour)
		f.e.Installed.Snapshot.BootID, f.e.Generation.BootID = boot, boot
		f.e.Installed.NodeCA.SHA256 = hash([]byte(admissionFixtureCA))
		f.e.Installed.Config.ResourceEnvelope = false
		f.e.Generation.ResourceEnvelope = nil
		f.b.GenerationSHA256 = f.e.Generation.SHA256()
		f.a.GenerationSHA256 = f.b.GenerationSHA256
	}, false, approve)
	next := nextUpgradeFixture(t, c.f)
	reviewed := hash([]byte(next.Plan))
	// Challenge the synthetic issuer and current inventory under the
	// fixture lock. Only the child takes the writer lock after this review.
	scan := func(s upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		return readUpgradeJournal(c.j.data, upgradeJournalPins{s.InstallIntentSHA256, s.InstallReceiptSHA256, s.HeadSHA256}, verify)
	}
	var pins upgradeHistoryPins
	next.history = &pins
	_, err := c.w.verifyNext(ctx, c.s, scan, c.prior, c.rows, next, reviewed)
	journalOK(t, err)
	next.history = nil
	if approve != nil {
		var plan upgradeJournalPlan
		source := c.s.modernSource(pins.manifestSHA256)
		if len(c.s.modernSources) != 1 || !canonicalUpgradeRecord(next.Plan, &plan) || !source.eligible(pins, c.f.e, plan) {
			t.Fatal("signed predecessor is ineligible for controlled rollback")
		}
	}
	journalOK(t, c.j.data.Close())
	scope, err := installedLaunchScope(reviewed, next.Plan, next.Observation, time.Now().UTC().Add(20*time.Second))
	journalOK(t, err)
	public := bridgePublicInput{
		Plan: next.Plan, Observation: next.Observation, Forward: scope.forward, Initial: c.s.Initial,
		Issuer: c.w.Key, Inventory: c.s.Witness, Publishers: make(map[string]ed25519.PublicKey),
		Prior: c.prior, Rows: c.rows, ModernSources: maps.Clone(c.s.modernSources),
	}
	for digest, archive := range c.s.Releases {
		public.Publishers[digest] = archive.Key
	}
	if approve != nil {
		mirror := public.testInput(t, scope)
		original := admissionInputFixture(t, scope, next.Plan)
		original.witness, original.catalog, original.prior, original.rows = c.w, c.s, c.prior, c.rows
		ca := c.f.e.Installed.NodeCA.SHA256
		trust := original.trustDigest(ca)
		if !mirror.matchesInstaller(c.w, c.s, c.prior, c.rows) || trust == "" || mirror.trustDigest(ca) != trust {
			t.Fatal("bridge changed the approved history or admission trust")
		}
	}
	if name == "signed_invalid" {
		var bad upgradeJournalPlan
		journalOK(t, decode([]byte(public.Plan), &bad))
		bad.Authorization.Payload.ID = strings.Repeat("e", 32)
		bad.Binding.AuthorizationSHA256 = hash(upgradeJSON(t, bad.Authorization))
		public.Plan = string(upgradeJSON(t, bad))
	}
	provisionStageBridge(t, c.f.e, public, replaceForms)
	if stagesBridgeRelease(name) || replaceForms {
		provisionBridgeRelease(t, ctx, c)
	}
	return c, next, scope
}

func checkStageBridge(t *testing.T, boot, name, sentinel string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	c, next, scope := prepareSignedBridge(t, ctx, boot, name)
	reviewed := scope.reviewed
	input := admissionInputFixture(t, scope, next.Plan)
	input.catalog, input.witness, input.prior, input.rows = c.s, c.w, c.prior, c.rows
	_, listener := witnessExchangeFixture(t)
	grant := newUpgradeLaunchGrant(scope, make(chan struct{}), func(step context.Context) error { return step.Err() })
	parent, err := newInstalledParent(ctx, scope, grant, next.Observation, input, listener)
	journalOK(t, err)
	life := parent.life
	defer func() { journalOK(t, life.Close()) }()
	var checks int
	peer := transportObserver(t, ctx, []byte(next.Observation), reviewed, boot, name, &checks, &parent.input)
	guard := peer.protected
	injected := false
	peer.protected = func(step context.Context, stopped bool) error {
		if peer.journal != nil && !injected {
			switch name {
			case "signed_parent_loss":
				injected = true
				return ErrRecoveryRequired
			case "signed_stage_parent_loss":
				if len(peer.times) == 1 {
					injected = true
					return ErrRecoveryRequired
				}
			case "signed_replaced_plan":
				// Replace the plan with identical bytes after the writer's
				// final check, before the parent reopens the intent.
				path := filepath.Join(scope.dataDir, "service-upgrade", "0001-"+reviewed, "plan.json")
				journalOK(t, exclusive(path+".new", []byte(next.Plan), 0600))
				journalOK(t, os.Rename(path+".new", path))
				injected = true
			}
		}
		return life.guard(step, func(current context.Context) error { return guard(current, stopped) })
	}
	binary, err := os.Open("/proc/self/exe")
	journalOK(t, err)
	defer binary.Close()
	image, err := upgradeLauncherStamp(binary)
	journalOK(t, err)
	writer, reader, _ := intentArchiveFixture(t, scope.node, reviewed, name == "signed_reservation_reply_loss")
	admission := hash(scope.admissionTicket(parent.trust))
	retain := func(step context.Context, at time.Time, historical string) error {
		return writer.retain(step, scope, admission, at, historical, (*os.File).Sync)
	}
	serve := func(step context.Context, child installedStagePeer) error {
		defer child.socket.Close()
		if child.lifetime != life || !life.acceptsObservation(step, reviewed, next.Plan, next.Observation) {
			return ErrRecoveryRequired
		}
		return peer.serveStages(step, child.socket, child.pid, image, retain)
	}
	args := []string{"-test.run=^TestInstalledStageTransport$", "--", "stage-transport-child", name}
	clean, err := life.runChild(binary, args, scope.admissionTicket(parent.trust), serve, sentinel)
	if !clean || err != ErrRecoveryRequired || life.intact(life.forward) != nil || !peer.failed.Load() || peer.retired.Load() {
		t.Fatal("expected a clean probe exit and an interrupted supervised attempt", clean, err)
	}
	if got, err := peer.wait(ctx, reviewed); err != ErrRecoveryRequired || !reflect.ValueOf(got).IsZero() {
		t.Fatal("interruption published rollback evidence")
	}
	actual, err := scanUpgradeRecords(peer.state.data)
	journalOK(t, err)
	if name == "signed_invalid" || name == "signed_trust" || name == "signed_source_drift" {
		if checks != 0 || peer.journal != nil || len(actual.attempts) != 0 {
			t.Fatal("untrusted request reached begin or created an attempt")
		}
		return
	}
	dir := "0001-" + reviewed
	if name == "signed_reservation_reply_loss" {
		if peer.journal != nil || len(peer.times) != 0 || !reflect.DeepEqual(actual.records[dir], map[string]string{"plan.json": next.Plan}) {
			t.Fatal("lost custody reply advanced the journal")
		}
		if _, err := reader.load(ctx); err != nil {
			t.Fatal("fixture did not lose an actual publication reply", err)
		}
		data, err := lockData(scope.dataDir)
		journalOK(t, err)
		defer data.Close()
		got, present, err := c.w.reviewReservedReleasesLocked(ctx, data, peer.roots.opt, c.s, c.prior, c.rows, reviewed, next.Observation, admission, reader)
		if got != upgradeRetainUnknown || present || err != ErrRecoveryRequired {
			t.Fatal("a reservation was mistaken for a durable intent")
		}
		return
	}
	binding := upgradeReplayBinding{FromReceiptSHA256: c.f.b.FromReceiptSHA256, PlanSHA256: reviewed, AuthorizationSHA256: c.f.b.AuthorizationSHA256}
	intent := upgradeJSON(t, upgradeJournalStage{"intent", binding, reviewed})
	want := map[string]string{"plan.json": next.Plan, "intent.json": string(intent)}
	if name == "signed_staged" || name == "signed_stage_parent_loss" {
		want["staged.json"] = string(upgradeJSON(t, upgradeJournalStage{"staged", binding, hash(intent)}))
	}
	if !reflect.DeepEqual(actual.attempts, []string{dir}) || !reflect.DeepEqual(actual.records[dir], want) {
		t.Fatal("unexpected durable journal prefix")
	}
	if stagesBridgeRelease(name) {
		if injected != (name == "signed_stage_parent_loss") {
			t.Fatal("unexpected staging interruption")
		}
		// Do not use any historical proof from the surviving observer.
		peer.historical = ""
		reviewBridgeRelease(t, ctx, c, peer, actual, name, reader, next.Observation, admission)
		return
	}
	if name == "signed_parent_loss" || name == "signed_replaced_plan" {
		if !injected || peer.journal == nil || len(peer.times) != 0 || len(peer.journal.records[dir]) != 1 {
			t.Fatal("parent confirmed an unsafe intent")
		}
	} else if len(peer.times) != 1 || !reflect.DeepEqual(actual, peer.journal) {
		t.Fatal("parent did not independently verify the intent")
	}
}

func readBridgePublic(t *testing.T) bridgePublicInput {
	t.Helper()
	const path = "/tmp/" + bridgePublicFile
	const limit = 256 << 10
	journalOK(t, rootPath(path, false))
	file, err := readRegular(path, limit)
	journalOK(t, err)
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	journalOK(t, err)
	var public bridgePublicInput
	if len(raw) > limit || decode(raw, &public) != nil {
		t.Fatal("invalid bridge fixture")
	}
	return public
}

func (public bridgePublicInput) testInput(t *testing.T, scope upgradeLaunchScope) installedObservationInput {
	t.Helper()
	input := admissionInputFixture(t, scope, public.Plan)
	input.witness.Key, input.catalog.Witness = public.Issuer, public.Inventory
	input.catalog.Initial, input.prior, input.rows = public.Initial, public.Prior, public.Rows
	input.catalog.modernSources = maps.Clone(public.ModernSources)
	for digest, key := range public.Publishers {
		input.catalog.Releases[digest] = upgradeReleaseArchive{Key: key}
	}
	return input
}

// Load a separate public copy before consuming the launch ticket. No
// fixture path or process identity is selected by the ticket or argv.
func runStageBridgeChild(t *testing.T, boot, name string) {
	t.Helper()
	public := readBridgePublic(t)
	scope, err := installedLaunchScope(hash([]byte(public.Plan)), public.Plan, public.Observation, public.Forward)
	if name == "signed_invalid" {
		if err != ErrRecoveryRequired {
			t.Fatal("accepted a changed signed grant")
		}
		return
	}
	journalOK(t, err)
	if scope.boot != boot || time.Until(scope.forward) > 20*time.Second ||
		!strings.HasPrefix(scope.dataDir, "/tmp/TestInstalledStageTransport") || filepath.Clean(scope.dataDir) != scope.dataDir {
		t.Fatal("unexpected disposable scope")
	}
	ctx, cancel := context.WithDeadline(t.Context(), scope.forward)
	defer cancel()
	image, control, stage, err := takeUpgradeChildFiles(ctx)
	journalOK(t, err)
	pipes := installedChildPipes{input: os.Stdin, output: os.Stdout}
	if !pipes.separate(image, control, stage) {
		t.Fatal("invalid bridge descriptors")
	}
	input := public.testInput(t, scope)
	if name == "signed_trust" {
		input.witness.Key[0]++
	}
	if name == "signed_source_drift" {
		if len(input.catalog.modernSources) != 1 {
			t.Fatal("missing approved source in fixture")
		}
		input.catalog.modernSources = nil
	}
	var evidence upgradePlanEvidence
	journalOK(t, decode([]byte(public.Observation), &evidence))
	trust := input.trustDigest(evidence.Installed.NodeCA.SHA256)
	ticket, err := readInstalledTicket(ctx, pipes.input, scope, trust)
	if name == "signed_trust" || name == "signed_source_drift" {
		if trust == "" || err != ErrRecoveryRequired || len(ticket) != 0 || ctx.Err() != nil {
			t.Fatal("accepted different admission trust")
		}
		journalOK(t, image.Close())
		journalOK(t, control.Close())
		journalOK(t, stage.Close())
		return
	}
	journalOK(t, err)
	child := installedChild{scope: scope, source: input.catalog, path: scope.dataDir,
		next: upgradeProposal{Plan: public.Plan, Observation: public.Observation}}
	if !child.matches(ctx, ticket, trust) {
		t.Fatal("child rejected the reviewed scope")
	}
	supervisor, err := acceptUpgradeLauncher(ctx, image, control, scope.reviewed, boot)
	journalOK(t, err)
	client, err := newStageClient(ctx, stage, supervisor, scope.reviewed, boot)
	journalOK(t, err)
	if !client.initialPeer(ctx) || rootPath(scope.dataDir, true) != nil {
		t.Fatal("missing supervisor or protected fixture root")
	}
	var checks int
	local := transportObserver(t, ctx, []byte(public.Observation), scope.reviewed, boot, name, &checks, &input)
	client.local = local
	if name == "signed_mirror_loss" || name == "signed_replaced_backup" {
		guard := local.protected
		injected := false
		local.protected = func(step context.Context, stopped bool) error {
			if local.journal != nil && !injected {
				injected = true
				if name == "signed_mirror_loss" {
					return ErrRecoveryRequired
				}
				// The parent already confirmed intent. The mirror must
				// still open its own pinned backup and catch the new inode.
				path := filepath.Join(scope.dataDir, upgradeBackupRootName, scope.reviewed, helperUnitName)
				journalOK(t, exclusive(path+".new", []byte(evidence.Installed.HelperUnit), 0644))
				journalOK(t, os.Rename(path+".new", path))
			}
			return guard(step, stopped)
		}
	}
	journalOK(t, client.begin(ctx, local.readySource.Load().digest))
	checkStageBridgeWriter(t, ctx, client, public, name)
	if client.close() != ErrRecoveryRequired || local.released || local.retired.Load() || local.admissionClosed.Load() {
		t.Fatal("incomplete exchange reached admission closure")
	}
	if got, err := local.result(); err != ErrRecoveryRequired || !reflect.ValueOf(got).IsZero() {
		t.Fatal("interruption released local evidence")
	}
	journalOK(t, supervisor.check(ctx))
	journalOK(t, supervisor.Close())
}

// Exercise durable publication and mirrored timestamp checks on fixture
// files only. Never acquire an installed fleet lease or stop services.
func checkStageBridgeWriter(t *testing.T, ctx context.Context, client *stageClient, public bridgePublicInput, name string) {
	t.Helper()
	o := client.local
	check := func(step context.Context) error {
		if !client.idlePeer(step) || !o.roots.intact() || !o.state.intact(upgradeHistoricalProof{upgradePlanEvidence: o.evidence}) {
			return ErrRecoveryRequired
		}
		return nil
	}
	data, err := lockData(o.state.data.Name())
	journalOK(t, err)
	defer data.Close()
	// The writer must not borrow either observer's directory handles.
	units, err := os.Open(TeardownUnitDir)
	journalOK(t, err)
	defer units.Close()
	config, err := os.Open(configRoot)
	journalOK(t, err)
	defer config.Close()
	staging, parent, err := prepareUpgradeRoots(ctx, data, check, (*os.File).Sync)
	journalOK(t, err)
	defer staging.Close()
	defer parent.Close()
	before, err := scanUpgradeJournal(data, nil)
	journalOK(t, err)
	planned, err := publishUpgradePlan(ctx, data, before, public.Plan, func(created bool) bool { return created }, check, (*os.File).Sync)
	journalOK(t, err)
	stage, err := pinTerminalStage(data, staging)
	journalOK(t, err)
	journalOK(t, os.Mkdir(filepath.Join(parent.Name(), client.reviewed), 0700))
	writer := observationRoots{units: units, config: config}
	files, err := writer.openForms(data, client.reviewed, false)
	journalOK(t, err)
	defer files.backups.Close()
	proof := upgradeHistoricalProof{upgradePlanEvidence: o.evidence}
	forms, err := publishUpgradeBackups(ctx, files, proof, public.Initial, check, (*os.File).Sync)
	journalOK(t, err)
	journalOK(t, parent.Sync())
	stable := func(step context.Context) error {
		if check(step) != nil || !stage.intact() {
			return ErrRecoveryRequired
		}
		_, _, err := files.confirm(step, forms)
		return err
	}
	in := upgradeCompletionInput{stage: stage, stageClock: client}
	at, err := in.stageTime(ctx, "plan", time.Now().UTC(), stable)
	if name == "signed_reservation_reply_loss" {
		if err != ErrRecoveryRequired || !at.IsZero() || !client.failed.Load() || o.journal != nil {
			t.Fatal("writer accepted an unacknowledged reservation")
		}
		return
	}
	journalOK(t, err)
	if !at.Equal(o.last) || !reflect.DeepEqual(planned, o.journal) {
		t.Fatal("mirror did not confirm the published plan")
	}
	proof.IntentTime = at
	in.prior = []time.Time{at}
	var plan upgradeJournalPlan
	journalOK(t, decode([]byte(public.Plan), &plan))
	advanced, err := recordUpgradeIntent(ctx, stage, planned, proof, plan, stable, (*os.File).Sync)
	journalOK(t, err)
	current, err := liveAdmissionPrefix(data, before, proof, plan, 1)
	journalOK(t, err)
	if !reflect.DeepEqual(current, advanced) {
		t.Fatal("writer lost the linked intent")
	}
	got, err := in.recordedTime(ctx, "intent", advanced, stable)
	if name == "signed_intent" || stagesBridgeRelease(name) {
		if err != nil || !got.Equal(at) || !reflect.DeepEqual(o.times, in.prior) || !reflect.DeepEqual(advanced, o.journal) {
			t.Fatal("intent did not retain the supervisor's original reservation", err)
		}
		if stagesBridgeRelease(name) {
			stageBridgeRelease(t, ctx, name, in, before, advanced, proof, plan, stable)
		}
	} else if err != ErrRecoveryRequired || !got.IsZero() || len(o.times) != 0 || !client.failed.Load() ||
		o.failed.Load() != (name == "signed_mirror_loss" || name == "signed_replaced_backup") {
		t.Fatal("accepted a lost observer or replaced plan", err)
	}
}
