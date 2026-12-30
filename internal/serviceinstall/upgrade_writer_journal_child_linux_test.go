package serviceinstall

import (
	"bytes"
	"context"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/release"
	"golang.org/x/sys/unix"
)

// Only the isolated test transport can supply a peer. check verifies the
// direct supervisor and idle channel. reserve has one request and one UTC
// response, after the supervisor independently verifies files and custody.
// Neither endpoint can select another operation through this interface.
type writerJournalPeer struct {
	check   func(context.Context) error
	reserve func(context.Context) (time.Time, error)
}

func writerJournalSandbox(s upgradeLaunchScope) bool {
	var fs unix.Statfs_t
	if os.Getpid() <= 1 || os.Getuid() != 0 || os.Getgid() != 0 || os.Geteuid() != 0 || os.Getegid() != 0 ||
		!strings.HasPrefix(s.dataDir, "/tmp/TestInstalledStageTransport") || filepath.Clean(s.dataDir) != s.dataDir ||
		time.Until(s.forward) > time.Minute || unix.Statfs("/", &fs) != nil || fs.Flags&unix.ST_RDONLY == 0 {
		return false
	}
	for _, path := range []string{"/tmp", "/opt", TeardownUnitDir, configRoot, s.dataDir} {
		if unix.Statfs(path, &fs) != nil || fs.Type != unix.TMPFS_MAGIC {
			return false
		}
	}
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	var st unix.Stat_t
	return err == nil && boot == s.boot && unix.Lstat("/run/systemd/system", &st) == unix.ENOENT
}

// The signed release archives, proposal, installed files and service forms
// are real fixture inputs. The running service observation is deliberately
// synthetic, with the executable stamp taken from the installed fixture.
// Issuer and inventory challenges belong to the supervisor under its lease.
func checkWriterJournalInputs(ctx context.Context, v writerIntentTransport, e upgradePlanEvidence, plan upgradeJournalPlan, first writerIntentFiles) (upgradeHistoryPins, error) {
	var zero upgradeHistoryPins
	a, catalog := v.scope.intent.approval, v.review.input.catalog
	j := first.journal
	if j == nil || len(j.attempts) != 0 || len(e.Consumed) != 0 || e.SecurityFloor == nil || e.Installed.Config.Runtime == nil ||
		e.Installed.Forwarding != nil || len(first.archives) != 6 || !j.readyForFreeze(e, plan.Binding) ||
		j.install["intent.json"] != string(installIntentBytes(e.Installed)) || j.install["complete.json"] != catalog.Initial.Completion ||
		a.prior != initialUpgradeIssuerHead(e.NodeID, plan.Binding.FromReceiptSHA256) {
		return zero, ErrRecoveryRequired
	}
	src := testStageSource()
	src.installation, src.reviewed, src.generation, src.boot = e.Installed.Digest, a.journal, e.Generation.SHA256(), e.Host.BootID
	src.capacity, src.process.digest, src.process.executable = e.Installed.Config.Runtime.Capacity, a.sourceAgent, first.destination.installed[1]
	if !reflect.DeepEqual(src, v.source) {
		return zero, ErrRecoveryRequired
	}
	head := plan.Binding.FromReceiptSHA256
	pins, err := catalog.initialPins(ctx, upgradeSnapshot{1, e.NodeID, hash([]byte(j.install["intent.json"])), head, head})
	if err != nil || !reflect.DeepEqual(pins, v.review.pins) || pins.sourceWithoutCompat || !pins.sourceHelperStartWritesState {
		return zero, ErrRecoveryRequired
	}
	target := catalog.Releases[plan.Binding.ManifestSHA256]
	_, _, digests, err := release.VerifyWithDigests(ctx, target.Manifest, target.Signature, target.Archive, target.Key,
		release.Expectation{Version: a.operator.Release.Version, OS: "linux", Arch: "amd64", MinSecurityEpoch: *e.SecurityFloor})
	if err != nil || digests.ManifestSHA256 != plan.Binding.ManifestSHA256 || digests.SignatureSHA256 != a.signature ||
		!target.matches(ctx, e) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return pins, nil
}

// One fresh DATA tree only. Return the observed instant solely as a test
// diagnostic. An error can leave any prefix, including a durable intent.
// Never resume, settle or acknowledge the occupied attempt here.
func writeWriterJournalChild(ctx context.Context, v writerIntentTransport, permit writerJournalPermit, ticket []byte, peer writerJournalPeer) (observed time.Time, result error) {
	var zero time.Time
	s, next := v.scope, v.review.proposal
	if ctx == nil || peer.check == nil || peer.reserve == nil || !permit.matches(ctx, v, ticket) || !writerJournalSandbox(s) {
		return zero, ErrRecoveryRequired
	}
	ticket = bytes.Clone(ticket)
	borrowed := v
	v.review.input = v.review.input.cloneTrust()
	in := v.review.input
	binding := v.binding(ctx)
	var plan upgradeJournalPlan
	var proof upgradeHistoricalProof
	if binding == "" || !next.canonicalRecords(&plan, &proof.upgradePlanEvidence) {
		return zero, ErrRecoveryRequired
	}
	e := proof.upgradePlanEvidence
	timer := upgradeReviewClock{clock: func() time.Time { return time.Now().UTC() }}
	live := func(step context.Context) bool {
		return !upgradeReviewExpired(step) && permit.matches(step, v, ticket) && peer.check(step) == nil &&
			v.intact(step, binding) && peer.check(step) == nil && permit.matches(step, borrowed, ticket) &&
			reflect.DeepEqual(in.catalog.Releases, borrowed.review.input.catalog.Releases) &&
			reflect.DeepEqual(v.review.pins, borrowed.review.pins) && !timer.sample().IsZero() &&
			timer.check(step, plan.Authorization.Payload.ExpiresAt, e.CertificateExpires) == nil
	}
	if !live(ctx) {
		return zero, ErrRecoveryRequired
	}
	closeFile := func(f *os.File) {
		if f.Close() != nil || upgradeReviewExpired(ctx) {
			observed, result = zero, ErrRecoveryRequired
		}
	}
	data, err := lockData(s.dataDir)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer closeFile(data)
	root, err := lockedUpgradeDataStamp(data)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	var st unix.Stat_t
	for _, name := range []string{"service-upgrade", terminalStageName, upgradeBackupRootName} {
		if unix.Fstatat(int(data.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
			return zero, ErrRecoveryRequired
		}
	}
	// The writer must not borrow the observer's service locks or pins.
	units, err := os.Open(TeardownUnitDir)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer closeFile(units)
	config, err := os.Open(configRoot)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer closeFile(config)
	initial := in.catalog.Initial
	inspect := writerIntentInspection{approved: s.intent.approval}
	first, err := inspect.files(ctx, data, in.roots.opt, in.catalog, e)
	if err != nil || first.root != root {
		return zero, ErrRecoveryRequired
	}
	pins, err := checkWriterJournalInputs(ctx, v, e, plan, first)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	v.review.pins = pins
	var originals upgradeFormScan
	if _, err := scanUpgradeOriginals(ctx, units, config, proof, initial, &originals); err != nil {
		return zero, ErrRecoveryRequired
	}
	// Keep every original stamp, including the fixture's quiet agent.
	// prepareUpgradeRoots controls its own two DATA metadata changes.
	// publishUpgradePlan owns the only subsequent journal-root creation.
	base := first.journal
	var emptyStage upgradeJournalStamp
	checkFiles := func(step context.Context) error {
		if !live(step) || !rollbackRootMatches(units, TeardownUnitDir) || !rollbackRootMatches(config, configRoot) {
			return ErrRecoveryRequired
		}
		var current upgradeFormScan
		if _, err := scanUpgradeOriginals(step, units, config, proof, initial, &current); err != nil ||
			!reflect.DeepEqual(current, originals) {
			return ErrRecoveryRequired
		}
		got, err := inspect.files(step, data, in.roots.opt, in.catalog, e)
		if err != nil || got.destination != first.destination || !maps.Equal(got.archives, first.archives) ||
			!maps.Equal(got.journal.install, base.install) {
			return ErrRecoveryRequired
		}
		for path, stamp := range base.stamps {
			if got.journal.stamps[path] != stamp {
				return ErrRecoveryRequired
			}
		}
		if emptyStage.Ino != 0 && got.journal.stamps[filepath.Join(s.dataDir, terminalStageName)] != emptyStage {
			return ErrRecoveryRequired
		}
		if !permit.matches(step, v, ticket) {
			return ErrRecoveryRequired
		}
		return timer.check(step, plan.Authorization.Payload.ExpiresAt, e.CertificateExpires)
	}
	prepare := func(step context.Context) error {
		if checkFiles(step) != nil || requireNoUpgradeJournal(data) != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	if stamp, err := lockedUpgradeDataStamp(data); err != nil || stamp != root {
		return zero, ErrRecoveryRequired
	}
	staging, parent, err := prepareUpgradeRoots(ctx, data, prepare, (*os.File).Sync)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer closeFile(staging)
	defer closeFile(parent)
	roots, err := lockUpgradeServiceRoots(data, units, config, TeardownUnitDir, configRoot)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer roots.close()
	if prepare(ctx) != nil || !roots.intact() {
		return zero, ErrRecoveryRequired
	}
	before, err := scanUpgradeJournal(data, nil)
	if err != nil || len(before.attempts) != 0 || !before.readyForFreeze(e, plan.Binding) {
		return zero, ErrRecoveryRequired
	}
	emptyStage = before.stamps[staging.Name()]
	if stamp, ok := ownerDirectoryStamp(staging); !ok || stamp != emptyStage {
		return zero, ErrRecoveryRequired
	}
	archive, ok := ownerDirectoryStamp(parent)
	if !ok {
		return zero, ErrRecoveryRequired
	}
	check := func(step context.Context) error {
		if !roots.intact() || checkFiles(step) != nil || !roots.intact() {
			return ErrRecoveryRequired
		}
		current, valid := ownerDirectoryStamp(parent)
		if !valid || current != archive {
			return ErrRecoveryRequired
		}
		return nil
	}
	// The production publisher compares its exact evolving prefix across
	// each create and sync. Never accept an existing journal on this path.
	planned, err := publishUpgradePlan(ctx, data, before, next.Plan, func(created bool) bool {
		return created && roots.afterPublish(true)
	}, check, (*os.File).Sync)
	name := "0001-" + s.reviewed
	if err != nil || len(planned.attempts) != 1 || planned.attempts[0] != name ||
		len(planned.records[name]) != 1 || planned.records[name]["plan.json"] != next.Plan {
		return zero, ErrRecoveryRequired
	}
	stage, err := pinTerminalStage(data, staging)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	planIntact := func(step context.Context) error {
		if !stage.intact() {
			return ErrRecoveryRequired
		}
		current, err := scanUpgradeRecords(data)
		if err != nil || !reflect.DeepEqual(current, planned) || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	planOnly := func(step context.Context) error {
		if check(step) != nil {
			return ErrRecoveryRequired
		}
		return planIntact(step)
	}
	if planOnly(ctx) != nil || unix.Mkdirat(int(parent.Fd()), s.reviewed, 0700) != nil {
		return zero, ErrRecoveryRequired
	}
	// Only the new backup directory can change its parent's metadata.
	current, ok := ownerDirectoryStamp(parent)
	if !ok || current.Dev != archive.Dev || current.Ino != archive.Ino {
		return zero, ErrRecoveryRequired
	}
	archive = current
	names, err := journalNames(parent, 1)
	if err != nil || len(names) != 1 || names[0] != s.reviewed || planOnly(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	entries := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	backups, err := entries.open(parent, s.reviewed, true)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer closeFile(backups)
	files := upgradeFormFiles{backups: backups, units: units, config: config}
	forms, err := publishUpgradeBackups(ctx, files, proof, initial, planOnly, (*os.File).Sync)
	if err != nil || parent.Sync() != nil || planOnly(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	stable := func(step context.Context) error {
		if check(step) != nil || !stage.intact() {
			return ErrRecoveryRequired
		}
		saved, liveForms, err := files.confirm(step, forms)
		if err != nil || !maps.Equal(saved, originals.files[1]) || !maps.Equal(liveForms, saved) ||
			!maps.Equal(forms.stamps[1], originals.stamps[1]) || !roots.intact() || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	// Do not invent an observation time for the plan. The parent chooses
	// and archives exactly one instant while these files remain locked.
	if stable(ctx) != nil || planIntact(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	requested := time.Now().UTC()
	at, err := peer.reserve(ctx)
	if err != nil || at.Location() != time.UTC || at.Before(requested) || at.After(time.Now()) ||
		!at.Before(s.forward) || at.Before(pins.lastObservationFloor) || stable(ctx) != nil || planIntact(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	proof.IntentTime = at
	input := upgradeCompletionInput{pins: pins, initial: initial, backups: backups, prior: []time.Time{at}}
	prefix, err := liveAdmissionPrefix(data, before, proof, plan, 0)
	if err != nil || !reflect.DeepEqual(prefix, planned) || !input.validObservations(proof) {
		return zero, ErrRecoveryRequired
	}
	// recordUpgradeIntent checks the authenticated plan before the write
	// and its own expected linked prefix after both syncs. Stop there.
	advanced, err := recordUpgradeIntent(ctx, stage, planned, proof, plan, stable, (*os.File).Sync)
	if err != nil || stable(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	final, err := liveAdmissionPrefix(data, before, proof, plan, 1)
	if err != nil || !reflect.DeepEqual(final, advanced) || len(final.records[name]) != 2 ||
		final.records[name]["intent.json"] == "" || !roots.intact() || !stage.intact() ||
		timer.check(ctx, plan.Authorization.Payload.ExpiresAt, e.CertificateExpires) != nil {
		return zero, ErrRecoveryRequired
	}
	return at, nil
}
