package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/release"
	"golang.org/x/sys/unix"
)

// Require an already locked, untouched first-attempt tree. Even an empty
// staging or backup directory is ambiguous here. Never create or relock it.
func freshWriterJournalRoot(data *os.File) (upgradeJournalStamp, error) {
	if data == nil {
		return upgradeJournalStamp{}, ErrRecoveryRequired
	}
	root, err := lockedUpgradeDataStamp(data)
	if err != nil {
		return upgradeJournalStamp{}, ErrRecoveryRequired
	}
	var st unix.Stat_t
	for _, name := range []string{"service-upgrade", terminalStageName, upgradeBackupRootName} {
		if unix.Fstatat(int(data.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
			return upgradeJournalStamp{}, ErrRecoveryRequired
		}
	}
	if current, err := lockedUpgradeDataStamp(data); err != nil || current != root {
		return upgradeJournalStamp{}, ErrRecoveryRequired
	}
	return root, nil
}

type writerJournalSnapshot struct {
	files writerIntentFiles
	forms upgradeFormScan
}

// Pin the original units and preflight along with the install records,
// empty destination and both complete sets of release files.
func scanWriterJournalInputs(ctx context.Context, data *os.File, roots observationRoots, catalog upgradeCurrentSource, a writerIntentApproval, proof upgradeHistoricalProof) (writerJournalSnapshot, error) {
	var zero, sample writerJournalSnapshot
	if upgradeReviewExpired(ctx) || data == nil || data.Name() != proof.Host.DataDir {
		return zero, ErrRecoveryRequired
	}
	root, err := freshWriterJournalRoot(data)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	inspect := writerIntentInspection{approved: a}
	sample.files, err = inspect.files(ctx, data, roots.opt, catalog, proof.upgradePlanEvidence)
	if err != nil || sample.files.root != root {
		return zero, ErrRecoveryRequired
	}
	if _, err := scanUpgradeOriginals(ctx, roots.units, roots.config, proof, catalog.Initial, &sample.forms); err != nil {
		return zero, ErrRecoveryRequired
	}
	if last, err := freshWriterJournalRoot(data); err != nil || last != root || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return sample, nil
}

// Reconstruct the original installation history and verify both archives
// against the authenticated proposal. The caller separately authenticates
// the permission and checks continuity of the live source and file stamps.
func checkWriterJournalInputs(ctx context.Context, v writerIntentTransport, e upgradePlanEvidence, plan upgradeJournalPlan, first writerIntentFiles) (upgradeHistoryPins, error) {
	var zero upgradeHistoryPins
	a, catalog := v.scope.intent.approval, v.review.input.catalog
	j := first.journal
	src := v.source
	if upgradeReviewExpired(ctx) || j == nil || len(j.attempts) != 0 || e.Interrupted || e.Consumed == nil || len(e.Consumed) != 0 ||
		e.SecurityFloor == nil || e.Installed.Config.Runtime == nil || e.Installed.Forwarding != nil ||
		e.Compat == nil || !e.Compat.Record.HelperStartWritesState ||
		first.root.Dev != e.Host.DataDevice || first.root.Ino != e.Host.DataInode || len(first.archives) != 6 ||
		!j.readyForFreeze(e, plan.Binding) || j.install["intent.json"] != string(installIntentBytes(e.Installed)) ||
		j.install["complete.json"] != catalog.Initial.Completion || a.prior != initialUpgradeIssuerHead(e.NodeID, plan.Binding.FromReceiptSHA256) ||
		src.stageDigest() == "" || src.installation != e.Installed.Digest || src.reviewed != a.journal ||
		src.generation != e.Generation.SHA256() || src.boot != e.Host.BootID || src.capacity != e.Installed.Config.Runtime.Capacity ||
		src.process.digest != a.sourceAgent || src.process.executable != first.destination.installed[1] {
		return zero, ErrRecoveryRequired
	}
	head := plan.Binding.FromReceiptSHA256
	snapshot := upgradeSnapshot{1, e.NodeID, hash([]byte(j.install["intent.json"])), head, head}
	pins, _, err := catalog.writerArchives(ctx, snapshot, e, a.operator.Release.Version, plan.Binding.ManifestSHA256, a.signature)
	if err != nil || !reflect.DeepEqual(pins, v.review.pins) || pins.sourceWithoutCompat || !pins.sourceHelperStartWritesState || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return pins, nil
}

// Authenticate the installed release and the candidate independently in
// one bounded observation. The target's exact signed bytes, manifest and
// compatibility record must all come from the same verifier invocation.
func (s upgradeCurrentSource) writerArchives(ctx context.Context, snapshot upgradeSnapshot, e upgradePlanEvidence, version, manifestSHA, signatureSHA string) (upgradeHistoryPins, release.Digests, error) {
	var zero upgradeHistoryPins
	target, ok := s.Releases[manifestSHA]
	if !ok || version == "" || e.Manifest.Version != version || e.SecurityFloor == nil || e.Compat == nil ||
		!validHash(manifestSHA) || !validHash(signatureSHA) || upgradeReviewExpired(ctx) {
		return zero, release.Digests{}, ErrRecoveryRequired
	}
	want := release.Expectation{Version: version, OS: "linux", Arch: "amd64", MinSecurityEpoch: *e.SecurityFloor}
	return pairedUpgradeReads(ctx,
		func(step context.Context) (upgradeHistoryPins, error) {
			return s.initialPins(step, snapshot)
		},
		func(step context.Context) (release.Digests, error) {
			m, c, d, err := release.VerifyWithDigests(step, target.Manifest, target.Signature, target.Archive, target.Key, want)
			if err != nil || d.ManifestSHA256 != manifestSHA || d.SignatureSHA256 != signatureSHA ||
				!reflect.DeepEqual(m, e.Manifest) || !reflect.DeepEqual(c, e.Compat) {
				return release.Digests{}, ErrRecoveryRequired
			}
			return d, nil
		})
}

// Borrow the caller's existing DATA lock and fleet pin. The caller retains
// independent owner and service exclusion throughout this synchronous read.
type writerJournalSource struct {
	data  *os.File
	fleet *hostruntime.FleetHandoff
}

// step carries the exact signed deadline. Bound disk and service reads by
// the shorter observation window as well. No publisher, stage handler or
// continuation is available. Success describes only this observation.
func (s writerJournalSource) verify(window, step context.Context, v writerIntentTransport, permit writerJournalPermit, ticket []byte) error {
	if upgradeReviewExpired(window) || upgradeReviewExpired(step) || s.data == nil || s.fleet == nil ||
		s.data.Name() != v.scope.dataDir || !permit.matches(step, v, ticket) {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithDeadline(window, v.scope.forward)
	defer cancel()
	stop := context.AfterFunc(step, cancel)
	defer stop()
	var plan upgradeJournalPlan
	var proof upgradeHistoricalProof
	if !v.review.proposal.canonicalRecords(&plan, &proof.upgradePlanEvidence) {
		return ErrRecoveryRequired
	}
	e := proof.upgradePlanEvidence
	in := v.review.input.cloneTrust()
	signed := bytes.Clone(ticket)
	timer := upgradeReviewClock{clock: func() time.Time { return time.Now().UTC() }}
	live := func() bool {
		return !upgradeReviewExpired(ctx) && !upgradeReviewExpired(step) && s.fleet.Intact() &&
			in.roots.intact() && in.state.intact(proof) && bytes.Equal(signed, ticket) &&
			reflect.DeepEqual(in.catalog.Releases, v.review.input.catalog.Releases) && permit.matches(step, v, signed) &&
			!timer.sample().IsZero() && timer.check(ctx, plan.Authorization.Payload.ExpiresAt, e.CertificateExpires) == nil &&
			!upgradeReviewExpired(step)
	}
	if !live() {
		return ErrRecoveryRequired
	}
	read := func() (writerJournalSnapshot, error) {
		return scanWriterJournalInputs(ctx, s.data, in.roots, in.catalog, v.scope.intent.approval, proof)
	}
	first, err := read()
	if err != nil || !live() || in.protected(step) != nil || !live() {
		return ErrRecoveryRequired
	}
	frozen := v
	frozen.review.input = in
	pins, err := checkWriterJournalInputs(ctx, frozen, e, plan, first.files)
	if err != nil || !live() || requireCurrentUnits(ctx, e.Installed, showUpgradeReload) != nil || !live() {
		return ErrRecoveryRequired
	}
	// Independently observe both services on either side of the generation
	// read. A matching transport callback alone cannot establish this.
	got, err := captureRestoredFleetSource(ctx, e.Installed, v.scope.reviewed, v.scope.generation,
		runningReportReview{observeRunningUpgrade, runningHelperGeneration},
		func(probe context.Context, p upgradeHelperProcess) bool {
			return p == v.source.process && p.holdsFleet(probe, s.fleet.HeldBy)
		}, nodeHealthUsec)
	if err != nil || got.captured < v.source.captured || got.stageDigest() != v.source.stageDigest() ||
		!live() || in.protected(step) != nil || !live() || requireCurrentUnits(ctx, e.Installed, showUpgradeReload) != nil || !live() {
		return ErrRecoveryRequired
	}
	last, err := read()
	if err != nil || !reflect.DeepEqual(first, last) || !reflect.DeepEqual(pins, v.review.pins) || !live() {
		return ErrRecoveryRequired
	}
	return nil
}
