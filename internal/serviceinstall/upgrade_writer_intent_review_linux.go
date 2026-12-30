package serviceinstall

import (
	"context"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// All of these pins and guards come from the independent owner, outside
// the request under review. The slot stays vacant. This diagnostic never
// acquires a launch lease, creates a ticket or returns a continuation.
type writerIntentInspection struct {
	root     *os.File
	pin      upgradeOwnerPin
	lost     <-chan struct{}
	check    func(context.Context) error
	witness  writerIntentWitness
	expected writerIntentCommitment
	approved writerIntentApproval
	input    installedObservationInput
}

// Recheck the outer boundaries as well as the inner proposal review. In
// particular, the closing owner challenge runs after the issuer's last
// challenge and must not hide a changed completion or target directory.
type writerIntentFiles struct {
	root        upgradeJournalStamp
	journal     *upgradeJournalSnapshot
	destination upgradeDestinationStamps
	archives    map[string]upgradeJournalStamp
}

func (r writerIntentInspection) files(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, e upgradePlanEvidence) (writerIntentFiles, error) {
	var zero writerIntentFiles
	root, err := lockedUpgradeDataStamp(data)
	if err != nil || root.Dev != e.Host.DataDevice || root.Ino != e.Host.DataInode || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	stamps := make(map[string]upgradeJournalStamp, 6)
	for _, p := range []upgradeReleasePin{r.approved.source, r.approved.operator.Release} {
		a, ok := s.Releases[p.ManifestSHA256]
		if !ok {
			return zero, ErrRecoveryRequired
		}
		for _, path := range []string{a.Manifest, a.Signature, a.Archive} {
			var st unix.Stat_t
			if _, duplicate := stamps[path]; duplicate || rootPath(path, false) != nil || unix.Lstat(path, &st) != nil ||
				st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Size <= 0 || upgradeReviewExpired(ctx) {
				return zero, ErrRecoveryRequired
			}
			stamps[path] = interruptedStamp(st)
		}
	}
	dest, err := upgradeDestination(ctx, opt, e.Installed, r.approved.targetAgent, true)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	journal, err := scanUpgradeJournal(data, nil)
	if err != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	current, err := upgradeDestination(ctx, opt, e.Installed, r.approved.targetAgent, false)
	final, statErr := lockedUpgradeDataStamp(data)
	if err != nil || current != dest || statErr != nil || final != root || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return writerIntentFiles{root, journal, dest, stamps}, nil
}

// Verify the independently supplied record digests before taking any
// locks. The inner review still authenticates the complete signed history.
func (r writerIntentInspection) evidence(path string, next upgradeProposal, forward time.Time) (upgradePlanEvidence, error) {
	a := r.approved
	var journal upgradeJournalPlan
	var e upgradePlanEvidence
	if next.history != nil || next.Clock == nil || len(next.Plan) > maxJSON || len(next.Observation) > 128<<10 || len(next.Review) > maxUpgradeReview ||
		r.expected.digest == "" || r.expected != a.commitment() || forward != a.forward || !time.Now().Before(forward) ||
		hash([]byte(next.Plan)) != a.journal || hash([]byte(next.Observation)) != a.observation || hash([]byte(next.Review)) != a.sealed ||
		!next.canonicalRecords(&journal, &e) || e.Host.DataDir != path || e.Installed.Config.Installer.DataDir != path ||
		journal.Binding.TargetAgentSHA256 != a.targetAgent || e.Installed.Agent.SHA256 != a.sourceAgent {
		return upgradePlanEvidence{}, ErrRecoveryRequired
	}
	return e, nil
}

// compare borrows a separately protected DATA path and release root.
// The observer must notify loss continuously, even between guard calls.
// Only the two owner challenges enclose the issuer and inventory review.
// Once the closing guard has returned there are no external callbacks.
func (r writerIntentInspection) compare(ctx, owner context.Context, path string, opt *os.File, w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, next upgradeProposal, forward time.Time, observe func(context.Context) (upgradeGenesisObservation, error)) (err error) {
	if upgradeReviewExpired(ctx) || upgradeReviewExpired(owner) || r.root == nil || opt == nil ||
		r.pin.occupied == nil || r.pin.occupied.Load() || r.lost == nil || r.check == nil || observe == nil ||
		rootPath(path, true) != nil || rootPath(opt.Name(), true) != nil || rootPath(r.root.Name(), true) != nil {
		return ErrRecoveryRequired
	}
	a := r.approved
	e, err := r.evidence(path, next, forward)
	if err != nil || r.input.protected == nil || r.input.trustDigest(e.Installed.NodeCA.SHA256) != a.trust || !r.input.matchesInstaller(w, s, prior, rows) {
		return ErrRecoveryRequired
	}
	for _, other := range []string{path, opt.Name()} {
		if other == r.root.Name() || strings.HasPrefix(other, r.root.Name()+"/") || strings.HasPrefix(r.root.Name(), other+"/") {
			return ErrRecoveryRequired
		}
	}
	// Freeze the installer's inputs before any caller code. The independent
	// observer retains its own pins and guards throughout the comparison.
	w.Key, s, rows = slices.Clone(w.Key), s.clonePins(), slices.Clone(rows)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	live := func() bool {
		select {
		case <-r.lost:
			return false
		default:
		}
		return !r.pin.occupied.Load() && !upgradeReviewExpired(ctx) && !upgradeReviewExpired(owner) && time.Now().Before(forward)
	}
	if !live() {
		return ErrRecoveryRequired
	}
	fd, openErr := openOwnerFile(r.root, upgradeOwnerLockName, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY)
	if openErr != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if unix.Close(fd) != nil || !live() {
			err = ErrRecoveryRequired
		}
	}()
	file, ok := ownerFileStamp(fd, 0)
	var fs unix.Statfs_t
	if !ok || file != r.pin.file || unix.Fstatfs(fd, &fs) != nil || uint32(fs.Type) == unix.TMPFS_MAGIC ||
		uint32(fs.Type) == unix.RAMFS_MAGIC || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return ErrRecoveryRequired
	}
	intact := func() bool {
		return live() && ownerSlotIntact(r.root, fd, r.pin.dir, r.pin.file, ownerAttempt{stamp: r.pin.empty}) && live()
	}
	if !intact() {
		return ErrRecoveryRequired
	}
	data, lockErr := lockData(path)
	if lockErr != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		held := intact()
		if data.Close() != nil || !held || !intact() {
			err = ErrRecoveryRequired
		}
	}()
	before, err := r.files(ctx, data, opt, s, e)
	if err != nil || !intact() || before.root.Dev == r.pin.dir.Dev && before.root.Ino == r.pin.dir.Ino {
		return ErrRecoveryRequired
	}
	// Pin the observer separately. Changes to the borrowed public trust
	// material invalidate the sample even though we verify a private copy.
	borrowed := r.input
	r.input = borrowed.cloneTrust()
	trusted := func() bool {
		return intact() && borrowed.trustDigest(e.Installed.NodeCA.SHA256) == a.trust && intact()
	}
	r.input.protected = func(step context.Context) error {
		if !trusted() || r.check(step) != nil || !trusted() || borrowed.protected(step) != nil || !trusted() {
			return ErrRecoveryRequired
		}
		return nil
	}
	probe := func(step context.Context) (upgradeGenesisObservation, error) {
		if r.input.protected(step) != nil {
			return upgradeGenesisObservation{}, ErrRecoveryRequired
		}
		o, err := observe(step)
		if err != nil || r.input.protected(step) != nil {
			return upgradeGenesisObservation{}, ErrRecoveryRequired
		}
		return o, nil
	}
	// Use live samples, never a caller-selected historical instant.
	next.Clock = func() time.Time { return time.Now().UTC() }
	var facts lockedProposalFacts
	inspect := func(step context.Context) error {
		return w.reviewLockedProposal(step, data, opt, s, prior, rows, next, a.journal, &a.operator, probe, nil, &facts)
	}
	if r.witness.check(ctx, owner, r.lost, r.expected, a, r.input, inspect) != nil || !intact() {
		return ErrRecoveryRequired
	}
	verified := writerIntentReview{input: r.input, pins: facts.pins, head: facts.head, signature: facts.signature, proposal: next, forward: forward}
	if !trusted() || !r.input.matchesInstaller(w, s, prior, rows) || !r.expected.matches(owner, r.lost, time.Now().UTC(), a, verified) {
		return ErrRecoveryRequired
	}
	after, err := r.files(ctx, data, opt, s, e)
	if err != nil || !reflect.DeepEqual(before, after) || !intact() {
		return ErrRecoveryRequired
	}
	return nil
}
