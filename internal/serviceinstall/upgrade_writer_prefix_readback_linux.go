package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/release"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The independent owner retains the exact prefix it observed. Only send
// nonces, never a proposed digest to sign. This new domain cannot attest
// permission to stage, stop a service, recover a grant or settle a slot.
type writerPrefixReadback struct {
	stage string
	owner [ed25519.PublicKeySize]byte
	fetch func(context.Context, writerPrefixChallenge) ([]byte, error)
}

type writerPrefixChallenge struct{ previous, nonce [32]byte }

func (q writerPrefixChallenge) message(digest string) []byte {
	const domain = "shapebox/upgrade-owner-prefix-readback/v1\x00"
	b := append([]byte(domain), q.previous[:]...)
	return append(append(b, q.nonce[:]...), digest...)
}

// The caller holds the occupied owner slot, then DATA, and has bound
// archive.owner to that slot. It pins a recovery-only custodian and
// cancels ctx irrevocably on exclusion loss. Keep intact local and check
// it again while releasing both locks. Success describes only disk bytes.
func (d writerPrefixReadback) reviewLocked(ctx context.Context, data *os.File, scope upgradeLaunchScope, in installedObservationInput, next upgradeProposal, archive upgradeIntentArchive, intact func() bool) error {
	if upgradeReviewExpired(ctx) || intact == nil || !in.roots.intact() {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	held, err := lockUpgradeServiceRoots(data, in.roots.units, in.roots.config, TeardownUnitDir, configRoot)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer held.close()
	if d.compare(ctx, held, scope, in, next, archive, intact) != nil || !in.roots.intact() || !held.intact() || !intact() || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

// Authenticate the sealed review at creation, then the consumed grant at
// intent. The original forward lifetime may have ended. Never derive a
// new launch scope or substitute a fresh clock for either historical time.
func (d writerPrefixReadback) proposal(ctx context.Context, s upgradeLaunchScope, in installedObservationInput, next upgradeProposal) (time.Time, bool) {
	a := s.intent.approval
	var p upgradeJournalPlan
	var e upgradePlanEvidence
	var doc upgradeReviewProjection
	roles := upgradeCurrentResponder{catalog: in.catalog, issuer: in.witness.Key}
	if (d.stage != "staged" && d.stage != "admission_closed") || d.fetch == nil || d.owner != s.intent.key ||
		!s.intent.covers(s.reviewed, s.observation, s.forward, a.trust) || s.until != s.forward.Add(upgradeCleanupGrace) ||
		len(next.Plan) > maxJSON || len(next.Review) > maxUpgradeReview || next.history != nil || !next.canonicalRecords(&p, &e) ||
		hash([]byte(next.Plan)) != s.reviewed || hash([]byte(next.Observation)) != s.observation ||
		hash([]byte(next.Review)) != a.sealed || decode([]byte(next.Review), &doc) != nil ||
		doc.Digest != a.operator.DocumentSHA256 || doc.Release.SignatureSHA256 != a.signature ||
		doc.CreatedAt.IsZero() || doc.CreatedAt.Location() != time.UTC || !doc.CreatedAt.Before(s.forward) ||
		in.protected == nil || in.stages != nil || in.prior != a.prior || a.prior.Count != 0 || a.head.Count != 1 ||
		len(in.rows) != 1 || len(in.rows[0]) > 16<<20 || hash([]byte(in.rows[0])) != a.head.SHA256 || len(in.catalog.Releases) != 2 ||
		in.catalog.Initial.ManifestSHA256 != a.source.ManifestSHA256 || in.catalog.Initial.Version != a.source.Version ||
		len(in.catalog.modernSources) != 0 || in.catalog.rollbackSource != (legacyNodeSource{}) ||
		in.trustDigest(e.Installed.NodeCA.SHA256) != a.trust || !roles.independent(ctx) || [32]byte(roles.issuer) == d.owner ||
		s.node != in.catalog.NodeID || s.node != e.NodeID || s.data != e.Host.DataIdentity() || s.boot != s.data.BootID ||
		s.installation != e.Installed.Digest || s.generation != e.Generation.SHA256() || s.dataDir != e.Host.DataDir ||
		e.Installed.Agent.SHA256 != a.sourceAgent || p.Binding.TargetAgentSHA256 != a.targetAgent ||
		s.forward.After(p.Authorization.Payload.ExpiresAt) || e.CertificateExpires.Before(s.forward.Add(30*time.Minute)) {
		return time.Time{}, false
	}
	roles.issuer = d.owner[:]
	source, ok := in.catalog.Releases[a.source.ManifestSHA256]
	var units [3]string
	copy(units[:], installationUnits(e.Installed))
	observer := stageObserver{reviewed: s.reviewed, evidence: e}
	if !ok || !roles.independent(ctx) || release.KeyID(source.Key) != a.source.PublisherID ||
		units != s.units || !observer.acceptsProposal(next.Plan, s.node, doc.CreatedAt) {
		return time.Time{}, false
	}
	grant, err := json.Marshal(p.Authorization)
	if err != nil {
		return time.Time{}, false
	}
	rebuilt, err := in.witness.buildUpgradeProjection(ctx, in.catalog, a.operator.Release, string(grant), next.Observation, a.operator.Acknowledgements, nil, doc.CreatedAt)
	return doc.CreatedAt, err == nil && rebuilt.Plan == next.Plan && rebuilt.Review == next.Review
}

type writerPrefixSnapshot struct {
	journal  *upgradeJournalSnapshot
	forms    upgradeFormScan
	releases interruptedReleaseStamps
	archive  upgradeJournalStamp
	intent   upgradeJournalStamp
}

func (d writerPrefixReadback) snapshot(ctx context.Context, data *os.File, roots observationRoots, scope upgradeLaunchScope, archive *os.File, verify bool) (writerPrefixSnapshot, error) {
	var zero writerPrefixSnapshot
	j, err := scanUpgradeJournal(data, nil)
	dir := "0001-" + scope.reviewed
	if err != nil || len(j.attempts) != 1 || j.attempts[0] != dir || j.stamps[data.Name()+"/"+terminalStageName].Ino == 0 {
		return zero, ErrRecoveryRequired
	}
	records := j.records[dir]
	if records[d.stage+".json"] == "" || records["intent.json"] == "" || records["staged.json"] == "" ||
		!(d.stage == "staged" && len(records) == 3 || d.stage == "admission_closed" && len(records) == 4) {
		return zero, ErrRecoveryRequired
	}
	parent, err := j.open(data, upgradeBackupRootName, true)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	names, err := journalNames(parent, 1)
	if parent.Close() != nil || err != nil || len(names) != 1 || names[0] != scope.reviewed {
		return zero, ErrRecoveryRequired
	}
	files, err := roots.openForms(data, scope.reviewed, scope.units[2] != "")
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	forms, err := files.scan(ctx)
	if files.backups.Close() != nil || err != nil {
		return zero, ErrRecoveryRequired
	}
	releases, err := roots.scanRelease(ctx, scope.intent.approval.sourceAgent, scope.reviewed, j, verify)
	pin, ok := ownerDirectoryStamp(archive)
	if err != nil || !releases.targetPresent || !ok || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	file, err := privateEntryNamed(archive, scope.reviewed+".intent", false, reservedIntentLimit)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	intent := upgradeJournalStamp{file.dev, file.ino, file.changed, file.size}
	return writerPrefixSnapshot{j, forms, releases, pin, intent}, nil
}

// Journal stage records link to the exact reviewed plan. Both executable
// digests are authenticated by the signed pair. Independently compare every
// service file to its derived original, in addition to binding these stamps.
func (v writerPrefixSnapshot) digest(stage, slot, admission, historical string, data upgradeJournalStamp) string {
	j, f, r := v.journal, v.forms, v.releases
	if j == nil || len(j.attempts) != 1 || !r.targetPresent || !validHash(slot) || !validHash(admission) {
		return ""
	}
	last := j.records[j.attempts[0]][stage+".json"]
	if last == "" || stage != "staged" && stage != "admission_closed" {
		return ""
	}
	raw, err := json.Marshal([]any{stage, slot, admission, hash([]byte(historical)), hash([]byte(last)),
		data, v.archive, v.intent, j.stamps, f.dirs, f.stamps, r.parents, r.installed, r.target})
	if err != nil {
		return ""
	}
	return hash(raw)
}

func (d writerPrefixReadback) compare(ctx context.Context, held *upgradeServiceRoots, scope upgradeLaunchScope, in installedObservationInput, next upgradeProposal, archive upgradeIntentArchive, intact func() bool) error {
	end, ok := supervisorDeadline(ctx, scope.reviewed, scope.boot)
	if !ok || time.Until(end) > 30*time.Second || held == nil || held.data == nil || held.data.Name() != scope.dataDir ||
		held.stamp.Dev != scope.data.DataDevice || held.stamp.Ino != scope.data.DataInode ||
		in.roots.opt == nil || in.roots.units != held.units.pin || in.roots.config != held.config.pin ||
		len(archive.owner) != 64 || !archive.valid() || archive.pin.Node != scope.node || archive.pin.Plan != scope.reviewed ||
		!validHash(archive.owner) || archive.owner == hash(nil) || intact == nil || !held.intact() {
		return ErrRecoveryRequired
	}
	created, ok := d.proposal(ctx, scope, in, next)
	if !ok {
		return ErrRecoveryRequired
	}
	in = in.cloneTrust()
	heldNow := func() bool {
		return !upgradeReviewExpired(ctx) && held.intact() && rollbackRootMatches(in.roots.opt, in.roots.opt.Name()) &&
			intact() && !upgradeReviewExpired(ctx)
	}
	protected := func() bool { return heldNow() && in.protected(ctx) == nil && heldNow() }
	if !protected() {
		return ErrRecoveryRequired
	}
	open := archive.pin.Open
	archive.pin.Open = func(step context.Context) (*upgradegrant.CustodyStream, error) {
		if !protected() || upgradeReviewExpired(step) {
			return nil, ErrRecoveryRequired
		}
		return open(step)
	}
	first, err := d.snapshot(ctx, held.data, in.roots, scope, archive.dir, false)
	if err != nil || !heldNow() || first.journal.records[first.journal.attempts[0]]["plan.json"] != next.Plan {
		return ErrRecoveryRequired
	}
	approval := scope.intent.approval
	admission := hash(scope.admissionTicket(approval.trust))
	reservation, err := archive.reservation(ctx, held.data, next.Observation, admission)
	var proof upgradeHistoricalProof
	if err != nil || reservation.confirm == nil || !heldNow() || decode([]byte(reservation.historical), &proof) != nil ||
		proof.IntentTime.Before(created) || !proof.IntentTime.Before(scope.forward) {
		return ErrRecoveryRequired
	}
	digest := first.digest(d.stage, archive.owner, admission, reservation.historical, held.stamp)
	var previous [32]byte
	challenge := func() bool {
		q := writerPrefixChallenge{previous: previous}
		rand.Read(q.nonce[:])
		if q.nonce == ([32]byte{}) || q.nonce == previous || !protected() {
			return false
		}
		sig, err := d.fetch(ctx, q)
		if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(d.owner[:], q.message(digest), sig) || !protected() {
			return false
		}
		previous = q.nonce
		return true
	}
	j := first.journal
	dir := j.attempts[0]
	records := j.records[dir]
	if digest == "" || !challenge() {
		return ErrRecoveryRequired
	}
	// The full scan rejected pending and ack markers and any extra record.
	tail := upgradeInterruptedTail{NodeID: scope.node, Reviewed: scope.reviewed, Directory: dir, Records: records,
		Proof: proof, Exhaustive: true, Reopen: upgradeMarkerAbsent, Pending: upgradeMarkerAbsent}
	scan := func(s upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		before := interruptedJournal{upgradeJournalSnapshot: j}
		h, err := before.settledPrefix(s, proof.HeadReceiptSHA256, verify)
		if err != nil || len(h.Attempts) != 0 {
			return nil, ErrRecoveryRequired
		}
		disposition, err := classifyUpgradeInterruption(h, tail)
		if err != nil || disposition != upgradeInspectAdmission {
			return nil, ErrRecoveryRequired
		}
		return consumedUpgradeAuthorizations(h, s.HeadSHA256)
	}
	pins, head, err := in.witness.verifyIntentHistory(ctx, in.catalog, scan, in.prior, in.rows, next.Plan, scope.reviewed, proof)
	if err != nil || head != approval.head || pins.sourceWithoutCompat || !pins.sourceHelperStartWritesState ||
		pins.manifestSHA256 != approval.source.ManifestSHA256 || !protected() {
		return ErrRecoveryRequired
	}
	if _, err := compareUpgradeFileRecords(proof, records, in.catalog.Initial, first.forms.files[0], first.forms.files[1], false); err != nil {
		return ErrRecoveryRequired
	}
	// Hash both executables under the same pins. Recheck every named file
	// after the closing owner response and the final two custody reads.
	same := func(verify bool) bool {
		current, err := d.snapshot(ctx, held.data, in.roots, scope, archive.dir, verify)
		return err == nil && reflect.DeepEqual(current, first) && heldNow()
	}
	if !same(true) || !challenge() || reservation.confirm(ctx) != nil || !heldNow() || !same(false) {
		return ErrRecoveryRequired
	}
	return nil
}
