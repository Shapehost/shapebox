package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"io"
	"os"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
)

const writerWireFile = "/tmp/shapebox-test-journal-decision.json"

// The isolated supervisor provisions only public comparison material.
// Nothing about the custodian connection, signing keys or grant source
// can be selected by the child or supplied over either socket.
type writerWirePublic struct {
	Occupied, Archive     upgradeJournalStamp
	Client, Custodian     [32]byte
	Reader, ReadCustodian [32]byte
	Signature             [64]byte
}

func writerWireStamp(path string) upgradeJournalStamp {
	var st unix.Stat_t
	if rootPath(path, false) != nil || unix.Lstat(path, &st) != nil ||
		st.Mode != unix.S_IFREG|0400 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 || st.Size <= 0 {
		return upgradeJournalStamp{}
	}
	return interruptedStamp(st)
}

func writerWireDecision(t *testing.T, ctx context.Context, v *writerIntentTransport) writerJournalPermit {
	t.Helper()
	stamp := writerWireStamp(writerWireFile)
	if stamp.Ino == 0 || stamp.Size > 4096 {
		t.Fatal("invalid journal decision file")
	}
	f, err := readRegular(writerWireFile, 4096)
	journalOK(t, err)
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	var st unix.Stat_t
	var record writerWirePublic
	statErr := unix.Fstat(int(f.Fd()), &st)
	if f.Close() != nil || err != nil || int64(len(raw)) != stamp.Size || statErr != nil || interruptedStamp(st) != stamp ||
		writerWireStamp(writerWireFile) != stamp || !canonicalUpgradeRecord(string(raw), &record) {
		t.Fatal("changed journal decision file")
	}
	p := writerJournalPermit{writerJournalPins{record.Occupied, record.Archive, record.Client, record.Custodian, record.Reader, record.ReadCustodian}, record.Signature}
	if len(p.ticket(ctx, *v)) == 0 {
		t.Fatal("unapproved journal scope")
	}
	protected := v.review.input.protected
	v.review.input.protected = func(step context.Context) error {
		if protected(step) != nil || writerWireStamp(writerWireFile) != stamp {
			return ErrRecoveryRequired
		}
		return nil
	}
	return p
}

// Only the new fixture can transition from an empty journal to the
// bounded writer. Its child and supervisor independently guard the exact
// evolving prefix. Never relax the existing comparison-only fixture.
func writerWireProtection(t *testing.T, ctx context.Context, v *writerIntentTransport) func() error {
	t.Helper()
	in, s := v.review.input, v.scope
	var plan upgradeJournalPlan
	var proof upgradeHistoricalProof
	if !writerJournalSandbox(s) || !v.review.proposal.canonicalRecords(&plan, &proof.upgradePlanEvidence) ||
		in.protected == nil || in.protected(ctx) != nil || !in.roots.intact() || !in.state.intact(proof) {
		t.Fatal("invalid initial writer sandbox")
	}
	paths := []string{writerFixtureFile, "/tmp/" + bridgePublicFile}
	for _, a := range in.catalog.Releases {
		paths = append(paths, a.Manifest, a.Signature, a.Archive)
	}
	stamps := make(map[string]upgradeJournalStamp)
	for _, path := range paths {
		stamp := writerWireStamp(path)
		if stamp.Ino == 0 || stamps[path].Ino != 0 {
			t.Fatal("unprotected test input")
		}
		stamps[path] = stamp
	}
	var originals upgradeFormScan
	_, err := scanUpgradeOriginals(ctx, in.roots.units, in.roots.config, proof, in.catalog.Initial, &originals)
	journalOK(t, err)
	dest, err := upgradeDestination(ctx, in.roots.opt, proof.Installed, plan.Binding.TargetAgentSHA256, true)
	journalOK(t, err)
	if dest.installed[1] != v.source.process.executable {
		t.Fatal("different original agent")
	}
	var armed, failed atomic.Bool
	check := func(step context.Context) error {
		bad := func() error {
			failed.Store(true)
			return ErrRecoveryRequired
		}
		if failed.Load() || upgradeReviewExpired(step) || !writerJournalSandbox(s) ||
			!in.roots.intact() || !in.state.intact(proof) || !armed.Load() && in.protected(step) != nil {
			return bad()
		}
		for path, stamp := range stamps {
			if writerWireStamp(path) != stamp {
				return bad()
			}
		}
		var now upgradeFormScan
		_, err := scanUpgradeOriginals(step, in.roots.units, in.roots.config, proof, in.catalog.Initial, &now)
		if err != nil || !reflect.DeepEqual(now, originals) {
			return bad()
		}
		cur, err := upgradeDestination(step, in.roots.opt, proof.Installed, plan.Binding.TargetAgentSHA256, true)
		if err != nil || cur != dest || failed.Load() || upgradeReviewExpired(step) {
			return bad()
		}
		return nil
	}
	v.review.input.protected = check
	return func() error {
		if check(ctx) != nil || !armed.CompareAndSwap(false, true) {
			return ErrRecoveryRequired
		}
		return nil
	}
}

func checkWriterWire(t *testing.T, boot, mode string) {
	t.Helper()
	binary, err := os.Open("/proc/self/exe")
	journalOK(t, err)
	defer binary.Close()
	image, err := upgradeLauncherStamp(binary)
	journalOK(t, err)
	c, next, a, _ := writerCatalogBoot(t, true, boot)
	path := c.j.data.Name()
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
	first := writerIntentPermit{approval: a, slot: intentSlotDigest(pin.dir, pin.file, pin.empty), key: [32]byte(key)}
	first.signature = [64]byte(ed25519.Sign(signer, first.message()))
	public := writerProcessPins{Mode: writerWireCommand, Review: next.Review, Expected: a.commitment().digest,
		Source: a.source, Operator: a.operator, Key: first.key, Signature: first.signature, Dir: pin.dir, Lock: pin.file, Empty: pin.empty}
	journalOK(t, exclusive(writerFixtureFile, upgradeJSON(t, public), 0400))
	trackBridgePath(t, writerFixtureFile)
	lost := make(chan struct{})
	v := writerTestInput(t, step, owner, lost, boot, false)
	v.pin = pin
	// Only the supervisor can challenge the signed fixture responders.
	v.review.input.witness, v.review.input.catalog.Fetch = c.w, c.s.Fetch
	arm := writerWireProtection(t, step, &v)
	in := v.review.input
	inspect := writerIntentInspection{root: root, pin: pin, lost: lost, check: in.protected,
		expected: a.commitment(), approved: a, input: in}
	inspect.witness = writerIntentWitness{key: key, fetch: func(ctx context.Context, challenge writerIntentChallenge) (writerIntentCommitment, []byte, error) {
		return inspect.expected, ed25519.Sign(signer, challenge.message(inspect.expected)), ctx.Err()
	}}
	probe := func(ctx context.Context) (upgradeGenesisObservation, error) {
		e := c.f.e
		o := upgradeGenesisObservation{NodeID: c.s.NodeID, RuntimeTrustSHA256: hash(e.RuntimeTrust), CertificateExpires: e.CertificateExpires, Host: e.Host,
			Helper: hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: e.Generation, SHA256: e.Generation.SHA256()}}
		o.Host.ObservedAt = time.Now().UTC()
		return o, ctx.Err()
	}
	request := writerIntentRequest{path, in.roots.opt, c.w, in.catalog, c.prior, c.rows, next, a.forward, probe}
	r, err := inspect.reserve(step, owner, request, first.signature[:])
	journalOK(t, err)
	defer func() {
		if r.life.lease.held != nil {
			journalOK(t, r.Close())
		}
	}()
	if r.life.scope != v.scope || !r.holds(r.life.forward, v) {
		t.Fatal("missing occupied journal slot")
	}
	prepared, dir, channels := prepareTestJournal(step, t, r, v)
	if prepared == nil || dir == nil {
		t.Fatal("missing journal custody context")
	}
	until, ok := prepared.Deadline()
	if !ok || !until.Equal(a.forward) || upgradeReviewExpired(prepared) {
		t.Fatal("invalid journal custody inputs")
	}
	record := string(v.scope.ownerRecord(a.trust, pin.dir, pin.file, pin.empty))
	occupied, ok := readOwnerAttempt(root, record)
	archive, valid := ownerDirectoryStamp(dir)
	if !ok || !valid {
		t.Fatal("unavailable owner pins")
	}
	channels, pins, ok := channels.prepare(in.enrolled, occupied, archive)
	if !ok {
		t.Fatal("invalid journal channels")
	}
	msg := pins.message(prepared, v)
	if len(msg) == 0 {
		t.Fatal("missing independent journal decision")
	}
	decision := writerWirePublic{occupied, archive, pins.client, pins.custodian, pins.reader, pins.readCustodian, [64]byte(ed25519.Sign(signer, msg))}
	clear(signer)
	journalOK(t, exclusive(writerWireFile, upgradeJSON(t, decision), 0400))
	trackBridgePath(t, writerWireFile)
	permit := writerWireDecision(t, prepared, &v)
	if permit.pins != pins || permit.signature != decision.Signature || permit.compare(r, v, dir, channels) != nil ||
		r.life.started || r.life.running {
		t.Fatal("refused independent journal comparison")
	}
	// Release the original DATA lock before starting the only writer.
	data, err := lockData(path)
	journalOK(t, err)
	files, err := inspect.files(prepared, data, in.roots.opt, in.catalog, c.f.e)
	if data.Close() != nil || err != nil || !reflect.DeepEqual(before, files.journal) {
		t.Fatal("changed pre-launch journal")
	}
	// Each rejected claim has a fresh signed reservation. None can start
	// the child, reach retention or leave a retry for the original inputs.
	custody := prepared.Value(testJournalKey{}).(*testJournalCustody)
	retireIdle := func(revoked bool) {
		t.Helper()
		if !testPinSend(custody.publisher.control, []byte{'q'}) || !testPinSend(custody.recovery.control, []byte{'q'}) ||
			!custody.publisher.wait() || !custody.recovery.wait() {
			t.Fatal("custody changed or a process survived refusal")
		}
		err := r.Close()
		final, ok := readOwnerAttempt(root, record)
		if revoked && err != ErrRecoveryRequired || !revoked && err != nil || r.life.lease.held != nil ||
			!ok || final != occupied || !pin.occupied.Load() || upgradeReviewExpired(prepared) {
			t.Fatal("unexpected retirement or changed owner slot after refusal")
		}
	}
	switch mode {
	case "claim_cancel", "claim_loss", "claim_peer", "claim_signature", "claim_probe":
		peer, abort := context.WithCancel(prepared)
		defer abort()
		attempt, candidate, endpoints := v, permit, channels
		if mode == "claim_peer" {
			endpoints.recovery.Peer[0] ^= 1
		}
		if mode == "claim_signature" {
			candidate.signature[0] ^= 1
		}
		if mode == "claim_probe" {
			wrong := v
			wrong.key[0] ^= 1
			if r.exchange(nil, wrong) != ErrRecoveryRequired || !r.life.started || r.life.running {
				t.Fatal("refused probe left a fresh attempt")
			}
		}
		sampled := false
		attempt.sample = func(step context.Context) (restoredFleetSource, error) {
			if sampled || mode != "claim_cancel" && mode != "claim_loss" || upgradeReviewExpired(step) {
				t.Fatal("unverified or repeated claim reached source observation")
			}
			sampled = true
			// Reenter while the first claim is validating its live source.
			// A refused contender cannot clear the running interval.
			copyOf, other := r, v
			other.sample = func(context.Context) (restoredFleetSource, error) {
				t.Fatal("competing attempt reached source observation")
				return restoredFleetSource{}, ErrRecoveryRequired
			}
			if got, err := permit.claim(prepared, copyOf, other, dir, channels); got != nil || err != ErrRecoveryRequired ||
				copyOf.exchange(nil, other) != ErrRecoveryRequired || permit.compare(copyOf, other, dir, channels) != ErrRecoveryRequired ||
				r.life.Close() != ErrRecoveryRequired || !r.life.started || !r.life.running || !r.life.lease.intact() {
				t.Fatal("competing attempt acquired or ended the active claim")
			}
			if mode == "claim_loss" {
				close(lost)
			} else {
				abort()
			}
			return v.source, nil
		}
		if got, err := candidate.claim(peer, r, attempt, dir, endpoints); got != nil || err != ErrRecoveryRequired ||
			sampled != (mode == "claim_cancel" || mode == "claim_loss") || (peer.Err() == context.Canceled) != (mode == "claim_cancel") ||
			!r.life.started || r.life.running || !r.life.waitedAt.IsZero() || custody.used.Load() {
			t.Fatal("claim refusal left a live or unspent attempt")
		}
		if again, err := permit.claim(prepared, r, v, dir, channels); again != nil || err != ErrRecoveryRequired ||
			r.exchange(nil, v) != ErrRecoveryRequired || !r.life.waitedAt.IsZero() ||
			!custody.writer.provisioned(v.scope, root) || !custody.reader.provisioned(v.scope, root) {
			t.Fatal("refusal permitted replay or changed custody")
		}
		data, err := lockData(path)
		journalOK(t, err)
		after, err := inspect.files(prepared, data, in.roots.opt, in.catalog, c.f.e)
		stamp, stable := ownerDirectoryStamp(dir)
		if data.Close() != nil || err != nil || !reflect.DeepEqual(files, after) || !stable || stamp != archive {
			t.Fatal("claim refusal changed the protected files")
		}
		retireIdle(mode == "claim_loss")
		return
	case "write", "cancel":
		// Continue with the one test-only launch below.
	default:
		t.Fatal("unknown journal fixture")
	}
	// Interrupt the supervisor after the child has synced the exact plan
	// and backups, immediately before the parent retains the observation.
	// Use a fresh fixture. The failed exchange cannot be tried again.
	if mode == "cancel" {
		peer, abort := context.WithCancel(prepared)
		defer abort()
		custody.interrupt = abort
		issued, err := launchWriterWire(peer, r, v, permit, channels, dir, binary, image, arm)
		if err != ErrRecoveryRequired || !issued.IsZero() || peer.Err() != context.Canceled ||
			!custody.used.Load() || !r.life.started || r.life.running || r.life.waitedAt.IsZero() {
			t.Fatal("canceled journal exchange did not stop at retention")
		}
		called := false
		again, err := reserveTestJournal(prepared, r, v, permit, func() error { called = true; return nil })
		if err != ErrRecoveryRequired || !again.IsZero() || called {
			t.Fatal("replayed the canceled request for an intent time")
		}
		if _, err := launchWriterWire(prepared, r, v, permit, channels, dir, nil, image, nil); err != ErrRecoveryRequired {
			t.Fatal("replayed a canceled journal exchange")
		}
		data, err := lockData(path)
		journalOK(t, err)
		stopped, err := scanUpgradeRecords(data)
		if data.Close() != nil || err != nil || len(stopped.attempts) != 1 ||
			len(stopped.records[stopped.attempts[0]]) != 1 || stopped.records[stopped.attempts[0]]["plan.json"] != next.Plan ||
			!custody.writer.provisioned(v.scope, root) || !custody.reader.provisioned(v.scope, root) ||
			!custody.unchanged(prepared, v, permit) {
			t.Fatal("canceled exchange left more than the prepared plan and backups")
		}
		retireIdle(false)
		return
	}
	issued, err := launchWriterWire(prepared, r, v, permit, channels, dir, binary, image, arm)
	if err != nil || issued.IsZero() || !r.life.started || r.life.running || r.life.waitedAt.IsZero() ||
		!r.holds(r.life.forward, v) || r.life.intact(r.life.forward) != nil {
		t.Fatal("unverified writer exchange")
	}
	if _, err := launchWriterWire(prepared, r, v, permit, channels, dir, nil, image, nil); err != ErrRecoveryRequired {
		t.Fatal("replayed journal exchange")
	}
	// inspectTestJournal retires the reaped lifetime before re-locking.
	// Its context retains custody state independently of the lifetime.
	other := prepared.Value(testJournalKey{}).(*testJournalCustody).reader
	other.owner = hash([]byte("different occupied owner"))
	if got, err := other.load(prepared); err != ErrRecoveryRequired || got != (reservedUpgradeIntent{}) {
		t.Fatal("accepted the same record under a different owner")
	}
	journalOK(t, inspectTestJournal(prepared, r, v, permit, issued))
	if inspectTestJournal(prepared, r, v, permit, issued) != ErrRecoveryRequired {
		t.Fatal("replayed post-exit journal inspection")
	}
	final, ok := readOwnerAttempt(root, record)
	if !ok || final != occupied || !pin.occupied.Load() || r.life.lease.held != nil || upgradeReviewExpired(prepared) {
		t.Fatal("lost custody of the interrupted fixture")
	}
}
