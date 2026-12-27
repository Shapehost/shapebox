//go:build integration

package nodeteardown

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
	"golang.org/x/sys/unix"
)

type jointFreshReview struct {
	env           Environment
	in            Input
	before        Plan
	request       hostruntime.RecoveryInventoryRequest
	authority     inventoryAuthority
	refresh       pairedInventoryRevalidation
	signed        inventoryExport
	original      teardownproof.Installation
	client        teardownproof.QualifiedClient
	acceptance    hostruntime.QualificationProvenanceAcceptance
	dir           string
	oldPin        [32]byte
	oldPlan       teardownproof.PairedPlan
	locked        func()
	unlocked      func()
	lockCount     func() int
	send, receive func(any)
	replies       *os.File
	output        *os.File
	transport     jointtest.ServiceTransport
}

// Keep the actual service-written inode installed from the first blocked
// build through the final rebuild. The previous review stays on disk.
func (r jointFreshReview) compare(t *testing.T, ctx context.Context) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	host := r.before.Host
	lock, err := r.env.Lock(host.DataDir)
	must(err)
	release := func() {
		t.Helper()
		if lock != nil {
			held := lock
			lock = nil
			must(held.Close())
		}
	}
	defer release()
	creation := r.env
	creation.heldData = lock.(*os.File)
	creation.Lock = nil
	r.locked()
	identity := host.DataDir + "/service-agent/identity.json"
	saved := pinJointState(t, jointServiceState(t, host.DataDir))
	defer saved.close()
	prior, err := pairedRecordCandidate(readPairedRecord(t, r.dir), r.oldPin)
	must(err)
	// Reconstruct each expected plan independently from its predecessor.
	// Copy only the slice and identity we change, keeping both originals intact.
	withSavedFile := func(plan Plan) Plan {
		t.Helper()
		plan.Objects = slices.Clone(plan.Objects)
		for i, obj := range plan.Objects {
			if obj.Path != identity || obj.Identity == nil {
				continue
			}
			id := *obj.Identity
			if id.Device != uint64(saved.file.st.Dev) || id.Inode == saved.file.st.Ino {
				t.Fatal("expected a separate saved file on the same device")
			}
			id.Inode = saved.file.st.Ino
			plan.Objects[i].Identity = &id
			plan.Digest = plan.digest()
			return plan
		}
		t.Fatal("missing service identity in original plan")
		return Plan{}
	}
	expectedBlocked, expectedCandidate := withSavedFile(r.before), withSavedFile(prior)
	restore := exchangeJointQualified(t, identity, r.client, r.acceptance)
	defer func() {
		// An early failure during publication still owns the original lock.
		// After handoff, reacquire it before swapping the fixture files back.
		if lock == nil {
			cleanup, err := r.env.Lock(host.DataDir)
			must(err)
			lock = cleanup
		}
		r.locked()
		restore()
	}()

	installed := pinJointState(t, host.DataDir+"/service-agent")
	defer installed.close()
	installed.named(t, saved)
	var want teardownproof.PairedPlan
	reads, checks, walks, answers, exchanges := 0, 0, 0, 0, 0
	review, sendPlan, err := newPairedExchange(r.refresh.expected, r.refresh.key, func(context.Context) (inventoryQualification, error) {
		r.locked()
		reads++
		return r.authority.Qualification, nil
	}, func(step context.Context, raw []byte) ([]byte, error) {
		r.locked()
		if step.Err() != nil {
			t.Fatal("expired service exchange")
		}
		// Select the expected domain before the listener sees the request.
		exchanges++
		local := teardownproof.PairedChallenge{Expected: r.refresh.expected}
		switch exchanges {
		case 1, 2, 3, 4, 5, 6, 8, 9, 10:
		case 7, 11:
			local.Plan, local.Client = want, r.client
			local.Purpose = teardownproof.QualifiedReview
			if exchanges == 11 {
				local.Purpose = teardownproof.QualifiedPreApply
			}
		default:
			t.Fatal("extra service exchange")
		}
		return r.pairedTLS(t, step, installed, local, raw), nil
	})
	must(err)
	sendHistory := review.pairedRefresh.fetch
	review.pairedRefresh.fetch = func(step context.Context, nonce [32]byte) (teardownproof.PairedRevalidation, []byte, error) {
		walks++
		if walks > 9 || step.Err() != nil {
			t.Fatal("unexpected service identity refresh")
		}
		return sendHistory(step, nonce)
	}
	var record retainedPairedRecord
	fetch := func(step context.Context, purpose teardownproof.QualifiedPurpose, nonce [32]byte, binding teardownproof.PairedPlan, client teardownproof.QualifiedClient) (teardownproof.PairedRevalidation, []byte, error) {
		answers++
		if step.Err() != nil || binding != want || client != r.client || answers > 2 || reads != 3+3*answers || walks != reads {
			t.Fatal("unexpected fresh plan challenge")
		}
		return sendPlan(step, purpose, nonce, binding, client)
	}
	// Reusing DATA and the install plan does not transfer a prior review.
	// Change only one independently supplied journal digest at a time.
	otherIntent, otherCompletion := r.original, r.original
	otherIntent.Intent = sum([]byte("another installation intent"))
	otherCompletion.Complete = sum([]byte("another installation completion"))
	if otherIntent == r.original || otherCompletion == r.original {
		t.Fatal("expected distinct installation journal pins")
	}
	blocked, err := buildWithLockedReview(ctx, creation, r.in, func(p *planner, h Host, rebuild func() bool) error {
		r.locked()
		if h != host || p.blockedDigest == r.before.Digest || !slices.Equal(p.unattributed, r.before.Unattributed) {
			t.Fatal("unexpected service identity baseline")
		}
		pins := pairedJournalPins{
			original: r.original, qualification: r.authority.Qualification,
			receipt: r.acceptance.ReceiptSHA256, decision: dvJSON(t, r.in.Decision),
		}
		for _, field := range []string{"DATA identity", "intent", "completion", "receipt", "decision"} {
			wrong := pins
			switch field {
			case "DATA identity":
				wrong.original.DataIdentity[0] ^= 1
			case "intent":
				wrong.original = otherIntent
			case "completion":
				wrong.original = otherCompletion
			case "decision":
				wrong.decision = append([]byte(" "), pins.decision...)
			case "receipt":
				wrong.receipt = sum([]byte("another qualification receipt"))
			}
			got, e := p.reviewPairedJournalLocked(r.signed, review, wrong, h, func() bool { checks++; return false })
			if e != errInventoryPreview || !reflect.DeepEqual(got, pairedInventoryReview{}) || reads != 0 || walks != 0 || answers != 0 || checks != 0 {
				t.Fatal("wrong journal pin exposed evidence or reached authority or rebuild", field, e, reads, walks, answers, checks)
			}
			r.locked()
		}
		t.Log("initial DATA identity receipt and decision substitutions refused before authority")
		result, e := p.reviewPairedJournalLocked(r.signed, review, pins, h, func() bool { r.locked(); checks++; return rebuild() })
		must(e)
		if p.pairedOutput.acceptance != r.acceptance || reads != 3 || walks != 3 || checks != 1 {
			t.Fatal("incomplete service identity walks", reads, walks, checks)
		}
		independent := creation
		independent.Inventory = ProductionEnvironment().Inventory
		independent.InventoryRequest = &r.request
		independent.InventoryRequestSHA256 = sum(dvJSON(t, r.request))
		candidate, e := Build(ctx, independent, r.in)
		must(e)
		if !reflect.DeepEqual(candidate, expectedCandidate) {
			t.Fatal("candidate changed beyond the service identity inode")
		}
		evidence, e := result.planEvidence(candidate, r.original)
		must(e)
		want = r.oldPlan
		want.Plan = evidence.binding.Plan
		if want != evidence.binding || want == r.oldPlan {
			t.Fatal("expected only the reviewed plan digest to change")
		}
		raw, e := encodePairedRecord(candidate, evidence)
		must(e)
		pin := sha256.Sum256(raw)
		if pin == r.oldPin {
			t.Fatal("service identity reused original review")
		}
		path := r.dir + "/record/qualified"
		must(WritePlanFile(path, raw, ForbiddenOutputRoots(h.DataDir)))
		confirm := func(record string, digest [32]byte, installation teardownproof.Installation) error {
			return p.confirmQualifiedPairedPlan(ctx, h, r.dir+"/install.json", record, digest, installation, *review.pairedRefresh, result.pairedObservation, fetch)
		}
		if confirm(r.dir+"/record/review", r.oldPin, r.original) != errInventoryPreview || confirm(path, r.oldPin, r.original) != errInventoryPreview || answers != 0 || checks != 1 {
			t.Fatal("stale review reached fresh plan challenge")
		}
		// Keep the signed review, node and plan unchanged. A reinstall with
		// a different DATA directory requires its own independent review.
		reinstalled := r.original
		reinstalled.DataIdentity[0] ^= 1
		if confirm(path, pin, reinstalled) != errInventoryPreview || answers != 0 || checks != 1 {
			t.Fatal("another installation reached fresh plan challenge")
		}
		t.Log("different DATA identity refused before fresh plan challenge")
		commitment, e := evidence.authority.PlanCommitment(want)
		must(e)
		r.locked()
		r.send(jointtest.FreshReview{Record: pin, Commitment: commitment, Plan: want})
		record = retainedPairedRecord{original: r.original, installPath: r.dir + "/install.json", recordPath: path, pin: pin,
			qualification: r.authority.Qualification, receipt: r.acceptance.ReceiptSHA256, decision: dvJSON(t, r.in.Decision)}
		return nil
	})
	must(err)
	r.locked()
	release()
	r.unlocked()

	// A competing installer acquired DATA after publication. Use a
	// separate open file description so the planner cannot share its lock.
	func() {
		competitor, err := os.Open(r.request.Root.AllowedParent.Path)
		must(err)
		defer func() { must(competitor.Close()) }()
		must(unix.Flock(int(competitor.Fd()), unix.LOCK_EX|unix.LOCK_NB))
		r.locked()
		before := r.lockCount()
		err = reviewRetainedPairedRecord(ctx, r.env, r.in, record, r.signed, review, fetch)
		r.locked()
		if err != errInventoryPreview || r.lockCount() != before+1 || reads != 3 || walks != 3 || answers != 0 || ctx.Err() != nil {
			t.Fatal("busy DATA reached authority or bypassed lock", err, reads, walks, answers)
		}
	}()
	r.unlocked()
	t.Log("retained review refused busy DATA before authority and preserved the competing lock")

	// Each attempt must acquire DATA through the ordinary planner and
	// discard the lock on both successful comparison and refusal.
	reopen := func(candidate retainedPairedRecord, authority inventoryReview, wantLocks int) error {
		t.Helper()
		before := r.lockCount()
		err := reviewRetainedPairedRecord(ctx, r.env, r.in, candidate, r.signed, authority, fetch)
		r.unlocked()
		if got := r.lockCount() - before; got != wantLocks {
			t.Fatalf("retained review requested %d DATA locks, want %d", got, wantLocks)
		}
		return err
	}
	wrong := record
	wrong.original.DataIdentity[0] ^= 1
	if err := reopen(wrong, review, 1); err != errInventoryPreview || reads != 3 || walks != 3 || answers != 0 {
		t.Fatal("another installation reached authority", err)
	}
	t.Log("another installation refused before authority")
	for field, original := range map[string]teardownproof.Installation{"intent": otherIntent, "completion": otherCompletion} {
		wrong = record
		wrong.original = original
		if err := reopen(wrong, review, 1); err != errInventoryPreview || reads != 3 || walks != 3 || answers != 0 || checks != 1 || ctx.Err() != nil {
			t.Fatal("changed installation journal reached authority or rebuild", field, err, reads, walks, answers, checks)
		}
	}
	t.Log("same DATA with changed installation intent or completion refused before authority")
	// The inputs are independently supplied and syntactically valid. A
	// mismatch with local evidence must stop before any remote observation.
	pub, _, err := ed25519.GenerateKey(nil)
	must(err)
	for _, field := range []string{"challenge", "execution key"} {
		wrong = record
		if field == "challenge" {
			wrong.qualification.QualificationChallengeID = sum([]byte("other challenge"))[:32]
		} else {
			wrong.qualification.ExecutionPublicKey = base64.RawURLEncoding.EncodeToString(pub)
		}
		if !wrong.qualification.valid() || wrong.qualification == record.qualification {
			t.Fatal("invalid substitution fixture", field)
		}
		if err := reopen(wrong, review, 1); err != errInventoryPreview || reads != 3 || walks != 3 || answers != 0 {
			t.Fatal("wrong qualification reached authority", field, err, reads, walks, answers)
		}
	}
	t.Log("reopened challenge and execution key substitutions refused before authority")
	wrong = record
	wrong.receipt = sum([]byte("another qualification receipt"))
	if err := reopen(wrong, review, 1); err != errInventoryPreview || reads != 3 || walks != 3 || answers != 0 {
		t.Fatal("wrong receipt reached authority", err)
	}
	wrong = record
	wrong.decision = append([]byte(" "), record.decision...)
	if err := reopen(wrong, review, 0); err != errInventoryPreview || reads != 3 || walks != 3 || answers != 0 {
		t.Fatal("changed decision bytes reached authority", err)
	}
	t.Log("wrong receipt and changed decision bytes refused before authority")
	must(reopen(record, review, 1))
	if sha256.Sum256(readPairedRecord(t, r.dir)) != r.oldPin || !reflect.DeepEqual(blocked, expectedBlocked) || blocked.Applicable || checks != 1 || reads != 6 || walks != 6 || answers != 1 || ctx.Err() != nil {
		t.Fatal("missing final service identity review", checks, answers)
	}
	// A successful verification under a previous lock must never let a
	// later comparison fall back to the last available authority.
	unavailable := review
	attempts := 0
	unavailable.pairedQualification = func(context.Context) (inventoryQualification, error) {
		r.locked()
		attempts++
		return r.authority.Qualification, context.DeadlineExceeded
	}
	if err := reopen(record, unavailable, 1); err != errInventoryPreview || attempts != 1 || walks != 6 || answers != 1 || ctx.Err() != nil {
		t.Fatal("retained review reused authority", err, attempts, walks, answers)
	}
	t.Log("retained review refused after authority outage")

	// Never acquire and release a lock internally for a pre-apply check.
	// Keep the caller's lock through this final read-only comparison.
	planned, err := Encode(expectedCandidate)
	must(err)
	request := ApplyInput{Input: r.in, PlanBytes: planned, PlanSHA256: FileSHA256(planned), Confirm: host.Hostname}
	before := r.lockCount()
	if checkRetainedPairedBeforeApply(ctx, r.env, request, record, r.signed, review, fetch) != errInventoryPreview ||
		r.lockCount() != before || reads != 6 || walks != 6 || answers != 1 {
		t.Fatal("pre-apply comparison accepted without a caller-held lock")
	}
	// A descriptor alone is not an exclusive lock. Neither rejection
	// may observe the filesystem or borrow a lock from another owner.
	probe, err := os.Open(r.request.Root.AllowedParent.Path)
	must(err)
	defer probe.Close()
	unheld := r.env
	unheld.Lock, unheld.heldData = nil, probe
	unheld.FilesystemUUID = func(int) (string, error) {
		t.Fatal("observed filesystem without exclusive DATA")
		return "", errInventoryPreview
	}
	for _, shared := range []bool{false, true} {
		if shared {
			must(unix.Flock(int(probe.Fd()), unix.LOCK_SH|unix.LOCK_NB))
		}
		if checkRetainedPairedBeforeApply(ctx, unheld, request, record, r.signed, review, fetch) != errInventoryPreview ||
			r.lockCount() != before || reads != 6 || walks != 6 || answers != 1 {
			t.Fatal("accepted unheld or shared DATA", shared)
		}
	}
	must(unix.Flock(int(probe.Fd()), unix.LOCK_UN))
	lock, err = r.env.Lock(host.DataDir)
	must(err)
	final := r.env
	final.Lock = nil
	final.heldData = lock.(*os.File)
	r.locked()
	other, err := Encode(prior)
	must(err)
	for _, field := range []string{"rehashed prior plan", "plan hash", "confirmation", "check", "resume"} {
		bad := request
		switch field {
		case "rehashed prior plan":
			bad.PlanBytes, bad.PlanSHA256 = other, FileSHA256(other)
		case "plan hash":
			bad.PlanSHA256 = FileSHA256(other)
		case "confirmation":
			bad.Confirm += "-other"
		case "check":
			bad.Check = true
		case "resume":
			bad.ownJournal = bad.PlanSHA256
		}
		if err := checkRetainedPairedBeforeApply(ctx, final, bad, record, r.signed, review, fetch); err != errInventoryPreview ||
			reads != 6 || walks != 6 || answers != 1 || r.lockCount() != before+1 {
			t.Fatal("invalid apply input accepted or reached authority", field, err)
		}
		r.locked()
	}
	t.Log("paired pre-apply refused a rehashed prior plan, wrong hash, confirmation, check and resume before authority")
	release()
	r.unlocked()
	paired := pairedApplyReview{record: record, signed: r.signed, review: review, fetch: fetch}
	// A competing open proves contention but cannot identify the owner.
	// Track the exact file returned by this preflight, including through
	// the three history walks and both sides of the issuer exchange.
	func() {
		original, contended := r.env, r.locked
		var held *os.File
		var fd uintptr
		defer func() {
			r.env, r.locked = original, contended
			// A failed assertion must not block the restoration lock.
			if held != nil && held.Fd() != ^uintptr(0) {
				held.Close()
			}
		}()
		r.locked = func() {
			t.Helper()
			var st unix.Stat_t
			if held == nil || held.Fd() != fd || unix.Fstat(int(fd), &st) != nil ||
				uint64(st.Dev) != host.DataDevice || st.Ino != host.DataInode || !fsidentity.ExclusiveFlockHeld(int(fd), host.DataInode) {
				t.Fatal("lost original pre-apply DATA descriptor or exclusive lock")
			}
			contended()
		}
		r.env.Lock = func(path string) (io.Closer, error) {
			if held != nil || path != host.DataDir {
				t.Fatal("repeated or misdirected pre-apply lock")
			}
			owner, err := original.Lock(path)
			must(err)
			held = owner.(*os.File)
			fd = held.Fd()
			r.locked()
			r.send(jointtest.LockedServiceReview{Installation: record.original, Record: record.pin})
			r.locked()
			return held, nil
		}
		var replied, beforeHost, afterHost, beforeUUID, afterUUID bool
		r.env.Facts = func(step context.Context, plan serviceinstall.Plan) (HostFacts, error) {
			r.locked()
			facts, err := original.Facts(step, plan)
			r.locked()
			if replied {
				afterHost = true
			} else {
				beforeHost = true
			}
			return facts, err
		}
		r.env.FilesystemUUID = func(data int) (string, error) {
			r.locked()
			uuid, err := original.FilesystemUUID(data)
			r.locked()
			if replied && afterHost {
				afterUUID = true
			} else if !replied && beforeHost {
				beforeUUID = true
			}
			return uuid, err
		}
		paired.fetch = func(step context.Context, purpose teardownproof.QualifiedPurpose, nonce [32]byte, plan teardownproof.PairedPlan, client teardownproof.QualifiedClient) (teardownproof.PairedRevalidation, []byte, error) {
			if purpose != teardownproof.QualifiedPreApply || !beforeUUID || replied {
				t.Fatal("unexpected pre-apply challenge order")
			}
			r.locked()
			observation, signature, err := fetch(step, purpose, nonce, plan, client)
			r.locked()
			replied = true
			return observation, signature, err
		}
		must(compareInventoryBeforeApply(ctx, r.env, request, nil, &paired))
		if !replied || !afterUUID || held == nil || held.Fd() != ^uintptr(0) {
			t.Fatal("missing final host comparison or DATA descriptor release")
		}
	}()
	t.Log("original pre-apply DATA descriptor held through issuer exchange and final host observations")
	r.unlocked()
	if r.lockCount() != before+2 || reads != 9 || walks != 9 || answers != 2 || exchanges != 11 || ctx.Err() != nil {
		t.Fatal("incomplete pre-apply comparison", reads, walks, answers)
	}
	t.Log("eleven service UID mutual TLS exchanges preserved the installed identity under DATA")
	t.Log("qualified pre-apply check repeated the retained review under the caller's DATA lock")
}
