package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Publish with the existing writer and stage observer under a real occupied
// owner slot. Reopen DATA after releasing the supervisor's lease. No actual
// service start, control-plane acceptance or marker retirement is simulated.
func TestOccupiedOwnerCompletion(t *testing.T) {
	t.Setenv("TMPDIR", rootFixture(t))
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	journalOK(t, err)
	c := newConfiguredLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
		// The completion fixture issues thirteen stage times a second apart.
		f.now = time.Now().UTC().Truncate(time.Second).Add(-15 * time.Second)
		f.a.IssuedAt, f.a.ExpiresAt = f.now, f.now.Add(30*time.Minute)
		f.e.CertificateExpires = f.now.Add(time.Hour)
		f.e.Installed.Snapshot.BootID, f.e.Generation.BootID = boot, boot
		f.e.Installed.NodeCA.SHA256 = hash([]byte(admissionFixtureCA))
		f.e.Installed.Config.ResourceEnvelope = false
		f.e.Generation.ResourceEnvelope = nil
		f.b.GenerationSHA256 = f.e.Generation.SHA256()
		f.a.GenerationSHA256 = f.b.GenerationSHA256
	})
	next := nextUpgradeFixture(t, c.f)
	scope, err := installedLaunchScope(hash([]byte(next.Plan)), next.Plan, next.Observation, time.Now().UTC().Add(time.Minute))
	journalOK(t, err)
	input := admissionInputFixture(t, scope, next.Plan)
	input.catalog, input.witness, input.prior, input.rows = c.s, c.w, c.prior, c.rows
	trust := input.trustDigest(c.f.e.Installed.NodeCA.SHA256)
	journalOK(t, c.j.data.Close())
	root := ownerAttemptFixture(t, rootFixture(t))
	pin, err := pinUpgradeOwner(root)
	journalOK(t, err)
	lost := make(chan struct{})
	o := occupiedUpgradeReview{root: root, pin: pin, scope: scope, trust: trust,
		lost: lost, check: func(step context.Context) error { return step.Err() }}
	ctx, cancel := context.WithDeadline(t.Context(), scope.until.Add(time.Minute))
	defer cancel()
	lease, err := acquireUpgradeOwnerLease(ctx, root, pin, scope, o.lost, o.check)
	journalOK(t, err)
	life, err := newInstalledLifetime(ctx, scope, lease.grant)
	journalOK(t, err)
	defer func() {
		if lease.held != nil {
			life.Close()
			lease.finishLaunch(false)
		}
	}()
	journalOK(t, life.reserveLaunch(trust))
	c.j.data, err = lockData(scope.dataDir)
	journalOK(t, err)
	defer c.j.data.Close()
	writer, reader, _ := intentArchiveFixture(t, scope.node, scope.reviewed, false)
	proof := upgradeHistoricalProof{c.f.e, c.f.now}
	historical := string(upgradeJSON(t, proof))
	journalOK(t, life.retainOwnedIntent(life.forward, writer, hash(scope.admissionTicket(trust)), proof.IntentTime, historical))

	var witness forwardWitness
	record, evidence := completionFromCatalog(t, c, len(upgradegrant.CompletedStages()), &witness)
	stage, history, _, report := publishCompletionFixture(t, record, evidence)
	before, err := scanUpgradeRecords(stage.data)
	journalOK(t, err)
	journalOK(t, unix.Flock(int(stage.data.Fd()), unix.LOCK_UN))
	agent, err := os.Open(filepath.Join(scope.dataDir, "service-agent"))
	journalOK(t, err)
	state := restoredObserverState{stage.data, agent}
	// The fixture writer has finished. The parent compares the publication
	// with its observed prefix without taking the writer's DATA lock.
	life.waitedAt = time.Now().UTC()
	journalOK(t, readForwardReceipt(life, stage.data, next.Plan, report, c.f.e, witness, func() bool {
		return state.intactForReport(proof, true)
	}))
	journalOK(t, agent.Close())
	journalOK(t, life.Close())
	journalOK(t, lease.finishLaunch(true))
	if !pin.occupied.Load() {
		t.Fatal("local completion cleared the launch latch")
	}
	attempt := string(scope.ownerRecord(trust, pin.dir, pin.file, pin.empty))
	slot, valid := readOwnerAttempt(root, attempt)
	if !valid {
		t.Fatal("missing durable launch")
	}
	marker, err := os.Stat(c.j.pending)
	journalOK(t, err)

	// Use independent inventory and issuer challenges, the signed publisher
	// catalog and the original intent custodian. Reuse no launch grant.
	open := func() *os.File {
		dir, err := os.Open(rootFixture(t))
		journalOK(t, err)
		t.Cleanup(func() { dir.Close() })
		return dir
	}
	archive := inventoryArchive{dir: open(), node: scope.node, witness: c.s.Witness, syncFile: (*os.File).Sync}
	snapshot := upgradeSnapshot{1, scope.node, history.InstallIntentSHA256, history.InstallReceiptSHA256, report.Receipt}
	head := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, c.inventoryKey, snapshot)), Proofs: []string{historical}}
	digest, err := archive.store(ctx, head)
	journalOK(t, err)
	responder := fixtureCurrentResponder(c.s, c.inventoryKey, &head, nil)
	responder.observe, responder.issuer = nil, c.w.Key
	raw := upgradeJSON(t, report)
	request := occupiedCompletion{scope.node, string(raw), responder, archive.dir, open(), digest}

	for _, name := range []string{"exact", "other_node", "wrong_receipt", "other_admission", "different_intent", "stale_selector", "late_custody", "exact_again", "late_loss"} {
		t.Run(name, func(t *testing.T) {
			review, req, issuer, intent := o, request, c.w, reader
			fetch, calls := issuer.Fetch, 0
			issuer.Fetch = func(step context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
				calls++
				h, sig, err := fetch(step, node, install, nonce)
				if name == "late_loss" && calls == 2 {
					close(lost)
				}
				return h, sig, err
			}
			switch name {
			case "other_node":
				req.reporter = ""
			case "wrong_receipt":
				other := report
				other.Receipt = hash(nil)
				req.capability = string(upgradeJSON(t, other))
			case "other_admission":
				review.trust = hash(nil)
			case "different_intent":
				other := proof
				other.IntentTime = other.IntentTime.Add(time.Nanosecond)
				changed := head
				changed.Proofs = []string{string(upgradeJSON(t, other))}
				d, err := archive.store(ctx, changed)
				journalOK(t, err)
				req.anchor, req.responder.latest = d, d
			case "stale_selector":
				req.anchor = hash(nil)
			case "late_custody":
				connect := intent.pin.Open
				intent.pin.Open = func(step context.Context) (*upgradegrant.CustodyStream, error) {
					if calls == 2 {
						return nil, ErrRecoveryRequired
					}
					return connect(step)
				}
			}
			err := review.reviewCompleted(ctx, issuer, c.s, c.prior, c.rows, next.Observation, intent, req)
			ok := name == "exact" || name == "exact_again"
			if ok && err != nil || !ok && err != ErrRecoveryRequired {
				t.Fatal("unexpected completion diagnosis", err)
			}
			if (ok || name == "late_custody" || name == "late_loss") && calls != 2 || name == "different_intent" && calls != 0 {
				t.Fatal("wrong issuer challenge count", calls)
			}
		})
	}
	data, err := lockData(scope.dataDir)
	journalOK(t, err)
	defer data.Close()
	after, err := scanUpgradeRecords(data)
	journalOK(t, err)
	current, err := os.Stat(c.j.pending)
	journalOK(t, err)
	body, err := os.ReadFile(c.j.pending)
	journalOK(t, err)
	got, valid := readOwnerAttempt(root, attempt)
	if !valid || got != slot || !pin.occupied.Load() || !os.SameFile(marker, current) || !bytes.Equal(raw, body) || !reflect.DeepEqual(before, after) {
		t.Fatal("diagnosis changed local completion or released the reservation")
	}
	if _, err := os.Stat(filepath.Join(scope.dataDir, "service-agent", nodeHealthAckName)); !os.IsNotExist(err) {
		t.Fatal("unexpected startup result")
	}
}
