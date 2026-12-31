package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Only entered by the opted-in, isolated signed_owner_unverified fixture.
// The signed staging and file swap are real. Later service transitions,
// generation and times are synthetic. No service is started or observed.
func checkOccupiedUnverified(t *testing.T, ctx context.Context, r occupiedUpgradeReview, a upgradeIntentArchive, data, opt *os.File, c lockedCatalogFixture, observation string, before *interruptedJournal) {
	t.Helper()
	scope := r.scope
	raw := string(scope.ownerRecord(r.trust, r.pin.dir, r.pin.file, r.pin.empty))
	slot, ok := readOwnerAttempt(r.root, raw)
	if !ok {
		t.Fatal("lost original owner slot")
	}
	reader := a
	reader.owner = (ownerAttempt{stamp: slot, raw: raw}).commitment()
	intent, err := reader.load(ctx)
	journalOK(t, err)
	files := openOwnerForms(t, data, scope.reviewed)
	request := occupiedUnverified{files.units, files.config, c.s.Initial.ManifestSHA256, hash(nil)}
	// An ordinary staged prefix can be diagnosed, but it is never a
	// substitute for a pinned failure receipt.
	reads := *c.reads
	journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
	if err := r.reviewUnverified(ctx, opt, c.w, c.s, c.prior, c.rows, observation, a, request); err != ErrRecoveryRequired || *c.reads != reads {
		t.Fatal("fell back to a staged prefix")
	}
	journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	_, tail := interruptedUpgradeFixture(t, c.f, 10)
	tail.Proof.IntentTime = intent.At
	forms := stageOwnerSwap(t, ctx, data, c, scope.reviewed, before, files, tail, "helper_started", "helper_verified", "admission_reopen_intent")
	for path := range forms.files[1] {
		trackBridgePath(t, path)
	}
	pins, err := c.s.initialPins(ctx, upgradeSnapshot{
		InstallIntentSHA256:  hash(installIntentBytes(tail.Proof.Installed)),
		InstallReceiptSHA256: c.f.b.FromReceiptSHA256,
	})
	journalOK(t, err)
	var plan upgradeJournalPlan
	if !canonicalUpgradeRecord(tail.Records["plan.json"], &plan) || pins.manifestSHA256 != request.manifest {
		t.Fatal("wrong signed attempt")
	}
	pending := upgradegrant.Pending{Authorization: plan.Binding.AuthorizationSHA256, Plan: scope.reviewed}
	journalOK(t, exclusive(c.j.pending, upgradeJSON(t, pending), 0400))
	journalOK(t, os.Chown(c.j.pending, int(UID), int(GID)))
	journal, err := scanUpgradeRecords(data)
	journalOK(t, err)
	writer, err := pinNodeStart(ctx, data, journal, tail.Proof, plan)
	journalOK(t, err)
	var st unix.Stat_t
	journalOK(t, unix.Stat(filepath.Join(releaseRoot, "releases", c.f.b.TargetAgentSHA256, "node-agent"), &st))
	e := upgradeCompletionEvidence{proof: tail.Proof, pins: pins, initial: c.s.Initial, target: interruptedStamp(st),
		forms: forms, generation: hash([]byte("fixture helper")), observed: time.Now().UTC()}
	for i := range 10 {
		e.times = append(e.times, intent.At.Add(time.Duration(i)*time.Nanosecond))
	}
	// Pin the writer's intended receipt before it is published.
	body, err := e.failureReceipt(tail.Records, false)
	journalOK(t, err)
	request.receipt = hash(body)
	journalOK(t, writer.recordUnverified(ctx, e, func(step context.Context) error { return step.Err() }, (*os.File).Sync))
	journalOK(t, writer.close())
	failed, err := scanInterruptedJournal(data)
	journalOK(t, err)
	journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
	if d, present, err := r.review(ctx, opt, c.w, c.s, c.prior, c.rows, observation, a); err != ErrRecoveryRequired || d != upgradeRetainUnknown || present {
		t.Fatal("ordinary prefix diagnosis accepted a retained failure")
	}

	for _, name := range []string{"exact", "wrong_manifest", "wrong_receipt", "other_admission", "late_custody", "late_loss", "exact_again"} {
		t.Run(name, func(t *testing.T) {
			review, req, archive := r, request, a
			reads, opens := *c.reads, 0
			lost := make(chan struct{})
			review.lost = lost
			switch name {
			case "wrong_manifest":
				req.manifest = hash(nil)
			case "wrong_receipt":
				req.receipt = hash(nil)
			case "other_admission":
				review.trust = hash(nil)
			}
			archive.pin.Open = func(step context.Context) (*upgradegrant.CustodyStream, error) {
				opens++
				if opens == 4 {
					switch name {
					case "late_custody":
						return nil, ErrRecoveryRequired
					case "late_loss":
						close(lost)
					}
				}
				return a.pin.Open(step)
			}
			err := review.reviewUnverified(ctx, opt, c.w, c.s, c.prior, c.rows, observation, archive, req)
			match := name == "exact" || name == "exact_again"
			if match && err != nil || !match && err != ErrRecoveryRequired {
				t.Fatal("wrong occupied failure diagnosis", err)
			}
			if (match || name == "late_custody" || name == "late_loss") && (opens != 4 || *c.reads != reads+4) ||
				name == "other_admission" && opens != 0 || name == "wrong_receipt" && *c.reads != reads {
				t.Fatal("wrong challenge boundary", opens, *c.reads-reads)
			}
		})
	}
	for _, root := range []*os.File{files.units, files.config} {
		reads := *c.reads
		journalOK(t, unix.Flock(int(root.Fd()), unix.LOCK_EX|unix.LOCK_NB))
		err := r.reviewUnverified(ctx, opt, c.w, c.s, c.prior, c.rows, observation, a, request)
		journalOK(t, unix.Flock(int(root.Fd()), unix.LOCK_UN))
		if err != ErrRecoveryRequired || *c.reads != reads {
			t.Fatal("review proceeded with busy service root", root.Name())
		}
	}
	journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	final, err := scanInterruptedJournal(data)
	if err != nil || !reflect.DeepEqual(failed, final) {
		t.Fatal("diagnosis changed the pending marker or journal", err)
	}
	_, _, err = files.confirm(ctx, forms)
	journalOK(t, err)
	if _, err := os.Stat(filepath.Join(data.Name(), "service-agent", nodeHealthAckName)); !os.IsNotExist(err) {
		t.Fatal("unexpected startup acknowledgment")
	}
	journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))

	// A byte-identical exchange during the final challenge invalidates
	// this comparison even though the independently supplied digest matches.
	drift := a
	opens := 0
	drift.pin.Open = func(step context.Context) (*upgradegrant.CustodyStream, error) {
		opens++
		if opens == 4 {
			path := filepath.Join(data.Name(), "service-upgrade", tail.Directory, "receipt.json")
			journalOK(t, exclusive(path+".new", body, 0600))
			journalOK(t, os.Rename(path+".new", path))
		}
		return a.pin.Open(step)
	}
	if err := r.reviewUnverified(ctx, opt, c.w, c.s, c.prior, c.rows, observation, drift, request); err != ErrRecoveryRequired || opens != 4 {
		t.Fatal("missed late receipt exchange", err, opens)
	}
	if now, ok := readOwnerAttempt(r.root, raw); !ok || now != slot {
		t.Fatal("occupied slot changed")
	}
	if _, err := pinUpgradeOwner(r.root); err != ErrRecoveryRequired {
		t.Fatal("diagnosis released the reservation")
	}
}
