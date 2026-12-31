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

func TestReviewUnverifiedLocked(t *testing.T) {
	for _, fault := range []string{"dispatch", "health", "missing_marker", "wrong_marker", "receipt_pin", "manifest_pin", "unit_inode", "agent_inode", "receipt_link", "witness_drift", "receipt_exchange", "marker_exchange", "lock_lost"} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			c := newLockedCatalogFixture(t, "initial")
			f, data := c.f, c.j.data
			n := 11
			if fault == "dispatch" || fault == "missing_marker" {
				n = 10
			}
			_, tail := interruptedUpgradeFixture(t, f, n)
			pins, err := c.s.initialPins(ctx, upgradeSnapshot{
				InstallIntentSHA256:  hash(installIntentBytes(tail.Proof.Installed)),
				InstallReceiptSHA256: f.b.FromReceiptSHA256,
			})
			journalOK(t, err)
			opt := upgradeFixtureOpt(t)
			fixtureInstalledAgent(t, opt, f)
			target := filepath.Join(opt.Name(), filepath.Base(releaseRoot), "releases", f.b.TargetAgentSHA256)
			upgradeFixtureReleaseDir(t, target)
			agent := filepath.Join(target, "node-agent")
			journalOK(t, exclusive(agent, []byte("new"), 0555))
			var st unix.Stat_t
			journalOK(t, unix.Stat(agent, &st))
			files := firstReportForms(t, "stable", tail.Proof, f.initial)
			forms, err := files.scan(ctx)
			journalOK(t, err)
			e := upgradeCompletionEvidence{proof: tail.Proof, pins: pins, initial: f.initial, target: interruptedStamp(st), forms: forms, generation: hash([]byte("verified helper"))}
			for i := range n {
				e.times = append(e.times, f.now.Add(time.Duration(i)*time.Second))
			}
			e.observed = e.times[n-1]
			raw, err := e.failureReceipt(tail.Records, false)
			journalOK(t, err)
			if fault == "receipt_link" {
				var receipt upgradegrant.UnverifiedReceipt
				if !canonicalUpgradeRecord(string(raw), &receipt) {
					t.Fatal("invalid receipt fixture")
				}
				receipt.LastStageSHA256 = hash(nil)
				raw = upgradeJSON(t, receipt)
			}
			dir := filepath.Join(data.Name(), "service-upgrade", tail.Directory)
			journalOK(t, os.MkdirAll(dir, 0700))
			for file, body := range tail.Records {
				journalOK(t, exclusive(filepath.Join(dir, file), []byte(body), 0600))
			}
			receiptPath := filepath.Join(dir, "receipt.json")
			journalOK(t, exclusive(receiptPath, raw, 0600))
			pending := upgradegrant.Pending{Authorization: f.b.AuthorizationSHA256, Plan: tail.Reviewed}
			if fault == "wrong_marker" {
				pending.Authorization = hash(nil)
			}
			writeMarker := func(path string) {
				journalOK(t, exclusive(path, upgradeJSON(t, pending), 0400))
				journalOK(t, os.Chown(path, int(UID), int(GID)))
			}
			if fault != "missing_marker" {
				writeMarker(c.j.pending)
			}
			manifest, digest := pins.manifestSHA256, hash(raw)
			replace := func(path string, mode os.FileMode) {
				b, err := os.ReadFile(path)
				journalOK(t, err)
				journalOK(t, exclusive(path+".new", b, mode))
				journalOK(t, os.Rename(path+".new", path))
			}
			switch fault {
			case "receipt_pin":
				digest = hash(nil)
			case "manifest_pin":
				manifest = hash(nil)
			case "unit_inode":
				replace(filepath.Join(files.units.Name(), helperUnitName), 0644)
			case "agent_inode":
				replace(agent, 0555)
			}
			fetch := c.w.Fetch
			c.w.Fetch = func(step context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
				head, sig, err := fetch(step, node, install, nonce)
				if *c.reads == 4 {
					switch fault {
					case "witness_drift":
						head.SHA256 = hash(nil)
					case "receipt_exchange":
						replace(receiptPath, 0600)
					case "marker_exchange":
						writeMarker(c.j.pending + ".new")
						journalOK(t, os.Rename(c.j.pending+".new", c.j.pending))
					case "lock_lost":
						journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
					}
				}
				return head, sig, err
			}
			historical := string(upgradeJSON(t, tail.Proof))
			before, err := scanInterruptedJournal(data)
			journalOK(t, err)
			got, err := c.w.reviewFailureLocked(ctx, data, opt, c.s, c.prior, c.rows, tail.Reviewed, historical, files, manifest, digest)
			switch fault {
			case "dispatch", "health":
				if err != nil || got != "node_unverified" || *c.reads != 4 {
					t.Fatal("missing verified failure", got, err, *c.reads)
				}
				retained := retainedReceiptReview{files: files, manifest: manifest, digest: digest}
				confirmed := false
				retained.confirmUnverified = func(context.Context) error {
					if confirmed || *c.reads != 8 {
						t.Fatal("confirmation must follow both signed history checks")
					}
					confirmed = true
					if fault == "health" {
						return ErrRecoveryRequired
					}
					return nil
				}
				releases := &interruptedReleases{opt: opt, retained: &retained}
				d, _, err := c.w.reviewInterruption(ctx, data, c.s, c.prior, c.rows, tail.Reviewed, historical, nil, releases, false)
				if !confirmed || fault == "dispatch" && (err != nil || d != upgradeRetainReopened || !releases.present) ||
					fault == "health" && (err != ErrRecoveryRequired || d != upgradeRetainUnknown || releases.present) {
					t.Fatal("incorrect retained failure diagnosis", d, err)
				}
				if disposition, err := c.w.reviewInterruptedLocked(ctx, data, c.s, c.prior, c.rows, tail.Reviewed, historical); err != ErrRecoveryRequired || disposition != upgradeRetainUnknown {
					t.Fatal("failure receipt entered ordinary interruption review")
				}
			default:
				if got != "" || err != ErrRecoveryRequired {
					t.Fatal("accepted uncertain receipt", got, err)
				}
			}
			switch fault {
			case "receipt_exchange", "marker_exchange", "lock_lost", "witness_drift":
				if *c.reads != 4 {
					t.Fatal("missed second challenge", *c.reads)
				}
			default:
				after, err := scanInterruptedJournal(data)
				if err != nil || !reflect.DeepEqual(before, after) {
					t.Fatal("modified failure evidence", err)
				}
			}
		})
	}
}
