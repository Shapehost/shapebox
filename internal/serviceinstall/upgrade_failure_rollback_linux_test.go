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

func TestReviewRollbackFailureLocked(t *testing.T) {
	for _, fault := range []string{
		"swap", "candidate", "marker", "ack", "old_bytes", "target_bytes", "unit", "backup",
		"receipt_pin", "manifest_pin", "wrong_link", "wrong_inode", "missing_issuance", "witness", "receipt_exchange", "lock_lost",
	} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			n := 8
			if fault == "swap" {
				n = 6
			}
			c := newLockedCatalogFixture(t, "initial")
			data := c.j.data
			prior, tail := interruptedUpgradeFixture(t, c.f, n)
			pins, err := c.s.initialPins(ctx, upgradeSnapshot{
				InstallIntentSHA256:  hash(installIntentBytes(tail.Proof.Installed)),
				InstallReceiptSHA256: c.f.b.FromReceiptSHA256,
			})
			journalOK(t, err)
			var plan upgradeJournalPlan
			if !canonicalUpgradeRecord(tail.Records["plan.json"], &plan) {
				t.Fatal("invalid fixture plan")
			}
			dir := filepath.Join(data.Name(), "service-upgrade", tail.Directory)
			journalOK(t, os.MkdirAll(dir, 0700))
			for name, body := range tail.Records {
				journalOK(t, exclusive(filepath.Join(dir, name), []byte(body), 0600))
			}
			stagePath := filepath.Join(data.Name(), terminalStageName)
			journalOK(t, os.Mkdir(stagePath, 0700))
			stageDir, err := os.Open(stagePath)
			journalOK(t, err)
			defer stageDir.Close()
			stage, err := pinTerminalStage(data, stageDir)
			journalOK(t, err)
			held, err := scanUpgradeRecords(data)
			journalOK(t, err)
			check := func(context.Context) error { return nil }
			held, err = recordRollbackIntent(ctx, stage, held, tail.Proof, plan, check, (*os.File).Sync)
			journalOK(t, err)
			tail.Records = held.records[tail.Directory]
			journalOK(t, checkUpgradeRollbackIntent(prior, tail))

			opt := upgradeFixtureOpt(t)
			old := fixtureInstalledAgent(t, opt, c.f)
			target := filepath.Join(filepath.Dir(filepath.Dir(old)), c.f.b.TargetAgentSHA256)
			upgradeFixtureReleaseDir(t, target)
			agent := filepath.Join(target, "node-agent")
			journalOK(t, exclusive(agent, []byte("new"), 0555))
			var st unix.Stat_t
			journalOK(t, unix.Stat(agent, &st))
			swapped, err := firstReportForms(t, "stable", tail.Proof, c.f.initial).scan(ctx)
			journalOK(t, err)
			files := pinnedUpgradeFormFixture(t, swapped.files[0], swapped.files[0])
			files.forwarding = tail.Proof.Installed.Forwarding != nil
			forms, err := files.scan(ctx)
			journalOK(t, err)
			e := upgradeCompletionEvidence{proof: tail.Proof, pins: pins, initial: c.f.initial, target: interruptedStamp(st), forms: forms}
			for i := 0; i <= n; i++ {
				e.times = append(e.times, tail.Proof.IntentTime.Add(time.Duration(i)*time.Second))
			}
			e.observed = e.times[n]
			restored := &restoredSwap{journal: held, forms: forms, intentAt: e.times[n]}
			journalOK(t, restored.recordFailure(ctx, stage, e, check, (*os.File).Sync))
			path := filepath.Join(dir, "receipt.json")
			raw, err := os.ReadFile(path)
			journalOK(t, err)
			manifest, digest := pins.manifestSHA256, hash(raw)
			switch fault {
			case "marker":
				pair := upgradegrant.Pending{Authorization: plan.Binding.AuthorizationSHA256, Plan: tail.Reviewed}
				journalOK(t, exclusive(c.j.pending, upgradeJSON(t, pair), 0400))
				journalOK(t, os.Chown(c.j.pending, int(UID), int(GID)))
			case "ack":
				journalOK(t, exclusive(filepath.Join(filepath.Dir(c.j.pending), nodeHealthAckName), []byte("retain"), 0600))
			case "old_bytes":
				journalOK(t, os.WriteFile(old, []byte("bad"), 0555))
			case "target_bytes":
				journalOK(t, os.WriteFile(agent, []byte("bad"), 0555))
			case "unit":
				journalOK(t, os.WriteFile(filepath.Join(files.units.Name(), helperUnitName), []byte(swapped.files[1][unitPath(helperUnitName)].body), 0644))
			case "backup":
				journalOK(t, os.WriteFile(filepath.Join(files.backups.Name(), helperUnitName), []byte("bad"), 0644))
			case "receipt_pin":
				digest = hash(nil)
			case "manifest_pin":
				manifest = hash(nil)
			case "wrong_link", "wrong_inode":
				// Even a matching external digest cannot excuse a bad link or file identity.
				var receipt upgradegrant.RollbackFailureReceipt
				if !canonicalUpgradeRecord(string(raw), &receipt) {
					t.Fatal("invalid fixture receipt")
				}
				if fault == "wrong_link" {
					receipt.LastStageSHA256 = hash(nil)
				} else {
					receipt.Evidence.Files[0].Inode += 1 << 40
				}
				if !receipt.Valid() {
					t.Fatal("expected a well-formed receipt")
				}
				raw = upgradeJSON(t, receipt)
				digest = hash(raw)
				journalOK(t, os.WriteFile(path, raw, 0600))
			case "missing_issuance":
				c.rows = nil
			}
			fetch := c.w.Fetch
			c.w.Fetch = func(ctx context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
				h, sig, err := fetch(ctx, node, install, nonce)
				if *c.reads == 4 {
					switch fault {
					case "witness":
						sig = nil
					case "receipt_exchange":
						journalOK(t, exclusive(path+".new", raw, 0600))
						journalOK(t, os.Rename(path+".new", path))
					case "lock_lost":
						journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
					}
				}
				return h, sig, err
			}
			before, err := scanUpgradeRecords(data)
			journalOK(t, err)
			historical := string(upgradeJSON(t, tail.Proof))
			got, err := c.w.reviewFailureLocked(ctx, data, opt, c.s, c.prior, c.rows, tail.Reviewed, historical, *files, manifest, digest)
			switch fault {
			case "swap", "candidate":
				if err != nil || got != "rollback_failed" || *c.reads != 4 {
					t.Fatal("missing failure evidence", got, err, *c.reads)
				}
				retained := retainedReceiptReview{files: *files, manifest: manifest, digest: digest}
				retained.confirmUnverified = func(context.Context) error {
					t.Fatal("forward custody accepted a rollback failure")
					return nil
				}
				releases := &interruptedReleases{opt: opt, retained: &retained}
				d, _, err := c.w.reviewInterruption(ctx, data, c.s, c.prior, c.rows, tail.Reviewed, historical, nil, releases, false)
				if err != ErrRecoveryRequired || d != upgradeRetainUnknown || releases.present || *c.reads != 4 {
					t.Fatal("rollback failure entered occupied forward diagnosis")
				}
				if live, err := c.w.reviewRollbackFormsLocked(ctx, data, opt, c.s, c.prior, c.rows, tail.Reviewed, historical, files.observe); err != ErrRecoveryRequired || live != nil {
					t.Fatal("terminal receipt accepted as interrupted rollback")
				}
			default:
				if err != ErrRecoveryRequired || got != "" {
					t.Fatal("accepted uncertain rollback failure", got, err)
				}
			}
			switch fault {
			case "witness", "receipt_exchange", "lock_lost":
				if *c.reads != 4 {
					t.Fatal("missed final challenge")
				}
			}
			after, err := scanUpgradeRecords(data)
			journalOK(t, err)
			if fault != "receipt_exchange" && !reflect.DeepEqual(before, after) {
				t.Fatal("review changed the journal")
			}
		})
	}
}
