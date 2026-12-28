package serviceinstall

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
)

func TestUpgradePreflightHandoff(t *testing.T) {
	for _, name := range []string{
		"initial", "after_rollback", "callback_failure", "no_approval", "no_review", "document", "journal", "release",
		"missing_issuance", "canceled", "unlocked", "late_unlock", "late_pending", "late_replacement", "before_replay",
		"changed_certificate", "changed_host", "changed_generation", "changed_agent", "probe_error", "late_cancel",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			fixture := "initial"
			switch name {
			case "after_rollback":
				fixture = "after rollback"
			case "missing_issuance":
				fixture = "missing issuance"
			}
			c := newLockedCatalogFixture(t, fixture)
			data, f := c.j.data, c.f
			before, err := scanUpgradeJournal(data, nil)
			journalOK(t, err)
			root, err := lockedUpgradeDataStamp(data)
			journalOK(t, err)
			opt := upgradeFixtureOpt(t)
			agent := fixtureInstalledAgent(t, opt, f)
			next, err := c.w.projectNext(ctx, c.s, c.pin, string(c.raw), string(upgradeJSON(t, f.e)), upgradeAcknowledgements{}, func() time.Time { return f.now })
			journalOK(t, err)
			reviewed := hash([]byte(nextUpgradeFixture(t, f).Plan))
			var doc upgradeReviewProjection
			journalOK(t, json.Unmarshal([]byte(next.Review), &doc))
			doc.Digest = ""
			approval := &upgradeProjectionApproval{Release: c.pin, DocumentSHA256: hash(upgradeJSON(t, doc))}
			switch name {
			case "no_approval":
				// A journal-only rehearsal must never enter the writer.
				next.Review, approval = "", nil
			case "no_review":
				next.Review = ""
			case "document":
				approval.DocumentSHA256 = reviewed
			case "journal":
				reviewed = approval.DocumentSHA256
			case "release":
				approval.Release.PublisherID = hash(nil)
			case "canceled":
				cancel()
			case "unlocked":
				journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
			}
			probes, calls := 0, 0
			observe := func(step context.Context) (upgradeGenesisObservation, error) {
				probes++
				if probes != 1 || *c.reads != 2 || step.Err() != nil {
					t.Fatal("live probe outside the witness challenges")
				}
				o := upgradeGenesisObservation{
					NodeID: f.e.NodeID, RuntimeTrustSHA256: hash(f.e.RuntimeTrust),
					CertificateExpires: f.e.CertificateExpires, Host: f.e.Host,
					Helper: hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: f.e.Generation, SHA256: f.e.Generation.SHA256()},
				}
				switch name {
				case "changed_certificate":
					o.CertificateExpires = o.CertificateExpires.Add(time.Second)
				case "changed_host":
					o.Host.DataInode++
				case "changed_generation":
					o.Helper.Generation.CgroupInode++
					o.Helper.SHA256 = o.Helper.Generation.SHA256()
				case "probe_error":
					return o, ErrRecoveryRequired
				}
				return o, nil
			}
			// A byte-identical replacement before replay must stop the
			// observation. Drift after the final challenge must stop handoff.
			replaceReceipt := func() {
				path := filepath.Join(data.Name(), "service-install", "complete.json")
				journalOK(t, exclusive(path+".new", []byte(before.install["complete.json"]), 0600))
				journalOK(t, os.Rename(path+".new", path))
			}
			fetch := c.w.Fetch
			c.w.Fetch = func(step context.Context, node, install string, challenge [32]byte) (upgradeIssuerHead, []byte, error) {
				head, signature, err := fetch(step, node, install, challenge)
				if *c.reads == 2 && name == "before_replay" {
					replaceReceipt()
				}
				if *c.reads == 4 {
					switch name {
					case "late_unlock":
						journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
					case "late_cancel":
						cancel()
					case "late_pending":
						journalOK(t, exclusive(c.j.pending, []byte("hold"), 0600))
					case "late_replacement":
						replaceReceipt()
					case "changed_agent":
						journalOK(t, exclusive(agent+".new", []byte("old"), 0555))
						journalOK(t, os.Rename(agent+".new", agent))
					}
				}
				return head, signature, err
			}
			run := func(journal *upgradeJournalSnapshot, evidence upgradePlanEvidence, pins upgradeHistoryPins, settled upgradeReplayHistory) error {
				calls++
				if calls != 1 || probes != 1 || *c.reads != 4 || ctx.Err() != nil {
					t.Fatal("premature or repeated handoff")
				}
				if got, err := lockedUpgradeDataStamp(data); err != nil || got != root {
					t.Fatal("original lock missing from handoff", err)
				}
				if !reflect.DeepEqual(journal, before) || string(upgradeJSON(t, evidence)) != next.Observation || !pins.matches(evidence) {
					t.Fatal("handoff differs from approved observation or settled journal")
				}
				used, err := consumedUpgradeAuthorizations(settled, evidence.HeadReceiptSHA256)
				if err != nil || !maps.Equal(used, evidence.Consumed) || settled.InstallReceiptSHA256 != hash([]byte(before.install["complete.json"])) || len(settled.Attempts) != len(before.attempts) {
					t.Fatal("handoff lacks the authenticated replay", err)
				}
				for i, attempt := range settled.Attempts {
					dir := before.attempts[i]
					if attempt.DirectoryPlanSHA256 != dir[5:] || attempt.ReceiptSHA256 != hash([]byte(before.records[dir]["receipt.json"])) {
						t.Fatal("attempt differs from the locked records")
					}
				}
				target, _, ok := pins.target(evidence, c.s.Initial)
				if !ok || target.Agent.SHA256 != f.b.TargetAgentSHA256 {
					t.Fatal("handoff lacks the authenticated target")
				}
				if name == "after_rollback" && (len(evidence.Consumed) != 1 || !pins.lastObservationFloor.Equal(f.now.Add(-time.Second))) {
					t.Fatal("rollback history lost")
				}
				if name == "callback_failure" {
					return ErrRecoveryRequired
				}
				return nil
			}
			err = c.w.withLockedProposal(ctx, data, opt, c.s, c.prior, c.rows, next, reviewed, approval, observe, run)
			wantCalls := 0
			wantErr := error(ErrRecoveryRequired)
			switch name {
			case "initial", "after_rollback":
				wantCalls, wantErr = 1, nil
			case "callback_failure":
				wantCalls = 1
			case "before_replay":
				if *c.reads != 2 || probes != 0 {
					t.Fatal("replacement must stop replay before the live probe", *c.reads, probes)
				}
			case "late_unlock", "late_cancel", "late_pending", "late_replacement", "changed_agent":
				if *c.reads != 4 {
					t.Fatal("late drift not exercised")
				}
			case "changed_certificate", "changed_host", "changed_generation", "probe_error":
				if probes != 1 {
					t.Fatal("probe refusal not exercised")
				}
			}
			if err != wantErr || calls != wantCalls {
				t.Fatal("unexpected preflight outcome", err, calls)
			}
			_, lockErr := lockedUpgradeDataStamp(data)
			if (lockErr != nil) != (name == "unlocked" || name == "late_unlock") {
				t.Fatal("preflight changed caller's lock ownership", lockErr)
			}
		})
	}
}

func TestPreparedUpgradeJournal(t *testing.T) {
	for _, name := range []string{"fresh", "existing", "rollback", "changed_record", "changed_stage", "pending"} {
		t.Run(name, func(t *testing.T) {
			fixture := "initial"
			if name == "rollback" {
				fixture = "after rollback"
			}
			c := newLockedCatalogFixture(t, fixture)
			data := c.j.data
			path := filepath.Join(data.Name(), terminalStageName)
			if name == "existing" || name == "changed_stage" {
				journalOK(t, os.Mkdir(path, 0700))
			}
			before, err := scanUpgradeJournal(data, nil)
			journalOK(t, err)
			stage, backups, err := prepareUpgradeRoots(t.Context(), data, func(context.Context) error { return nil }, (*os.File).Sync)
			journalOK(t, err)
			defer stage.Close()
			defer backups.Close()
			switch name {
			case "changed_record":
				file := filepath.Join(data.Name(), "service-install", "complete.json")
				journalOK(t, exclusive(file+".new", []byte(before.install["complete.json"]), 0600))
				journalOK(t, os.Rename(file+".new", file))
			case "changed_stage":
				journalOK(t, os.Rename(path, path+".old"))
				journalOK(t, os.Mkdir(path, 0700))
			case "pending":
				journalOK(t, exclusive(c.j.pending, []byte("pending"), 0600))
			}
			after, err := scanUpgradeJournal(data, nil)
			if name == "pending" {
				if err == nil {
					t.Fatal("accepted pending marker")
				}
				return
			}
			journalOK(t, err)
			want := name == "fresh" || name == "existing" || name == "rollback"
			if samePreparedJournal(before, after, stage.Name()) != want {
				t.Fatal("incorrect inventory transition")
			}
		})
	}
}
