package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func TestReviewRolledBackLocked(t *testing.T) {
	for _, fault := range []string{
		"swap", "candidate", "marker", "ack", "revoked", "old_bytes", "target_bytes", "unit", "backup",
		"receipt_pin", "manifest_pin", "agent_pin", "generation_pin", "wrong_link", "wrong_inode", "wrong_generation", "wrong_cgroup", "future",
		"missing_issuance", "witness", "receipt_exchange", "lock_lost", "live_generation", "process_drift", "late_journal", "late_lock", "late_revocation", "late_unit", "inactive", "missing_invocation",
		"proposal_swap", "proposal_candidate", "proposal_latest", "proposal_approval", "proposal_proof", "proposal_witness",
		"proposal_late_head", "proposal_late_journal", "proposal_late_lock", "proposal_process_drift", "proposal_missing_issuance",
	} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			n := 8
			if fault == "swap" || fault == "proposal_swap" {
				n = 6
			}
			c := newLegacyLockedCatalogFixture(t)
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
			g := tail.Proof.Generation
			g.CgroupInode++
			e.generation = g.SHA256()
			e.observed = e.times[n].Add(time.Minute)
			raw, err := e.interruptedReceipt(held.records[tail.Directory], true, g.CgroupInode)
			journalOK(t, err)
			path := filepath.Join(dir, "receipt.json")
			journalOK(t, exclusive(path, raw, 0600))
			manifest, digest := pins.manifestSHA256, hash(raw)
			source := legacyNodeSource{manifest, tail.Proof.Installed.Agent.SHA256}
			generation := e.generation
			switch fault {
			case "revoked":
				journalOK(t, exclusive(filepath.Join(filepath.Dir(c.j.pending), "revoked.json"), []byte("retain"), 0600))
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
				source.manifest = hash(nil)
			case "agent_pin":
				source.agent = plan.Binding.TargetAgentSHA256
			case "generation_pin":
				generation = tail.Proof.Generation.SHA256()
			case "wrong_link", "wrong_inode", "wrong_generation", "wrong_cgroup", "future":
				// Even a matching external digest cannot excuse a bad link or file identity.
				var receipt upgradegrant.RollbackReceipt
				if !canonicalUpgradeRecord(string(raw), &receipt) {
					t.Fatal("invalid fixture receipt")
				}
				switch fault {
				case "wrong_link":
					receipt.LastStageSHA256 = hash(nil)
				case "wrong_inode":
					receipt.Evidence.Files[0].Inode += 1 << 40
				case "wrong_generation":
					receipt.Evidence.ToGenerationSHA256 = hash(nil)
					generation = receipt.Evidence.ToGenerationSHA256
				case "wrong_cgroup":
					receipt.RestoredCgroupInode++
				case "future":
					receipt.VerifiedAt = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
				}
				if !receipt.Valid() {
					t.Fatal("expected a well-formed receipt")
				}
				raw = upgradeJSON(t, receipt)
				digest = hash(raw)
				journalOK(t, os.WriteFile(path, raw, 0600))
			case "missing_issuance", "proposal_missing_issuance":
				c.rows = nil
			}
			fetch := c.w.Fetch
			c.w.Fetch = func(ctx context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
				h, sig, err := fetch(ctx, node, install, nonce)
				if *c.reads == 4 {
					switch fault {
					case "witness", "proposal_witness":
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
			journalOK(t, unix.Stat(old, &st))
			w, _ := healthJournalFixture()
			node, helper, forwarding := expectedStoppedUnits(tail.Proof.Installed)
			node.MainPID, node.ActiveState, node.SubState = w.pid, "active", "running"
			helper.MainPID = 42
			proc := upgradeHelperProcess{pid: helper.MainPID, start: 9, executable: interruptedStamp(st), digest: g.HelperSHA256}
			units := runningUpgradeUnits{
				node:    upgradeUnitObservation{ServiceState: node, control: nodeMemoryCgroup, started: w.started, changed: w.started + 1, invocation: w.invocation},
				helper:  upgradeUnitObservation{ServiceState: helper, control: helperMemoryCgroup, started: w.from - 200, changed: w.from - 100, invocation: strings.Repeat("c", 32)},
				process: proc, nodeProcess: proc, bootID: g.BootID, cgroupDevice: g.CgroupDevice, cgroupInode: g.CgroupInode,
			}
			units.nodeProcess.pid, units.nodeProcess.start = node.MainPID, proc.start+1
			if tail.Proof.Installed.Forwarding != nil {
				units.forwarding = upgradeUnitObservation{ServiceState: forwarding, changed: w.from - 400}
			}
			switch fault {
			case "inactive":
				units.node.ActiveState = "inactive"
			case "missing_invocation":
				units.helper.invocation = ""
			}
			observations, probes := 0, 0
			live := runningReportReview{
				observe: func(step context.Context, p Plan, digest string) (runningUpgradeUnits, error) {
					if _, ok := step.Deadline(); !ok || *c.reads != 4 || p.Digest != tail.Proof.Installed.Digest || digest != proc.digest {
						t.Fatal("unexpected process observation")
					}
					observations++
					if observations == 2 {
						if probes != 1 {
							t.Fatal("missing generation observation")
						}
						switch fault {
						case "process_drift", "proposal_process_drift":
							units.nodeProcess.start++
						case "late_journal":
							journalOK(t, exclusive(path+".new", raw, 0600))
							journalOK(t, os.Rename(path+".new", path))
						case "late_revocation":
							journalOK(t, exclusive(filepath.Join(filepath.Dir(c.j.pending), "revoked.json"), []byte("retain"), 0600))
						case "late_unit":
							journalOK(t, os.WriteFile(filepath.Join(files.units.Name(), helperUnitName), []byte("changed"), 0644))
						case "late_lock":
							journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
						}
					}
					return units, nil
				},
				generation: func(step context.Context, pid int) (hostruntime.GenerationObservation, error) {
					if _, ok := step.Deadline(); !ok || pid != proc.pid || observations != 1 {
						t.Fatal("unexpected generation probe")
					}
					probes++
					actual := g
					if fault == "live_generation" {
						actual.CgroupInode++
					}
					return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: actual, SHA256: actual.SHA256()}, nil
				},
			}
			if strings.HasPrefix(fault, "proposal_") {
				c.s.rollbackSource = source
				latest := c.head.digest()
				switch fault {
				case "proposal_latest":
					latest = hash(nil)
				case "proposal_approval":
					c.s.rollbackSource = legacyNodeSource{}
				case "proposal_proof":
					proof := tail.Proof
					proof.HeadReceiptSHA256 = hash(nil)
					historical = string(upgradeJSON(t, proof))
				}
				late := false
				current := c.s.Fetch
				c.s.Fetch = func(ctx context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
					if !late && observations == 1 && probes == 1 && strings.HasPrefix(fault, "proposal_late_") {
						late = true
						switch fault {
						case "proposal_late_head":
							// Serve a valid challenge over a different proof inventory.
							c.head.Proofs = []string{historical}
						case "proposal_late_journal":
							journalOK(t, exclusive(path+".new", raw, 0600))
							journalOK(t, os.Rename(path+".new", path))
						case "proposal_late_lock":
							journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
						}
					}
					return current(ctx, node, nonce)
				}
				next, err := c.w.proposeRollbackLocked(ctx, data, opt, c.s, c.prior, c.rows, tail.Reviewed, historical, *files, source, digest, generation, live, latest)
				if strings.HasPrefix(fault, "proposal_late_") && !late {
					t.Fatal("missed final inventory challenge")
				}
				if fault == "proposal_swap" || fault == "proposal_candidate" {
					want := upgradeSnapshot{1, c.s.NodeID, hash(installIntentBytes(tail.Proof.Installed)), c.f.b.FromReceiptSHA256, digest}
					if err != nil || next.snapshot != want || next.previous != latest || !reflect.DeepEqual(next.proofs, []string{historical}) ||
						c.head.digest() != latest || observations != 2 || probes != 1 {
						t.Fatal("missing rollback proposal", err, observations, probes)
					}
					if used, err := c.s.readJournal(ctx, data); err != ErrRecoveryRequired || used != nil {
						t.Fatal("proposal advanced the inventory before signing")
					}
					*c.head = upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, c.inventoryKey, next.snapshot)), Proofs: next.proofs}
					used, err := c.s.readJournal(ctx, data)
					if err != nil || len(used) != 1 || used[plan.Binding.AuthorizationSHA256] != plan.Authorization.Payload.ID {
						t.Fatal("signed proposal lost authorization consumption", err)
					}
				} else if err != ErrRecoveryRequired || !reflect.DeepEqual(next, rollbackSnapshotProposal{}) {
					t.Fatal("returned uncertain rollback proposal", err)
				}
			} else {
				got, err := c.w.reviewRolledBackLocked(ctx, data, opt, c.s, c.prior, c.rows, tail.Reviewed, historical, *files, source, digest, generation, live)
				switch fault {
				case "swap", "candidate":
					if err != nil || got != e.generation || *c.reads != 4 || observations != 2 || probes != 1 {
						t.Fatal("missing rollback evidence", got, err, *c.reads, observations, probes)
					}
					if used, err := c.s.readJournal(ctx, data); err != ErrRecoveryRequired || used != nil {
						t.Fatal("ordinary replay accepted a retained rollback receipt")
					}
					if outcome, err := c.w.reviewFailureLocked(ctx, data, opt, c.s, c.prior, c.rows, tail.Reviewed, historical, *files, manifest, digest); err != ErrRecoveryRequired || outcome != "" {
						t.Fatal("successful rollback accepted as a failure")
					}
				default:
					if err != ErrRecoveryRequired || got != "" {
						t.Fatal("accepted uncertain rollback", got, err)
					}
				}
			}
			switch fault {
			case "live_generation":
				if probes != 1 {
					t.Fatal("missed generation check")
				}
			case "process_drift", "proposal_process_drift", "late_journal", "late_lock", "late_revocation", "late_unit":
				if observations != 2 {
					t.Fatal("missed final process sample")
				}
			case "witness", "proposal_witness", "receipt_exchange", "lock_lost":
				if *c.reads != 4 {
					t.Fatal("missed final challenge")
				}
			}
			after, err := scanUpgradeRecords(data)
			journalOK(t, err)
			if fault != "receipt_exchange" && fault != "late_journal" && fault != "proposal_late_journal" && !reflect.DeepEqual(before, after) {
				t.Fatal("review changed the journal")
			}
		})
	}
}
