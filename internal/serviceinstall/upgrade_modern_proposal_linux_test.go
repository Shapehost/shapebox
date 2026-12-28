package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func TestModernRollbackProposal(t *testing.T) {
	for _, fault := range []string{
		"swap", "candidate", "prior_attempt", "no_approval", "wrong_agent", "no_observer", "observation_error", "missing_confirmation",
		"no_operator", "operator_error", "issuer", "operator_drift", "observation_drift", "wrong_invocation", "wrong_start", "wrong_pid",
		"selector", "selector_error", "late_selector", "cancel", "late_cancel", "marker", "ack", "legacy_fallback",
	} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			n, fixture := 8, "initial"
			if fault == "swap" {
				n = 6
			}
			if fault == "prior_attempt" {
				fixture = "after rollback"
			}
			c := newLockedCatalogFixture(t, fixture)
			data := c.j.data
			prior, err := c.s.verifySnapshotHistory(ctx, *c.head, upgradeJournalScanner(data))
			journalOK(t, err)
			_, tail := interruptedUpgradeFixture(t, c.f, n)
			if fault == "prior_attempt" {
				tail.Directory = "0002-" + tail.Reviewed
			}
			addRollbackIntent(t, tail, upgradegrant.CompletedStages()[n-1])
			dir := filepath.Join(data.Name(), "service-upgrade", tail.Directory)
			journalOK(t, os.MkdirAll(dir, 0700))
			for name, body := range tail.Records {
				journalOK(t, exclusive(filepath.Join(dir, name), []byte(body), 0600))
			}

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
			g := tail.Proof.Generation
			g.CgroupInode++
			e := upgradeCompletionEvidence{proof: tail.Proof, pins: prior.pins, initial: c.f.initial, target: interruptedStamp(st), forms: forms, generation: g.SHA256()}
			for i := 0; i <= n; i++ {
				e.times = append(e.times, tail.Proof.IntentTime.Add(time.Duration(i)*time.Second))
			}
			e.observed = e.times[n].Add(time.Minute)
			raw, err := e.interruptedReceipt(tail.Records, true, g.CgroupInode)
			journalOK(t, err)
			journalOK(t, exclusive(filepath.Join(dir, "receipt.json"), raw, 0600))
			historical := string(upgradeJSON(t, tail.Proof))
			evidence := modernRollbackObservationFixture(t, historical, string(raw), hash([]byte(c.rows[len(c.rows)-1])))
			if !evidence.validObservation(c.s.NodeID, prior.snapshot.HeadSHA256) {
				t.Fatal("invalid observation fixture")
			}
			w := evidence.window
			journalOK(t, unix.Stat(old, &st))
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
			samples, probes := 0, 0
			live := runningReportReview{
				observe: func(context.Context, Plan, string) (runningUpgradeUnits, error) { samples++; return units, nil },
				generation: func(_ context.Context, pid int) (hostruntime.GenerationObservation, error) {
					if pid != helper.MainPID || samples != 1 {
						t.Fatal("wrong helper probe")
					}
					probes++
					return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}, nil
				},
			}
			source := modernNodeSource{manifest: prior.pins.manifestSHA256, agent: tail.Proof.Installed.Agent.SHA256}
			c.s.modernSources = map[string]string{source.manifest: source.agent}
			observations, operators, selectors := 0, 0, 0
			modern := modernRollbackReview{
				source: source,
				observe: func(context.Context) (rollbackWitnessEvidence, error) {
					observations++
					got := evidence
					if fault == "observation_error" {
						return got, ErrRecoveryRequired
					}
					if fault == "observation_drift" && observations == 2 {
						got.dispatch++
						if !got.validObservation(c.s.NodeID, prior.snapshot.HeadSHA256) {
							t.Fatal("expected individually valid second observation")
						}
					}
					return got, nil
				},
				operator: func(context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error) {
					operators++
					got := evidence.confirmation
					if fault == "operator_error" {
						return got, ErrRecoveryRequired
					}
					if fault == "operator_drift" && operators == 2 {
						got.Registration.Sequence++
					}
					if fault == "cancel" || fault == "late_cancel" && operators == 2 {
						cancel()
					}
					return got, nil
				},
				selector: func() (*upgradegrant.RollbackSelector, error) {
					selectors++
					if fault == "selector_error" {
						return nil, ErrRecoveryRequired
					}
					if fault == "selector" || fault == "late_selector" && selectors == 2 {
						return &upgradegrant.RollbackSelector{}, nil
					}
					return nil, nil
				},
			}
			switch fault {
			case "no_approval":
				c.s.modernSources = nil
			case "wrong_agent":
				modern.source.agent = c.f.b.TargetAgentSHA256
			case "no_observer":
				modern.observe = nil
			case "no_operator":
				modern.operator = nil
			case "missing_confirmation":
				evidence.confirmation = upgradegrant.RollbackHeartbeatConfirmation{}
			case "issuer":
				evidence.confirmation.Registration.IssuerHeadSHA256 = hash(nil)
			case "wrong_invocation":
				units.node.invocation = strings.Repeat("e", 32)
			case "wrong_start":
				units.node.started--
			case "wrong_pid":
				units.node.MainPID++
				units.nodeProcess.pid++
			case "marker":
				journalOK(t, exclusive(c.j.pending, []byte("retain"), 0400))
			case "ack":
				journalOK(t, exclusive(filepath.Join(filepath.Dir(c.j.pending), nodeHealthAckName), []byte("retain"), 0600))
			}
			latest := c.head.digest()
			before, err := scanUpgradeRecords(data)
			journalOK(t, err)
			var got rollbackSnapshotProposal
			if fault == "legacy_fallback" {
				c.s.modernSources = nil
				c.s.rollbackSource = legacyNodeSource{source.manifest, source.agent}
				got, err = c.w.proposeRollbackLocked(ctx, data, opt, c.s, c.prior, c.rows, tail.Reviewed, historical, *files, c.s.rollbackSource, hash(raw), e.generation, live, latest)
			} else {
				got, err = c.w.proposeModernRollbackLocked(ctx, data, opt, c.s, c.prior, c.rows, tail.Reviewed, historical, *files, modern, hash(raw), e.generation, live, latest)
			}
			after, scanErr := scanUpgradeRecords(data)
			journalOK(t, scanErr)
			if !reflect.DeepEqual(before, after) || latest != c.head.digest() {
				t.Fatal("proposal changed the journal or signed inventory")
			}
			switch fault {
			case "swap", "candidate", "prior_attempt":
				want := prior.snapshot
				want.HeadSHA256 = hash(raw)
				if err != nil || got.previous != latest || got.snapshot != want || !slices.Equal(got.proofs, append(slices.Clone(c.head.Proofs), historical)) || observations != 2 || operators != 2 || selectors != 2 || samples != 2 || probes != 1 {
					t.Fatal("missing modern proposal", err, observations, operators, selectors, samples, probes)
				}
			default:
				if err != ErrRecoveryRequired || !reflect.DeepEqual(got, rollbackSnapshotProposal{}) {
					t.Fatal("returned uncertain proposal", err)
				}
				if fault == "late_selector" && selectors != 2 || fault == "observation_drift" && observations != 2 || (fault == "operator_drift" || fault == "late_cancel") && operators != 2 {
					t.Fatal("missed final evidence check")
				}
			}
		})
	}
}
