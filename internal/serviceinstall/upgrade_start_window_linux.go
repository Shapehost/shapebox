package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"net"
	"os"
	"reflect"
	"runtime"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

type prepareUpgradeHeartbeat func(context.Context, upgradegrant.HeartbeatRegistration) (func(context.Context) (upgradegrant.HeartbeatConfirmation, error), error)

type upgradeStartWindow struct {
	agentLock                                       *upgradeAgentLock
	verifiedGeneration                              string
	release                                         func(context.Context, int, upgradegrant.Publication) error
	accept                                          func(context.Context) (int, error)
	grant                                           func(context.Context, int, upgradegrant.HeartbeatAck) error
	verified                                        stoppedUpgradeUnits
	publication                                     func(context.Context) (upgradegrant.Publication, int, error)
	exclusive, start, recordStarted, recordVerified func(context.Context) error
	stopped                                         func(context.Context, string, Plan) (stoppedUpgradeUnits, error)
	capture                                         func(context.Context) (nodeHealthAttempt, error)
	certificate                                     [32]byte
	prepare                                         prepareUpgradeHeartbeat
	reader                                          nodeHealthReader
	live                                            runningReportReview
}

// Only the active writer may enter after durable helper_quiescent.
// Supply the original helper and protected release parent.
// The caller retains the original roots and independently excludes service
// changes throughout. The authenticated journal must be from this attempt. prepare
// must register the attempt independently before the startup grant and return
// a waiter for the committed control-plane observation, independent of agent files.
// Failure here never authorizes retry or automatic rollback.
func runInstalledUpgradeStart(ctx context.Context, roots *upgradeServiceRoots, proof upgradeHistoricalProof, plan upgradeJournalPlan, target upgradeJournalStamp, original upgradeHelperProcess, freezer *upgradeFreezerPin, opt *os.File, nodeConfig, nodeCA []byte, certificate [32]byte, authenticated *upgradeJournalSnapshot, lease *hostruntime.FleetHandoff, exclusive func(context.Context) error, prepare prepareUpgradeHeartbeat, rollback installedModernRollback, in upgradeCompletionInput, agent *stoppedAgent) (upgradegrant.Terminal, error) {
	var zero upgradegrant.Terminal
	if in.pins.sourceWithoutCompat != (in.stageClock == nil) || in.stageClock != nil && (in.stageClock.local == nil ||
		in.stageClock.reviewed != in.reviewed || in.stageClock.boot != proof.Generation.BootID) {
		return zero, ErrRecoveryRequired
	}
	if !in.support.allows(in.pins, proof.upgradePlanEvidence, plan) || roots == nil || exclusive == nil || in.stage == nil || in.stage.data != roots.data || !in.stage.intact() || !in.valid(proof) || !roots.intact() || !rollbackRootMatches(roots.units.pin, TeardownUnitDir) || !rollbackRootMatches(roots.config.pin, configRoot) {
		return zero, ErrRecoveryRequired
	}
	if upgradeReviewExpired(ctx) || prepare == nil || certificate == [32]byte{} || !proof.CertificateExpires.After(time.Now()) ||
		len(nodeConfig) > maxJSON || hash(nodeConfig) != proof.Installed.NodeConfig.SHA256 || len(nodeCA) > nodepki.MaxPEMBytes || hash(nodeCA) != proof.Installed.NodeCA.SHA256 ||
		authenticated == nil || len(authenticated.attempts) == 0 || proof.IntentTime.Before(plan.Authorization.Payload.IssuedAt) || in.pins.manifestSHA256 == plan.Binding.ManifestSHA256 {
		return zero, ErrRecoveryRequired
	}
	in.prior = slices.Clone(in.prior)
	nodeConfig, nodeCA = bytes.Clone(nodeConfig), bytes.Clone(nodeCA)
	installed, ok := upgradedPlan(proof.Installed, proof.Manifest)
	digest := plan.Binding.TargetAgentSHA256
	if !ok || installed.Agent.SHA256 != digest || target.Size != plan.Binding.TargetAgentSize {
		return zero, ErrRecoveryRequired
	}
	// Check protected originals before the point of no automatic rollback.
	files := upgradeFormFiles{backups: in.backups, units: roots.units.pin, config: roots.config.pin, forwarding: proof.Installed.Forwarding != nil}
	forms, err := files.scan(ctx)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	last := authenticated.attempts[len(authenticated.attempts)-1]
	if _, err := compareUpgradeFileRecords(proof, authenticated.records[last], in.initial, forms.files[0], forms.files[1], false); err != nil {
		return zero, ErrRecoveryRequired
	}
	pins, err := startHealthPins(ctx, roots.data, proof, plan, nodeConfig, nodeCA, certificate)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	if !original.pinned() || original.digest != proof.Generation.HelperSHA256 || original.digest != proof.Installed.Agent.SHA256 ||
		(proof.Generation.ResourceEnvelope != nil) != proof.Installed.Config.ResourceEnvelope || freezer == nil || freezer.root == nil || !rollbackRootMatches(opt, "/opt") || len(last) < 6 {
		return zero, ErrRecoveryRequired
	}
	if proof.Generation.ResourceEnvelope != nil {
		if !stoppedUpgradeRoot(freezer.root) || !in.matchesSettledPlan(proof, last) {
			return zero, ErrRecoveryRequired
		}
	}
	releases := interruptedReleases{opt: opt}
	scan := func(step context.Context, verify bool) (interruptedReleaseStamps, error) {
		return releases.scanRecords(step, original.digest, last[5:], authenticated.records[last], verify)
	}
	pinned, err := scan(ctx, true)
	if err != nil || !pinned.targetPresent || pinned.installed[1] != original.executable || pinned.target[1] != target {
		return zero, ErrRecoveryRequired
	}
	in.target = target
	if agent == nil || !agent.intact() {
		return zero, ErrRecoveryRequired
	}
	identity, lock := agent.identity, agent.lock
	fresh, err := lockedReopenIdentity(ctx, roots.data, pins, lock)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	same := fresh.fileStamp == identity.fileStamp && fresh.stateStamp == identity.stateStamp && bytes.Equal(fresh.raw, identity.raw)
	fresh.close()
	if !same {
		return zero, ErrRecoveryRequired
	}

	source := proof.Installed.Config.Runtime
	if source == nil || installed.Config.Runtime == nil || source.Capacity != installed.Config.Runtime.Capacity {
		return zero, ErrRecoveryRequired
	}
	if !lease.Intact() {
		return zero, ErrRecoveryRequired
	}
	// Stop and claim clear the old process only after exclusive ownership
	// has moved to the installer. After dispatch, bind the first observed
	// helper before accepting any health probe, including a failed probe.
	holder := original
	var invocation string
	independent := exclusive
	fleet := &upgradeFleetWindow{pin: lease}
	fleet.authority = func(step context.Context) error {
		if independent(step) != nil {
			return ErrRecoveryRequired
		}
		if fleet.held {
			holder = upgradeHelperProcess{}
			invocation = ""
		} else if holder != (upgradeHelperProcess{}) && !holder.holdsFleet(step, lease.HeldBy) {
			return ErrRecoveryRequired
		}
		return nil
	}
	observeHolder := func(step context.Context, digest string, p Plan) (stoppedUpgradeUnits, error) {
		now, e := observeStoppedUpgrade(step, digest, p)
		if e != nil || fleet.held || now.helper.MainPID != now.process.pid || !now.process.pinned() || (holder != (upgradeHelperProcess{}) && holder != now.process) || invocation == "" || now.helper.invocation != invocation {
			return stoppedUpgradeUnits{}, ErrRecoveryRequired
		}
		holder = now.process
		if fleet.check(step) != nil {
			return stoppedUpgradeUnits{}, ErrRecoveryRequired
		}
		return now, nil
	}
	// A legacy helper that never contacts the gate cannot obtain the
	// installer-held lease. Pin the process, invocation and job before
	// releasing it, then prove ownership before delegated setup.
	startHelper := func(step context.Context, phase, expected string, stamp upgradeJournalStamp, dispatched *bool) error {
		live := func(c context.Context) bool {
			return in.stageClock == nil || in.stageClock.dispatchLive(c, phase)
		}
		return fleet.start(step, live, func(current context.Context, release func(context.Context) error) error {
			gate, err := lease.BeginStartGate()
			if err != nil {
				return ErrRecoveryRequired
			}
			if !live(current) {
				gate.Abort()
				return ErrRecoveryRequired
			}
			handoff := activationHandoff{
				stamp:   stamp,
				release: release,
				observe: func(c context.Context, pid int) (upgradeHelperProcess, activatingHelper, error) {
					return observeActivatingHelper(c, pid, expected, proof.Generation.BootID)
				},
				accept: func(c context.Context, p upgradeHelperProcess, inv string) error {
					if fleet.held {
						return ErrRecoveryRequired
					}
					holder, invocation = p, inv
					if fleet.check(c) != nil || !live(c) {
						return ErrRecoveryRequired
					}
					return nil
				},
			}
			if dispatched != nil {
				*dispatched = true
			}
			return handoff.dispatch(current, gate, func(c context.Context) error {
				return runUpgradeUnitJob(c, "start", helperUnitName)
			})
		})
	}
	exclusive = fleet.check
	owned := func(step context.Context) error {
		if !roots.intact() || exclusive(step) != nil || !proof.CertificateExpires.After(time.Now()) || !rollbackRootMatches(opt, "/opt") {
			return ErrRecoveryRequired
		}
		if live, err := scan(step, false); err != nil || live != pinned {
			return ErrRecoveryRequired
		}
		current, err := openUpgradeAgentRecord(roots.data, upgradeIdentityName)
		if err != nil {
			return ErrRecoveryRequired
		}
		defer current.close()
		if !lock.matches(current.state) || current.fileStamp != identity.fileStamp || current.stateStamp.Dev != identity.stateStamp.Dev || current.stateStamp.Ino != identity.stateStamp.Ino || !bytes.Equal(current.raw, identity.raw) {
			return ErrRecoveryRequired
		}
		return nil
	}
	swapCheck := func(step context.Context) error {
		if owned(step) != nil || !cleanUpgradeStart(identity.state) || !upgradeAgentRecordAbsent(identity.state, upgradeReportMarkerName) {
			return ErrRecoveryRequired
		}
		return nil
	}
	authenticated, halted, err := stopBeforeSwap(ctx, freezer, original, proof, plan, &in, authenticated, fleet, func(step context.Context) error {
		if swapCheck(step) != nil {
			return ErrRecoveryRequired
		}
		_, _, e := files.confirm(step, forms)
		return e
	})
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	stillStopped := func(step context.Context) error {
		if swapCheck(step) != nil {
			return ErrRecoveryRequired
		}
		now, e := observeStoppedGroups(step, freezer.root, proof)
		if e != nil || now != halted {
			return ErrRecoveryRequired
		}
		return nil
	}
	restartFrom := func(step context.Context, restored *restoredSwap, expected stoppedGroupSample, inode uint64) error {
		dispatched, lost := false, false
		protected := func(current context.Context) (err error) {
			defer func() {
				if err != nil {
					lost = true
				}
			}()
			if swapCheck(current) != nil || !in.stage.intact() {
				return ErrRecoveryRequired
			}
			live, e := scanUpgradeRecords(roots.data)
			if e != nil || !reflect.DeepEqual(live, restored.journal) {
				return ErrRecoveryRequired
			}
			_, _, e = files.confirm(current, restored.forms)
			return e
		}
		dispatch := helperDispatch{
			clock: nodeHealthUsec,
			observe: func(current context.Context, _ Plan) (rollbackUnits, error) {
				now, e := observeStoppedGroupsFor(current, freezer.root, proof, inode)
				if e != nil || now != expected {
					return rollbackUnits{}, ErrRecoveryRequired
				}
				return now.units, nil
			},
			prepare: func(current context.Context) error {
				live, e := scan(current, true)
				if e != nil || live != pinned {
					return ErrRecoveryRequired
				}
				return protected(current)
			},
			start: func(current context.Context) error {
				return startHelper(current, "boundary", original.digest, original.executable, &dispatched)
			},
		}
		health := helperHealthReview{clock: nodeHealthUsec, observe: observeHolder, cgroup: runningUpgradeCgroup, generation: runningHelperGeneration}
		if proof.Generation.ResourceEnvelope != nil {
			health.stack = in.writerStack(freezer.root, proof, plan, original, true, func() *upgradeJournalSnapshot { return restored.journal }, protected)
		}
		health.cgroup = func() (uint64, uint64, error) {
			dev, ino, e := runningUpgradeCgroup()
			if ino == inode {
				return 0, 0, ErrRecoveryRequired
			}
			return dev, ino, e
		}
		var release func(context.Context, uint64) error
		if in.stageClock != nil {
			dispatch.boundary = in.stageClock.boundary
			release = in.stageClock.release
		}
		helper, generation, healthy, e := startRestoredHelper(step, proof, plan, original, expected.units, dispatch, health, protected, release)
		if e == nil && rollback.prepare != nil {
			// During node startup the lock passes to the agent and the sequence
			// advances. Keep checking the other roots, releases and files through
			// receipt publication. The writer checks each changing journal prefix.
			stable := func(current context.Context) error {
				if !roots.intact() || exclusive(current) != nil || !proof.CertificateExpires.After(time.Now()) || !rollbackRootMatches(opt, "/opt") || !in.stage.intact() ||
					!cleanUpgradeStart(identity.state) || !upgradeAgentRecordAbsent(identity.state, upgradeReportMarkerName) {
					return ErrRecoveryRequired
				}
				live, err := scan(current, false)
				if err != nil || live != pinned {
					return ErrRecoveryRequired
				}
				_, _, err = files.confirm(current, restored.forms)
				return err
			}
			return rollback.restart(step, restored, in, proof, plan, pins, agent, helper, generation, health, protected, stable)
		}
		// Do not append a source failure if health passed but the
		// supervisor could not publish the timeline.
		if e != nil && dispatched && !lost && !healthy && (in.stageClock == nil || in.stageClock.dispatchLive(step, "boundary")) {
			// The append checks the journal on both sides of the write.
			// Check the remaining pins independently of its changing prefix.
			checkFailure := func(current context.Context) error {
				if swapCheck(current) != nil {
					return ErrRecoveryRequired
				}
				live, err := scan(current, true)
				if err != nil || live != pinned {
					return ErrRecoveryRequired
				}
				_, _, err = files.confirm(current, restored.forms)
				if err != nil || in.stageClock != nil && !in.stageClock.dispatchLive(current, "boundary") {
					return ErrRecoveryRequired
				}
				return nil
			}
			if restored.recordSourceFailure(step, in, proof, checkFailure) != nil {
				return ErrRecoveryRequired
			}
		}
		return e
	}
	forms, authenticated, stopped, err := applyUpgradeSwap(ctx, roots, files, forms, in, proof, plan, installed, authenticated, stillStopped, func(step context.Context) error {
		live, e := scan(step, true)
		if e != nil || live != pinned {
			return ErrRecoveryRequired
		}
		return stillStopped(step)
	}, func(step context.Context, restored *restoredSwap, stopped rollbackUnits) error {
		if stopped != halted.units {
			return ErrRecoveryRequired
		}
		return restartFrom(step, restored, halted, proof.Generation.CgroupInode)
	})
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	swappedAt, err := in.recordedTime(ctx, "swapped", authenticated, func(step context.Context) error {
		if stillStopped(step) != nil {
			return ErrRecoveryRequired
		}
		_, _, err := files.confirm(step, forms)
		return err
	})
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	in.forms = forms
	in.prior = append(in.prior, swappedAt)
	protected := func(step context.Context) error {
		if owned(step) != nil {
			return ErrRecoveryRequired
		}
		_, _, e := files.confirm(step, forms)
		return e
	}
	var started *upgradeJournalSnapshot
	var startedAt time.Time
	dispatch := helperDispatch{
		clock: nodeHealthUsec, observe: func(step context.Context, p Plan) (rollbackUnits, error) {
			current, e := observeStoppedGroups(step, freezer.root, proof)
			if e != nil || current != halted || current.units != stopped || swapCheck(step) != nil {
				return rollbackUnits{}, ErrRecoveryRequired
			}
			return current.units, nil
		},
		prepare: func(step context.Context) error {
			live, e := scan(step, true)
			if e != nil || live != pinned {
				return ErrRecoveryRequired
			}
			_, raw, e := nextStartRecord(roots.data, authenticated, proof, plan, 7)
			var intent upgradeJournalStage
			if e != nil || !canonicalUpgradeRecord(string(raw), &intent) || !roomForStart(authenticated.remaining, raw, intent, 7) || !in.stage.intact() || !cleanUpgradeStart(identity.state) || !upgradeAgentRecordAbsent(identity.state, upgradeReportMarkerName) {
				return ErrRecoveryRequired
			}
			return protected(step)
		},
		start: func(step context.Context) error {
			return startHelper(step, "candidate", digest, target, nil)
		},
		record: func(step context.Context) error {
			var e error
			started, e = recordHelperStarted(step, in.stage, authenticated, proof, plan, protected, (*os.File).Sync)
			if e != nil {
				return ErrRecoveryRequired
			}
			startedAt, e = in.recordedTime(step, "helper_started", started, protected)
			return e
		},
	}
	if in.stageClock != nil {
		dispatch.boundary = in.stageClock.candidate
	}
	before, from, err := dispatch.run(ctx, installed, proof.Generation.BootID)
	if err != nil || started == nil || startedAt.IsZero() {
		return zero, ErrRecoveryRequired
	}
	in.prior = append(in.prior, startedAt)
	observe := func(step context.Context, digest string, p Plan) (stoppedUpgradeUnits, error) {
		now, e := observeHolder(step, digest, p)
		if e != nil || !before.unchangedPeers(now) {
			return stoppedUpgradeUnits{}, ErrRecoveryRequired
		}
		return now, nil
	}
	health := helperHealthReview{clock: nodeHealthUsec, observe: observe, cgroup: runningUpgradeCgroup, generation: runningHelperGeneration}
	currentJournal := started
	if proof.Generation.ResourceEnvelope != nil {
		health.stack = in.writerStack(freezer.root, proof, plan, original, false, func() *upgradeJournalSnapshot { return currentJournal }, func(step context.Context) error {
			if swapCheck(step) != nil {
				return ErrRecoveryRequired
			}
			return protected(step)
		})
	}
	var failed stoppedUpgradeUnits
	var inode uint64
	health.failedProbe = func(sample stoppedUpgradeUnits, group uint64) { failed, inode = sample, group }
	var afterHelper *upgradeJournalSnapshot
	recordHelper := func(step context.Context, stable func(context.Context) error) error {
		var writeErr error
		afterHelper, _, writeErr = appendCheckedJournal(step, in.stage, started, proof, plan, 8, false, func(current context.Context, expected *upgradeJournalSnapshot) error {
			currentJournal = expected
			return stable(current)
		}, (*os.File).Sync, nil)
		return writeErr
	}
	verified, verifiedGeneration, err := health.verify(ctx, proof, plan, target, original, from, protected, recordHelper)
	if err != nil || afterHelper == nil {
		if err == nil || afterHelper != nil || inode == 0 || upgradeReviewExpired(ctx) || swapCheck(ctx) != nil {
			return zero, ErrRecoveryRequired
		}
		pin, e := pinUpgradeFreezer(freezer.root, proof.Generation.CgroupDevice, inode)
		if e != nil {
			return zero, ErrRecoveryRequired
		}
		defer pin.close()
		revalidate := func(step context.Context) error {
			live, e := scan(step, true)
			if e != nil || live != pinned {
				return ErrRecoveryRequired
			}
			return swapCheck(step)
		}
		stop := candidateStop(pin, proof, installed, failed.process, fleet, swapCheck)
		restored, sample, e := recoverStartedCandidate(ctx, roots, files, forms, in, proof, plan, started, halted, failed, inode, stop, revalidate, installedSwapReload(), health.stack.failedResources)
		if e != nil || restartFrom(ctx, restored, sample, inode) != nil {
			return zero, ErrRecoveryRequired
		}
		// Restored helper health alone cannot certify node rollback.
		return zero, ErrRecoveryRequired
	}

	if in.stageClock != nil && in.stageClock.finishCandidate(ctx, from) != nil {
		return zero, ErrRecoveryRequired
	}
	in.prior = append(in.prior, time.Now().UTC())
	if in.prior[len(in.prior)-1].Before(in.prior[len(in.prior)-2]) {
		return zero, ErrRecoveryRequired
	}
	observeStopped := func(step context.Context, id string, p Plan) (stoppedUpgradeUnits, error) {
		sample, err := observeStoppedUpgrade(step, id, p)
		if err != nil || proof.Generation.ResourceEnvelope != nil && (health.stack.hierarchy == nil || health.stack.hierarchy(step, sample, nil) != nil) {
			return stoppedUpgradeUnits{}, ErrRecoveryRequired
		}
		return sample, nil
	}
	check := func(step context.Context) error {
		if protected(step) != nil {
			return ErrRecoveryRequired
		}
		sample, err := observeStopped(step, digest, installed)
		if err != nil || !sample.sameStoppedStart(verified, proof.Host.MemoryTotalBytes) || !sample.validServices(installed, sample.process.pid) || !sample.process.pinned() || sample.process.digest != digest || sample.process.executable != target || sample.bootID != proof.Generation.BootID || exclusive(step) != nil || !roots.intact() {
			return ErrRecoveryRequired
		}
		return nil
	}
	advanced, marker, err := recordUpgradeReopen(ctx, in.stage, afterHelper, proof, plan, check, (*os.File).Sync, lock)
	identity.close()
	agent.identity = nil
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer marker.close()
	in.prior = append(in.prior, time.Now().UTC())
	if in.prior[len(in.prior)-1].Before(in.prior[len(in.prior)-2]) {
		return zero, ErrRecoveryRequired
	}
	pin, err := pinNodeStart(ctx, roots.data, advanced, proof, plan)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	if marker.fileStamp != pin.marker.fileStamp || marker.stateStamp != pin.marker.stateStamp || !bytes.Equal(marker.raw, pin.marker.raw) {
		pin.close()
		return zero, ErrRecoveryRequired
	}
	pair, ok := upgradegrant.ParsePending(pin.marker.raw)
	if !ok {
		pin.close()
		return zero, ErrRecoveryRequired
	}
	channel, err := upgradegrant.ListenStart(ctx, pair)
	if err != nil {
		pin.close()
		return zero, ErrRecoveryRequired
	}
	defer channel.Close()
	var peer *net.UnixConn
	defer func() {
		if peer != nil {
			peer.Close()
		}
	}()
	times := slices.Clone(in.prior)
	var released upgradegrant.Publication
	var selected runningUpgradeUnits
	// Only a dispatched node start can yield node_unverified. Never
	// branch into a failure receipt across an uncertain journal append.
	mayRecordFailure := false
	record := func(write func(context.Context, func(*os.File) error) error, started bool) func(context.Context) error {
		return func(step context.Context) error {
			mayRecordFailure = false
			if err := write(step, (*os.File).Sync); err != nil {
				return err
			}
			times = append(times, time.Now().UTC())
			mayRecordFailure = started
			return nil
		}
	}
	w := upgradeStartWindow{
		agentLock:          lock,
		verifiedGeneration: verifiedGeneration, verified: verified, certificate: certificate, prepare: prepare,
		accept: func(step context.Context) (int, error) {
			var pid int
			var err error
			peer, pid, err = channel.Accept(step)
			return pid, err
		},
		grant: func(step context.Context, pid int, ack upgradegrant.HeartbeatAck) error {
			return channel.SendStart(step, peer, pid, ack)
		},
		release: func(step context.Context, pid int, p upgradegrant.Publication) error {
			released = p
			return upgradegrant.SendRelease(step, peer, pid, p)
		},
		publication: func(step context.Context) (upgradegrant.Publication, int, error) {
			return upgradegrant.ReceivePublication(step, peer)
		},
		exclusive: func(step context.Context) error {
			if exclusive(step) != nil || pin.verify(step) != nil {
				mayRecordFailure = false
				return ErrRecoveryRequired
			}
			return nil
		},
		recordStarted:  record(pin.record, true),
		recordVerified: record(pin.recordVerified, false),
		stopped:        observeStopped,
		capture: func(step context.Context) (nodeHealthAttempt, error) {
			return captureNodeHealth(step, roots.data, proof, plan, nodeConfig, nodeCA, certificate, lock)
		},
		start: func(step context.Context) error {
			mayRecordFailure = true
			return runUpgradeUnitJob(step, "start", nodeUnitName)
		},
		reader: nodeHealthReader{readNodeHealthJournal, nodeHealthUsec},
		live: runningReportReview{func(step context.Context, installed Plan, digest string) (runningUpgradeUnits, error) {
			sample, err := observeRunningUpgrade(step, installed, digest)
			if err == nil && !released.Valid() {
				if proof.Generation.ResourceEnvelope != nil && (health.stack.hierarchy == nil || health.stack.hierarchy(step, verified, &sample) != nil) {
					return runningUpgradeUnits{}, ErrRecoveryRequired
				}
				selected = sample
			}
			return sample, err
		}, runningHelperGeneration},
	}
	generation, err := w.run(ctx, roots, proof, plan, target)
	var terminal upgradegrant.Terminal
	if err == nil {
		terminal, err = in.finish(ctx, pin, roots, w, proof, plan, target, selected, generation, released, times)
	} else if mayRecordFailure {
		evidence := upgradeCompletionEvidence{proof: proof, pins: in.pins, initial: in.initial, target: target, forms: forms, generation: verifiedGeneration, times: times, observed: time.Now().UTC()}
		checkFailure := func(step context.Context) error {
			if !roots.intact() || !in.stage.intact() || exclusive(step) != nil || !rollbackRootMatches(opt, "/opt") {
				return ErrRecoveryRequired
			}
			live, e := scan(step, true)
			if e != nil || live != pinned {
				return ErrRecoveryRequired
			}
			_, _, e = files.confirm(step, forms)
			return e
		}
		// Even a durable failure receipt leaves admission uncertain.
		if pin.recordUnverified(ctx, evidence, checkFailure, (*os.File).Sync) != nil {
			pin.close()
			return zero, ErrRecoveryRequired
		}
	}
	if pin.close() != nil || err != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return terminal, nil
}

// Observe metadata only outside the agent lock. The identity contents are
// reviewed by capture under the lock. A rename also changes the parent stamp.
func startIdentityStamp(m *upgradeReportMarker) (upgradeJournalStamp, error) {
	return upgradeIdentityStamp(m.state)
}

func upgradeIdentityStamp(state *os.File) (upgradeJournalStamp, error) {
	defer runtime.KeepAlive(state)
	var st unix.Stat_t
	if unix.Fstatat(int(state.Fd()), upgradeIdentityName, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode != unix.S_IFREG|0600 || st.Uid != UID || st.Gid != GID || st.Nlink != 1 || st.Size <= 0 || st.Size > 16<<10 {
		return upgradeJournalStamp{}, ErrRecoveryRequired
	}
	return interruptedStamp(st), nil
}

// Only the volatile host memory counters may differ between stopped
// observations. Keep the systemd memory properties and all unit transitions.
func (s stoppedUpgradeUnits) sameStoppedStart(other stoppedUpgradeUnits, expectedTotal uint64) bool {
	for _, raw := range []string{s.meminfo, other.meminfo} {
		if len(raw) > 65536 {
			return false
		}
		if total, err := memoryTotal([]byte(raw)); err != nil || total != expectedTotal {
			return false
		}
	}
	s.meminfo, other.meminfo = "", ""
	return s == other
}

func (w upgradeStartWindow) run(ctx context.Context, roots *upgradeServiceRoots, proof upgradeHistoricalProof, plan upgradeJournalPlan, target upgradeJournalStamp) (string, error) {
	if !validHash(w.verifiedGeneration) || roots == nil || roots.data == nil || w.exclusive == nil || w.start == nil || w.recordStarted == nil || w.recordVerified == nil || w.stopped == nil || w.capture == nil || w.accept == nil || w.grant == nil || w.prepare == nil || w.certificate == [32]byte{} || w.publication == nil || w.release == nil || w.reader.clock == nil || w.reader.read == nil || w.live.observe == nil || w.live.generation == nil || upgradeReviewExpired(ctx) {
		return "", ErrRecoveryRequired
	}
	auth, err := json.Marshal(plan.Authorization)
	if err != nil || plan.Version != 1 || validateUpgradePlanAuthority(plan.Binding, auth, proof.upgradePlanEvidence, proof.IntentTime) != nil {
		return "", ErrRecoveryRequired
	}
	installed, ok := upgradedPlan(proof.Installed, proof.Manifest)
	digest := plan.Binding.TargetAgentSHA256
	if !ok || installed.Agent.SHA256 != digest || target.Size != plan.Binding.TargetAgentSize || roots.data.Name() != proof.Host.DataDir || roots.stamp.Dev != proof.Host.DataDevice || roots.stamp.Ino != proof.Host.DataInode || !roots.intact() {
		return "", ErrRecoveryRequired
	}
	marker, err := openUpgradeReportMarker(roots.data)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	defer marker.close()
	raw, err := json.Marshal(plan)
	pair, ok := upgradegrant.ParsePending(marker.raw)
	if err != nil || !ok || pair.Plan != hash(raw) || pair.Authorization != plan.Binding.AuthorizationSHA256 {
		return "", ErrRecoveryRequired
	}
	identity, err := startIdentityStamp(marker)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	dispatched := false
	owned := func(step context.Context) bool {
		return (dispatched || w.agentLock.matches(marker.state)) && !upgradeReviewExpired(step) && roots.intact() && w.exclusive(step) == nil && roots.intact() && !upgradeReviewExpired(step)
	}
	if !owned(ctx) {
		return "", ErrRecoveryRequired
	}
	first, err := w.stopped(ctx, digest, installed)
	if err != nil || !first.sameStoppedStart(w.verified, proof.Host.MemoryTotalBytes) || !first.validServices(installed, first.process.pid) || !first.process.pinned() || first.process.digest != digest || first.process.executable != target || first.bootID != proof.Generation.BootID || !owned(ctx) {
		return "", ErrRecoveryRequired
	}
	a, err := w.capture(ctx)
	if err != nil || a.plan != pair.Plan || a.bootID != first.bootID || !a.origin.matches(roots.stamp, marker, proof.NodeID) || a.beforeSequence < 0 || a.beforeSequence == math.MaxInt64 || !roots.intact() {
		return "", ErrRecoveryRequired
	}
	clock, last := w.reader.clock, a.from
	w.reader.clock = func() (uint64, error) {
		now, err := clock()
		if err != nil || now < last || a.remaining(now) == 0 {
			return 0, ErrRecoveryRequired
		}
		last = now
		return now, nil
	}
	now, err := w.reader.clock()
	if err != nil {
		return "", ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, a.remaining(now))
	defer cancel()
	valid := func() bool {
		if !owned(ctx) {
			return false
		}
		current, err := openUpgradeReportMarker(roots.data)
		if err != nil {
			return false
		}
		defer current.close()
		_, err = w.reader.clock()
		return err == nil && a.origin.matches(roots.stamp, current, proof.NodeID) && bytes.Equal(marker.raw, current.raw) && roots.intact() && !upgradeReviewExpired(ctx)
	}
	if !valid() {
		return "", ErrRecoveryRequired
	}
	second, err := w.stopped(ctx, digest, installed)
	if err != nil || !second.sameStoppedStart(first, proof.Host.MemoryTotalBytes) || !valid() {
		return "", ErrRecoveryRequired
	}
	lock := w.agentLock
	if !lock.matches(marker.state) {
		return "", ErrRecoveryRequired
	}
	current, err := startIdentityStamp(marker)
	ready := err == nil && current == identity && lock.parent == marker.stateStamp && cleanUpgradeStart(marker.state) && lock.matches(marker.state)
	if !ready || !roots.intact() {
		return "", ErrRecoveryRequired
	}
	// A synchronous start must bracket the invocation. The earlier journal
	// baseline includes time spent inspecting the stopped services.
	dispatch, err := w.reader.clock()
	if err != nil || !roots.intact() || !lock.matches(marker.state) || upgradeReviewExpired(ctx) {
		return "", ErrRecoveryRequired
	}
	if lock.close() != nil || w.start(ctx) != nil {
		return "", ErrRecoveryRequired
	}
	dispatched = true
	returned, err := w.reader.clock()
	if err != nil || !valid() || w.recordStarted(ctx) != nil || !valid() {
		return "", ErrRecoveryRequired
	}
	// Consume the connection before sending any startup authority. Bind
	// both service observations around the helper probe to the connecting
	// process and retain them for comparison after publication.
	pid, err := w.accept(ctx)
	if err != nil || pid <= 1 || !valid() {
		return "", ErrRecoveryRequired
	}
	var selected runningUpgradeUnits
	pinned := false
	observe := w.live.observe
	w.live.observe = func(step context.Context, p Plan, id string) (runningUpgradeUnits, error) {
		if !owned(step) {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		r, err := observe(step, p, id)
		if err != nil || pinned && r != selected || r.node.MainPID != pid || r.nodeProcess.pid != pid || r.node.started < dispatch || r.node.started > returned || !first.sameStartHelper(r) || !owned(step) {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		return r, nil
	}

	generation, err := w.live.compareDuring(ctx, proof, plan, target, func(sample runningUpgradeUnits) error {
		selected = sample
		return nil
	})
	if err != nil || generation != w.verifiedGeneration || !valid() {
		return "", ErrRecoveryRequired
	}
	// Registration and verification sync can block. Pin the first sample
	// across both waits and remeasure the complete generation before each
	// grant. A second internally consistent pair cannot replace the first.
	pinned = true
	stillRunning := func() bool {
		current, err := w.live.compare(ctx, proof, plan, target)
		return err == nil && current == w.verifiedGeneration && valid()
	}
	expected := upgradegrant.HeartbeatAck{Version: 1, Node: proof.NodeID, Invocation: selected.node.invocation, Sequence: a.beforeSequence + 1, Generation: generation, Pending: pair}
	// The service invocation stays local. Register the independently
	// observed pins before the agent can post its first heartbeat.
	attempt := upgradegrant.HeartbeatAttempt{
		Node: expected.Node, Certificate: w.certificate, Expires: proof.CertificateExpires,
		Sequence: expected.Sequence, Generation: expected.Generation, Pending: expected.Pending,
	}
	// The signed source generation predates the helper swap. Only the
	// observed target generation belongs in the live heartbeat.
	registration := upgradegrant.HeartbeatRegistration{
		HeartbeatAttempt: attempt, Intent: proof.IntentTime,
		SourceGeneration: plan.Binding.GenerationSHA256,
		TargetManifest:   plan.Binding.ManifestSHA256,
		TargetHelper:     digest,
	}
	// The registration may block. Bracket it with the original identity,
	// directory, ownership and deadline checks. Never retry a grant.
	readyToGrant := func() bool {
		var state unix.Stat_t
		saved, err := startIdentityStamp(marker)
		return err == nil && saved == identity && unix.Fstat(int(marker.state.Fd()), &state) == nil &&
			interruptedStamp(state) == marker.stateStamp && cleanUpgradeStart(marker.state) && valid()
	}
	if !expected.Valid() || !registration.Valid() || !readyToGrant() {
		return "", ErrRecoveryRequired
	}
	wait, err := w.prepare(ctx, registration)
	if err != nil || wait == nil || !readyToGrant() {
		return "", ErrRecoveryRequired
	}
	if !stillRunning() || !readyToGrant() {
		return "", ErrRecoveryRequired
	}
	if w.grant(ctx, pid, expected) != nil || !valid() {
		return "", ErrRecoveryRequired
	}
	confirmation, err := wait(ctx)
	if err != nil || !confirmation.Matches(attempt) || !valid() {
		return "", ErrRecoveryRequired
	}
	// A renamed file can be visible even when the agent fails its final
	// sync. Require the agent's post-sync message independently of CP acceptance.
	published, sender, err := w.publication(ctx)
	if err != nil || sender != pid || !published.Valid() || published.Ack != expected || !valid() {
		return "", ErrRecoveryRequired
	}
	// Keep the acknowledgement pinned through the last independent ownership check.
	held, err := openNodeHealthFiles(roots.data, expected)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	defer held.close()
	stamp := held.ack.fileStamp
	if stamp.Dev != published.Device || stamp.Ino != published.Inode || int64(stamp.Changed.Sec) != published.ChangedSec || int64(stamp.Changed.Nsec) != published.ChangedNsec || stamp.Size != published.Size {
		return "", ErrRecoveryRequired
	}
	generation, err = a.reviewAcknowledged(ctx, roots.data, expected, proof, plan, target, w.reader, w.live)
	if err != nil || !valid() {
		return "", ErrRecoveryRequired
	}
	// Keep the original acknowledgement pinned across both syncs. A
	// failure after creation leaves an uncertain prefix for recovery.
	unchanged := func(released bool) bool {
		end, err := openNodeHealthFiles(roots.data, expected)
		if err != nil {
			return false
		}
		defer end.close()
		_, err = w.reader.clock()
		return err == nil && a.origin.matches(roots.stamp, end.marker, proof.NodeID) &&
			end.ack.fileStamp == held.ack.fileStamp && (released || end.ack.stateStamp == held.ack.stateStamp) &&
			bytes.Equal(held.ack.raw, end.ack.raw) && roots.intact() && !upgradeReviewExpired(ctx)
	}
	if !unchanged(false) || w.recordVerified(ctx) != nil || !valid() || !unchanged(false) {
		return "", ErrRecoveryRequired
	}
	// Release only after durable verification and the last checks of the
	// original files, ownership and deadline. Qualification can now change
	// the parent directory stamp. A failed send or subsequent uncertainty
	// requires recovery even if the agent may already have resumed.
	if !stillRunning() || !unchanged(false) || w.release(ctx, pid, published) != nil || !valid() || !unchanged(true) {
		return "", ErrRecoveryRequired
	}
	return generation, nil
}
