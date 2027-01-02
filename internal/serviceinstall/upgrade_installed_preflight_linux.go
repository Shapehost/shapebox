package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"os"
	"reflect"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Supplied by an independent owner of the installed paths and service
// exclusion. A projection or a witness reply cannot establish that ownership.
type installedUpgradeAttempt struct {
	support        envelopeSupport
	operator       *installedOperator // legacy forward-only input
	observation    *installerObservation
	admissionTrust string
	stageSocket    *os.File
	// Consumed by run. A live launcher cannot substitute for exclusive.
	launcherImage, supervision            *os.File
	opt, units, config, freezeDir, source *os.File
	// Return ctx.Err() verbatim only for cancellation without any
	// ownership failure. Ambiguous or combined errors revoke authority.
	exclusive func(context.Context) error
}

// Check independent exclusion even after the installer releases DATA and
// fleet pins. Losing the owner invalidates the whole attempt, including
// thaw. Forward cancellation alone still allows a fresh bounded thaw check.
func (a installedUpgradeAttempt) checkOwner(ctx context.Context, s *upgradeSupervisor) error {
	check := s.check
	if ctx != nil && ctx.Value(upgradeThawOnly{}) == true {
		check = s.checkThaw
	}
	if check(ctx) != nil {
		return ErrRecoveryRequired
	}
	err := ErrRecoveryRequired
	if a.exclusive != nil {
		err = a.exclusive(ctx)
	}
	if err != nil {
		s.mu.Lock()
		if err == ctx.Err() {
			s.stopped = true
		} else {
			s.lost = true
		}
		s.mu.Unlock()
		return ErrRecoveryRequired
	}
	return check(ctx)
}

// Only a modern installer has the stage socket. Never fall back to a
// prebuilt operator if its independent input is missing or invalid.
func (a installedUpgradeAttempt) validOperatorMode() bool {
	if a.stageSocket != nil {
		return a.operator == nil && a.observation != nil && validHash(a.admissionTrust)
	}
	return a.admissionTrust == "" && a.observation == nil && a.operator.available() && a.operator.localStages == nil
}

func (a installedUpgradeAttempt) run(ctx context.Context, path string, w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, next upgradeProposal, reviewed string, approval upgradeProjectionApproval) (terminal upgradegrant.Terminal, resultErr error) {
	var zero upgradegrant.Terminal
	// Refuse malformed proposals without leaving an inherited endpoint open.
	defer func() {
		if a.stageSocket != nil {
			a.stageSocket.Close()
		}
		if a.launcherImage != nil {
			a.launcherImage.Close()
		}
		if a.supervision != nil {
			a.supervision.Close()
		}
	}()
	if a.stageSocket != nil && !separateStageFiles(a.launcherImage, a.supervision, a.stageSocket) {
		return zero, ErrRecoveryRequired
	}
	var plan upgradeJournalPlan
	var e upgradePlanEvidence
	if a.launcherImage == nil || a.supervision == nil || upgradeReviewExpired(ctx) || a.exclusive == nil ||
		a.source == nil || a.freezeDir == nil || len(next.Observation) > 128<<10 ||
		!canonicalUpgradeRecord(next.Plan, &plan) || hash([]byte(next.Plan)) != reviewed ||
		decode([]byte(next.Observation), &e) != nil || e.Host.DataDir != path || e.Installed.Config.ResourceEnvelope ||
		e.Generation.ResourceEnvelope != nil || e.Installed.Config.ResourcePolicy == nil || ValidatePlan(e.Installed) != nil {
		return zero, ErrRecoveryRequired
	}
	if !s.boundedPins() || len(rows) > 1024 || len(w.Key) != ed25519.PublicKeySize {
		return zero, ErrRecoveryRequired
	}
	supervisor, err := acceptUpgradeLauncher(ctx, a.launcherImage, a.supervision, reviewed, e.Generation.BootID)
	a.launcherImage, a.supervision = nil, nil
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	ctx = context.WithValue(ctx, upgradeThawLimit{}, supervisor.until)
	// Recheck admitted ownership after the install and fleet descriptors
	// have closed. A transport refusal must never invoke the owner.
	admitted := false
	defer func() {
		lost := admitted && a.checkOwner(ctx, supervisor) != nil
		if supervisor.Close() != nil || lost {
			terminal, resultErr = zero, ErrRecoveryRequired
		}
	}()
	if !a.validOperatorMode() {
		return zero, ErrRecoveryRequired
	}
	var client *stageClient
	if a.stageSocket != nil {
		client, err = newStageClient(ctx, a.stageSocket, supervisor, reviewed, e.Generation.BootID)
		a.stageSocket = nil
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		defer func() {
			if client.close() != nil {
				terminal, resultErr = zero, ErrRecoveryRequired
			}
		}()
	}
	// Only the authenticated launcher may reach the local TLS identities
	// and service owner. Detach all public trust before calling the owner.
	w.Key = slices.Clone(w.Key)
	s = s.clonePins()
	rows = slices.Clone(rows)
	if client != nil {
		observation := *a.observation
		if !observation.matchesLaunch(reviewed, s.NodeID) || !observation.input.matchesInstaller(w, s, prior, rows) ||
			observation.input.trustDigest(e.Installed.NodeCA.SHA256) != a.admissionTrust {
			return zero, ErrRecoveryRequired
		}
		observation.input = observation.input.cloneTrust()
		if !client.initialPeer(ctx) {
			return zero, ErrRecoveryRequired
		}
		channels, _, err := observation.channels.freeze(ctx)
		if err != nil || channels.enrolled != observation.input.enrolled || !client.initialPeer(ctx) {
			return zero, ErrRecoveryRequired
		}
		observation.channels = channels
		a.observation = &observation
	}
	if a.checkOwner(ctx, supervisor) != nil || (client != nil && !client.initialPeer(ctx)) {
		return zero, ErrRecoveryRequired
	}
	admitted = true
	if rootPath(path, true) != nil {
		return zero, ErrRecoveryRequired
	}
	data, err := lockData(path)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer func() {
		if data.Close() != nil {
			terminal, resultErr = zero, ErrRecoveryRequired
		}
	}()
	if e.Installed.Config.Runtime == nil {
		return zero, ErrRecoveryRequired
	}
	lease, err := hostruntime.PinFleetHandoff(e.Installed.Config.Runtime.Capacity)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer func() {
		if lease.Close() != nil {
			terminal, resultErr = zero, ErrRecoveryRequired
		}
	}()
	intact := func(step context.Context) error {
		check := supervisor.check
		if step != nil && step.Value(upgradeThawOnly{}) == true {
			check = supervisor.checkThaw
		}
		if a.checkOwner(step, supervisor) != nil || !lease.Intact() || !rollbackRootMatches(a.opt, "/opt") || !rollbackRootMatches(a.units, TeardownUnitDir) || !rollbackRootMatches(a.config, configRoot) || !rollbackRootMatches(data, path) {
			return ErrRecoveryRequired
		}
		if _, err := lockedUpgradeDataStamp(data); err != nil || check(step) != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	if client != nil {
		a.operator, err = a.observation.bind(ctx, supervisor, intact, reviewed, next, w, s, prior, rows)
		if err != nil || a.operator == nil || a.operator.trust != a.admissionTrust {
			return zero, ErrRecoveryRequired
		}
	}
	if intact(ctx) != nil || !a.operator.available() {
		return zero, ErrRecoveryRequired
	}
	next.Clock = time.Now
	h := freezeHandoff{lease: lease, opt: a.opt, source: a.source, nodeConfig: []byte(s.Initial.NodeConfig), prepare: a.operator.forward}
	var live runningUpgradeUnits
	observe := func(step context.Context) (upgradeGenesisObservation, error) {
		var none upgradeGenesisObservation
		if intact(step) != nil {
			return none, ErrRecoveryRequired
		}
		p := e.Installed
		var err error
		if p.Config.Installer.EnableService || checkDisabledUpgrade(step) != nil || requireCurrentUnits(step, p, showUpgradeReload) != nil {
			return none, ErrRecoveryRequired
		}
		live, err = observeRunningUpgrade(step, p, p.Agent.SHA256)
		if err != nil || live.cgroupDevice != e.Generation.CgroupDevice || live.cgroupInode != e.Generation.CgroupInode || live.bootID != e.Generation.BootID {
			return none, ErrRecoveryRequired
		}
		generation, err := runningHelperGeneration(step, live.process.pid)
		if err != nil || !generation.Valid() || generation.SHA256 != e.Generation.SHA256() {
			return none, ErrRecoveryRequired
		}
		h.nodeCA, err = readPinned(Pin{configRoot + "/node-ca.pem", p.NodeCA.SHA256}, nodepki.MaxPEMBytes)
		if err != nil {
			return none, ErrRecoveryRequired
		}
		pins, err := startHealthPins(step, data, upgradeHistoricalProof{upgradePlanEvidence: e}, plan, h.nodeConfig, h.nodeCA, h.certificate)
		if err != nil {
			return none, ErrRecoveryRequired
		}
		identity, err := openUpgradeAgentRecord(data, upgradeIdentityName)
		if err != nil {
			return none, ErrRecoveryRequired
		}
		defer identity.close()
		_, cert, expires, ok := nodeclient.ReviewUpgradeIdentity(identity.raw, pins.nodeCA, pins.node, pins.serverURL, pins.serverCAHash)
		if !ok || !a.operator.separate(cert) || !cleanUpgradeStart(identity.state) || !upgradeAgentRecordAbsent(identity.state, upgradeReportMarkerName) || p.RuntimeTrust == nil {
			return none, ErrRecoveryRequired
		}
		trust, err := readPinned(Pin{configRoot + "/runtime-trust.json", p.RuntimeTrust.SHA256}, maxJSON)
		if err != nil || hash(trust) != hash(e.RuntimeTrust) {
			return none, ErrRecoveryRequired
		}
		h.certificate = cert
		host, err := installer.Observe(step, p.Config.Installer)
		if err != nil || installer.CompareDataIdentity(e.Host.DataIdentity(), host.DataIdentity()) != "" {
			return none, ErrRecoveryRequired
		}
		current, err := observeRunningUpgrade(step, p, p.Agent.SHA256)
		if err != nil || current != live || !current.process.holdsFleet(step, lease.HeldBy) || intact(step) != nil {
			return none, ErrRecoveryRequired
		}
		return upgradeGenesisObservation{NodeID: pins.node, RuntimeTrustSHA256: hash(trust), CertificateExpires: expires, Host: host, Helper: generation}, nil
	}
	err = w.withLockedProposal(ctx, data, a.opt, s, prior, rows, next, reviewed, &approval, observe, func(before *upgradeJournalSnapshot, verified upgradePlanEvidence, pins upgradeHistoryPins, settled upgradeReplayHistory) error {
		if pins.sourceWithoutCompat && client != nil || !a.support.allows(pins, verified, plan) {
			return ErrRecoveryRequired
		}
		p := verified.Installed
		// The locked proposal review has authenticated every row through the
		// challenged issuer head. Never substitute the journal receipt digest.
		if !pins.sourceWithoutCompat {
			// Reject an unapproved predecessor before beginning the stage
			// exchange. Check the complete handoff again after readiness.
			source := s.modernSource(pins.manifestSHA256)
			if client == nil || !source.eligible(pins, verified, plan) || !rollbackSelectorClear(upgradegrant.ReadRollbackSelector) {
				return ErrRecoveryRequired
			}
			client.local = a.operator.localStages
			original := a.operator.source
			now, clockErr := nodeHealthUsec()
			if client.local == nil || original.units != live.stageUnitsDigest() || original.process != live.process || original.invocation != live.helper.invocation || !live.helper.validInvocation() ||
				original.boot != live.bootID || original.generation != verified.Generation.SHA256() || original.reviewed != reviewed ||
				original.installation != p.Digest || p.Config.Runtime == nil || original.capacity != p.Config.Runtime.Capacity ||
				clockErr != nil || original.captured > now || original.captured < live.helper.changed || client.begin(ctx, original.boundDigest(next.Observation, a.operator.trust)) != nil {
				return ErrRecoveryRequired
			}
			if len(rows) == 0 || !a.operator.rollbackReady(ctx, verified.NodeID, reviewed, h.certificate) {
				return ErrRecoveryRequired
			}
			h.rollback = installedModernRollback{source, upgradeIssuerHead{len(rows), hash([]byte(rows[len(rows)-1]))}, a.operator.rollback}
			if !h.rollback.eligible(pins, verified, plan) {
				return ErrRecoveryRequired
			}
		}
		proof := upgradeHistoricalProof{upgradePlanEvidence: verified}
		if intact(ctx) != nil || checkUpgradeConfig(ctx, p, s.Initial) != nil || checkUpgradeOriginals(ctx, a.units, a.config, proof, s.Initial) != nil {
			return ErrRecoveryRequired
		}
		var originals upgradeFormScan
		if _, err := scanUpgradeOriginals(ctx, a.units, a.config, proof, s.Initial, &originals); err != nil || !matchesInstalledHead(before, live.process, originals, verified) {
			return ErrRecoveryRequired
		}
		if err := withPinnedUpgradeWorkspace(ctx, p, configRoot+"/smoke-profile.json", func(drain func(context.Context) error, stable func() bool) error {
			if !stable() {
				return ErrRecoveryRequired
			}
			return drain(ctx)
		}); err != nil {
			return err
		}
		current, err := observeRunningUpgrade(ctx, p, p.Agent.SHA256)
		if err != nil || current != live || !current.process.holdsFleet(ctx, lease.HeldBy) || intact(ctx) != nil {
			return ErrRecoveryRequired
		}
		stage, backups, err := prepareUpgradeRoots(ctx, data, intact, (*os.File).Sync)
		if err != nil {
			return ErrRecoveryRequired
		}
		defer stage.Close()
		defer backups.Close()
		after, err := scanUpgradeJournal(data, nil)
		if err != nil || !samePreparedJournal(before, after, stage.Name()) {
			return ErrRecoveryRequired
		}
		h.stageDir, h.backupRoot = stage, backups
		h.input = upgradeCompletionInput{support: a.support, initial: s.Initial, pins: pins, settled: settled, reviewed: reviewed}
		if !pins.sourceWithoutCompat {
			h.input.stageClock = client
		}
		return runInstalledForwardFreezeThen(ctx, data, a.freezeDir, a.units, a.config, next.Plan, after, verified, live.process, nil, intact, &h)
	})
	if err != nil {
		return zero, err
	}
	if !h.terminal.Valid() || intact(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	return h.terminal, nil
}

// Only creation of the previously absent empty staging directory may
// extend the settled inventory. The caller has pinned its descriptor.
func samePreparedJournal(before, after *upgradeJournalSnapshot, path string) bool {
	if before == nil || after == nil {
		return false
	}
	stamp, ok := after.stamps[path]
	if !ok || stamp.Ino == 0 {
		return false
	}
	if _, exists := before.stamps[path]; exists {
		return reflect.DeepEqual(before, after)
	}
	expected := *before
	expected.stamps = make(map[string]upgradeJournalStamp, len(before.stamps)+1)
	for key, value := range before.stamps {
		expected.stamps[key] = value
	}
	expected.stamps[path] = stamp
	return reflect.DeepEqual(&expected, after)
}

// The caller authenticates the full history. The latest full rollback
// binds the live service files and restored generation. Its final agent
// entry describes the retained candidate, so continue back to the last
// completion for the installed executable. Compact rollbacks carry no pins.
func matchesInstalledHead(before *upgradeJournalSnapshot, helper upgradeHelperProcess, forms upgradeFormScan, e upgradePlanEvidence) bool {
	restored := false
	for i := len(before.attempts) - 1; i >= 0; i-- {
		receipt, rollback, ok := decodeSettledReceipt(before.records[before.attempts[i]]["receipt.json"])
		if !ok {
			return false
		}
		if receipt.Outcome == "rolled_back" {
			if rollback != nil && !restored {
				if !matchesRestoredHead(rollback, helper, forms, e) {
					return false
				}
				restored = true
			}
			continue
		}
		if restored {
			return matchesCompletionAgent(receipt, helper.executable, e.Installed.Agent.SHA256)
		}
		return compareCompletionFiles(receipt, helper.executable, forms, e.Generation.SHA256(), e.Installed.Agent.SHA256) == nil
	}
	return true
}

func matchesRestoredHead(r *upgradegrant.RollbackReceipt, helper upgradeHelperProcess, forms upgradeFormScan, e upgradePlanEvidence) bool {
	c := r.Evidence
	if !helper.pinned() || helper.executable.Dev == 0 || helper.executable.Size != installedUpgradeAgentSize(e.Installed) ||
		helper.digest != e.Installed.Agent.SHA256 || helper.digest != e.Generation.HelperSHA256 ||
		r.RestoredCgroupInode != e.Generation.CgroupInode || c.ToGenerationSHA256 != e.Generation.SHA256() ||
		!matchesReceiptForms(c.Files, forms) {
		return false
	}
	for _, file := range c.Files {
		if file.Device == helper.executable.Dev && file.Inode == helper.executable.Ino {
			return false
		}
	}
	return c.Files[len(c.Files)-1].SHA256 != helper.digest
}
