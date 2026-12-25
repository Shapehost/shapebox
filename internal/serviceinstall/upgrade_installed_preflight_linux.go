package serviceinstall

import (
	"context"
	"os"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Supplied by an independent owner of the installed paths and service
// exclusion. A projection or a witness reply cannot establish that ownership.
type installedUpgradeAttempt struct {
	opt, units, config, freezeDir, source *os.File
	exclusive                             func(context.Context) error
	prepare                               prepareUpgradeHeartbeat
}

func (a installedUpgradeAttempt) run(ctx context.Context, path string, w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, next upgradeProposal, reviewed string, approval upgradeProjectionApproval) (upgradegrant.Terminal, error) {
	var zero upgradegrant.Terminal
	var plan upgradeJournalPlan
	var e upgradePlanEvidence
	if upgradeReviewExpired(ctx) || a.exclusive == nil || a.prepare == nil || a.source == nil || a.freezeDir == nil || rootPath(path, true) != nil || len(next.Observation) > 128<<10 || !canonicalUpgradeRecord(next.Plan, &plan) || hash([]byte(next.Plan)) != reviewed || decode([]byte(next.Observation), &e) != nil || e.Host.DataDir != path || e.Installed.Config.ResourceEnvelope || e.Generation.ResourceEnvelope != nil || e.Installed.Config.ResourcePolicy == nil || ValidatePlan(e.Installed) != nil {
		return zero, ErrRecoveryRequired
	}
	data, err := lockData(path)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer data.Close()
	intact := func(step context.Context) error {
		if upgradeReviewExpired(step) || a.exclusive(step) != nil || !rollbackRootMatches(a.opt, "/opt") || !rollbackRootMatches(a.units, TeardownUnitDir) || !rollbackRootMatches(a.config, configRoot) || !rollbackRootMatches(data, path) || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if intact(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	next.Clock = time.Now
	h := freezeHandoff{opt: a.opt, source: a.source, nodeConfig: []byte(s.Initial.NodeConfig), prepare: a.prepare}
	var live runningUpgradeUnits
	observe := func(step context.Context) (upgradeGenesisObservation, error) {
		var none upgradeGenesisObservation
		if intact(step) != nil {
			return none, ErrRecoveryRequired
		}
		p := e.Installed
		var err error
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
		if !ok || !cleanUpgradeStart(identity.state) || !upgradeAgentRecordAbsent(identity.state, upgradeReportMarkerName) || p.RuntimeTrust == nil {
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
		if err != nil || current != live || intact(step) != nil {
			return none, ErrRecoveryRequired
		}
		return upgradeGenesisObservation{NodeID: pins.node, RuntimeTrustSHA256: hash(trust), CertificateExpires: expires, Host: host, Helper: generation}, nil
	}
	err = w.withLockedProposal(ctx, data, a.opt, s, prior, rows, next, reviewed, &approval, observe, func(before *upgradeJournalSnapshot, verified upgradePlanEvidence, pins upgradeHistoryPins) error {
		p := verified.Installed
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
		if err != nil || current != live || intact(ctx) != nil {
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
		h.input = upgradeCompletionInput{initial: s.Initial, pins: pins}
		return runInstalledForwardFreezeThen(ctx, data, a.freezeDir, a.units, a.config, next.Plan, after, verified, live.process, nil, intact, &h)
	})
	if err != nil {
		return zero, err
	}
	if !h.terminal.Valid() {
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

// The initial receipt covers original files. After an upgrade, require
// the last successful receipt to bind the current executable and forms.
func matchesInstalledHead(before *upgradeJournalSnapshot, helper upgradeHelperProcess, forms upgradeFormScan, e upgradePlanEvidence) bool {
	for i := len(before.attempts) - 1; i >= 0; i-- {
		var receipt upgradeJournalReceipt
		if !canonicalUpgradeRecord(before.records[before.attempts[i]]["receipt.json"], &receipt) {
			return false
		}
		if receipt.Outcome == "rolled_back" {
			continue
		}
		return compareCompletionFiles(receipt, helper.executable, forms, e.Generation.SHA256(), e.Installed.Agent.SHA256) == nil
	}
	return true
}
