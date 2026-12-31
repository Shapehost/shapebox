package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The observer supplies the public leaf from the authenticated enrollment.
// No certificate or identity file can substitute for the owner's live pin.
func genesisCertificateExpiry(node string, enrolled [32]byte, ca, der []byte) (time.Time, error) {
	if !upgradeID.MatchString(node) || enrolled == ([32]byte{}) || len(der) == 0 || len(der) > nodepki.MaxPEMBytes || sha256.Sum256(der) != enrolled {
		return time.Time{}, ErrRecoveryRequired
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil || leaf.IsCA || len(leaf.URIs) != 1 || leaf.URIs[0] == nil || leaf.URIs[0].String() != "spiffe://shapebox/nodes/"+node ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		return time.Time{}, ErrRecoveryRequired
	}
	trust, err := nodepki.ParseNodeTrust(ca)
	if err != nil {
		return time.Time{}, ErrRecoveryRequired
	}
	member, ok := trust.IssuerOf(leaf)
	if !ok || member.Role != nodepki.NodeTrustActive || member.Certificate.NotAfter.Before(leaf.NotAfter) {
		return time.Time{}, ErrRecoveryRequired
	}
	roots := x509.NewCertPool()
	roots.AddCert(member.Certificate)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return time.Time{}, ErrRecoveryRequired
	}
	return leaf.NotAfter.UTC(), nil
}

// Prepare the issuer's private VerifyGenesis callback without acquiring DATA
// on a retry. The owner supplies a fresh observation, both directory pins,
// independent installation and enrollment pins and an explicit empty history.
// It excludes service, enrollment, path, trust and namespace changes until
// Close and cancels observer irrevocably on any gap, including during SQL.
func (in installedObservationInput) genesisVerifier(observer context.Context, pin upgradeGenesisPin, enrolledDER []byte) (func(context.Context) (upgradegrant.GenesisLease, error), error) {
	return in.prepareGenesis(observer, pin, enrolledDER, runningGenesis)
}

func (in installedObservationInput) prepareGenesis(observer context.Context, pin upgradeGenesisPin, enrolledDER []byte, sample func(context.Context, Plan) (upgradeGenesisObservation, error)) (func(context.Context) (upgradegrant.GenesisLease, error), error) {
	s := in.catalog
	i := s.Initial
	if upgradeReviewExpired(observer) || sample == nil || in.protected == nil || in.stages != nil ||
		in.state.data == nil || in.state.agent == nil || len(in.ca) == 0 || len(in.ca) > nodepki.MaxPEMBytes ||
		in.witness.Fetch == nil || len(in.witness.Key) != ed25519.PublicKeySize || !s.boundedPins() || s.Fetch == nil || s.firstReportSHA256 != "" ||
		in.rows == nil || len(in.rows) != 0 || in.prior != pin.Head || !upgradeID.MatchString(pin.NodeID) || pin.NodeID != s.NodeID ||
		len(i.Plan) > maxJSON || len(i.Completion) > maxJSON || len(i.NodeConfig) > maxJSON || len(i.RuntimeTrust) > maxJSON ||
		hash([]byte(i.Completion)) != pin.InstallReceiptSHA256 || pin.Head != initialUpgradeIssuerHead(pin.NodeID, pin.InstallReceiptSHA256) {
		return nil, ErrRecoveryRequired
	}
	end, ok := observer.Deadline()
	if !ok || end.After(time.Now().Add(30*time.Second)) {
		return nil, ErrRecoveryRequired
	}
	p, err := ParsePlan([]byte(i.Plan))
	var trust runtimeTrustDocument
	if err != nil || p.Config.Runtime == nil || p.RuntimeTrust == nil || hash(in.ca) != p.NodeCA.SHA256 ||
		decode([]byte(i.RuntimeTrust), &trust) != nil || trust.NodeID != pin.NodeID || trust.PublicKey != pin.ExecutionPublicKey ||
		hash([]byte(i.RuntimeTrust)) != p.RuntimeTrust.SHA256 {
		return nil, ErrRecoveryRequired
	}
	done, err := DecodeInstallCompletion(p, []byte(i.Completion))
	if err != nil || upgradeReviewExpired(observer) {
		return nil, ErrRecoveryRequired
	}
	expires, err := genesisCertificateExpiry(pin.NodeID, in.enrolled, in.ca, enrolledDER)
	if err != nil || !expires.After(time.Now().Add(30*time.Minute)) || upgradeReviewExpired(observer) {
		return nil, ErrRecoveryRequired
	}
	in = in.cloneTrust()
	var used atomic.Bool
	return func(parent context.Context) (upgradegrant.GenesisLease, error) {
		if !used.CompareAndSwap(false, true) || upgradeReviewExpired(parent) || upgradeReviewExpired(observer) {
			return nil, ErrRecoveryRequired
		}
		if _, ok := parent.Deadline(); !ok {
			return nil, ErrRecoveryRequired
		}
		ctx, cancel := context.WithDeadline(parent, end)
		stop := context.AfterFunc(observer, cancel)
		finish := func() { stop(); cancel() }
		guard := func(step context.Context) bool {
			return !upgradeReviewExpired(step) && !upgradeReviewExpired(observer) && in.protected(step) == nil &&
				!upgradeReviewExpired(step) && !upgradeReviewExpired(observer) && rootPath(p.Snapshot.DataDir, true) == nil &&
				in.state.intactInstallation(p, p.Snapshot, false)
		}
		if !guard(ctx) {
			finish()
			return nil, ErrRecoveryRequired
		}
		// Never pass a borrowed observer descriptor to the consuming lease.
		data, err := lockData(p.Snapshot.DataDir)
		if err != nil {
			finish()
			return nil, ErrRecoveryRequired
		}
		owner := &upgradeGenesisDataLock{data: data}
		// The agent owns its state lock while running. Check metadata
		// only. A changed identity needs an entirely fresh observation.
		identity := func(step context.Context) (upgradeJournalStamp, error) {
			if !guard(step) {
				return upgradeJournalStamp{}, ErrRecoveryRequired
			}
			state, _, ok := upgradeAgentLockParent(in.state.agent)
			if !ok || state.Dev != done.State.Device || state.Ino != done.State.Inode {
				return upgradeJournalStamp{}, ErrRecoveryRequired
			}
			return upgradeIdentityStamp(in.state.agent)
		}
		var before upgradeJournalStamp
		probe := upgradeGenesisProbe{Clock: time.Now, Observe: func(step context.Context) (upgradeGenesisObservation, error) {
			stamp, err := identity(step)
			if err != nil {
				return upgradeGenesisObservation{}, ErrRecoveryRequired
			}
			before = stamp
			o, err := sample(step, p)
			o.NodeID, o.CertificateExpires = pin.NodeID, expires
			return o, err
		}}
		owner.confirm = func(step context.Context) error {
			current, err := identity(step)
			if err != nil || current != before {
				return ErrRecoveryRequired
			}
			return nil
		}
		lease, err := in.witness.leaseLockedGenesis(ctx, owner, in.catalog, pin, in.rows, probe)
		if err != nil {
			finish()
			return nil, ErrRecoveryRequired
		}
		l := &installedGenesisLease{lease, observer, finish}
		if _, ok := l.Evidence(); !ok {
			l.Close()
			return nil, ErrRecoveryRequired
		}
		return l, nil
	}, nil
}

// Check loss synchronously too. Scheduling the cancellation callback can
// lag behind a signing check. Never drop DATA until the caller closes.
type installedGenesisLease struct {
	upgradegrant.GenesisLease
	observer context.Context
	finish   context.CancelFunc
}

func (l *installedGenesisLease) Evidence() (upgradegrant.GenesisEvidence, bool) {
	p, ok := l.GenesisLease.Evidence()
	if !ok || upgradeReviewExpired(l.observer) {
		l.finish()
		return upgradegrant.GenesisEvidence{}, false
	}
	return p, true
}

func (l *installedGenesisLease) Close() {
	l.finish()
	l.GenesisLease.Close()
}

func runningGenesis(ctx context.Context, p Plan) (out upgradeGenesisObservation, err error) {
	if upgradeReviewExpired(ctx) || p.Config.Runtime == nil || p.RuntimeTrust == nil || requireCurrentUnits(ctx, p, showUpgradeReload) != nil {
		return upgradeGenesisObservation{}, ErrRecoveryRequired
	}
	fleet, err := hostruntime.PinFleetHandoff(p.Config.Runtime.Capacity)
	if err != nil {
		return upgradeGenesisObservation{}, ErrRecoveryRequired
	}
	defer func() {
		if fleet.Close() != nil {
			out, err = upgradeGenesisObservation{}, ErrRecoveryRequired
		}
	}()
	live, err := observeRunningUpgrade(ctx, p, p.Agent.SHA256)
	if err != nil || !live.node.validInvocation() || !live.helper.validInvocation() {
		return upgradeGenesisObservation{}, ErrRecoveryRequired
	}
	g, err := runningHelperGeneration(ctx, live.process.pid)
	if err != nil || !g.Valid() || g.Generation.BootID != live.bootID || g.Generation.CgroupDevice != live.cgroupDevice || g.Generation.CgroupInode != live.cgroupInode {
		return upgradeGenesisObservation{}, ErrRecoveryRequired
	}
	if _, err := readPinned(Pin{configRoot + "/node-ca.pem", p.NodeCA.SHA256}, nodepki.MaxPEMBytes); err != nil {
		return upgradeGenesisObservation{}, ErrRecoveryRequired
	}
	trust, err := readPinned(Pin{configRoot + "/runtime-trust.json", p.RuntimeTrust.SHA256}, maxJSON)
	if err != nil {
		return upgradeGenesisObservation{}, ErrRecoveryRequired
	}
	host, err := installer.Observe(ctx, p.Config.Installer)
	if err != nil {
		return upgradeGenesisObservation{}, ErrRecoveryRequired
	}
	current, err := observeRunningUpgrade(ctx, p, p.Agent.SHA256)
	if err != nil || current != live || !current.process.holdsFleet(ctx, fleet.HeldBy) || !fleet.Intact() || upgradeReviewExpired(ctx) {
		return upgradeGenesisObservation{}, ErrRecoveryRequired
	}
	return upgradeGenesisObservation{Host: host, Helper: g, RuntimeTrustSHA256: hash(trust)}, nil
}
