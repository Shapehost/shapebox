package serviceinstall

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"os"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The supervised writer and read-only verifier share the serialized
// evidence, not the authority to change an installation. The original
// checkpoint and decision pins must be retained outside the node.
const rebootLimit = 384 << 10
const rebootFile = "swapped.json"

type rebootSwapStop struct {
	Plan, Authorization, Generation, LastStage string
	Stage                                      string
	Count                                      int
	Signal                                     int `json:",omitempty"`
}

func (r rebootSwapStop) valid() bool {
	return (r.Signal == 0 || r.Signal == int(syscall.SIGKILL)) && r.Stage == "swapped" && r.Count == 7 && validHash(r.Plan) && validHash(r.Authorization) && validHash(r.Generation) && validHash(r.LastStage)
}

type rebootBaseline struct {
	Sequence, Epoch                   int64
	HeartbeatAt, CapturedAt           time.Time
	CapabilitiesSHA256, BindingSHA256 string
}

// Historical verification has the pinned checkpoint, not access to the
// control-plane database. The live observer also checks the schema binding.
func (b rebootBaseline) within(expires time.Time) bool {
	return b.Sequence > 0 && b.Sequence < math.MaxInt64 && b.Epoch > 0 && b.Epoch < math.MaxInt64 &&
		!b.HeartbeatAt.IsZero() && b.HeartbeatAt.Location() == time.UTC && b.CapturedAt.Location() == time.UTC &&
		!b.CapturedAt.Before(b.HeartbeatAt) && b.CapturedAt.Before(b.HeartbeatAt.Add(2*time.Minute)) &&
		b.CapturedAt.Before(expires) && validHash(b.CapabilitiesSHA256) && validHash(b.BindingSHA256)
}

type rebootFilePins struct {
	Backups, Live  [5]upgradeJournalStamp
	Config         upgradeJournalStamp
	Parents        [3]upgradeJournalStamp
	Source, Target [2]upgradeJournalStamp
}

type rebootCheckpoint struct {
	Version                          int
	Stop                             rebootSwapStop
	Historical, Trust, Owner, Issuer string
	OwnerStamp                       upgradeJournalStamp
	Intent                           reservedUpgradeIntent
	Times                            [7]time.Time
	Stamps                           map[string]upgradeJournalStamp
	Files                            rebootFilePins
	Agent, Identity                  upgradeJournalStamp
	IdentitySHA256                   string
	Certificate                      [32]byte
	InitialPlan, Preflight           string
	PreviousHelper, PreviousNode     string
	Baseline                         rebootBaseline
}

func readRebootEntry(dir *os.File, name string, max int64) ([]byte, retirementStamp, error) {
	var raw []byte
	d, ok := ownerDirectoryStamp(dir)
	if !ok || !rollbackRootMatches(dir, dir.Name()) {
		return nil, retirementStamp{}, ErrRecoveryRequired
	}
	st, err := readPrivateEntry(dir, d.Dev, name, false, max, func(f *os.File, size int64) error {
		if size < 1 || size > max {
			return ErrRecoveryRequired
		}
		var err error
		raw, err = io.ReadAll(io.LimitReader(f, size+1))
		if err != nil || int64(len(raw)) != size {
			return ErrRecoveryRequired
		}
		return nil
	})
	if err != nil || !rollbackRootMatches(dir, dir.Name()) {
		return nil, retirementStamp{}, ErrRecoveryRequired
	}
	return raw, st, nil
}

type rebootDecision struct {
	Checkpoint, OperatorIntent, Plan, PreviousBootID, BootID, Decision string
}

func (q rebootDecision) valid() bool {
	if !validHash(q.Checkpoint) || !validHash(q.OperatorIntent) || !validHash(q.Plan) || !validHash(q.Decision) ||
		q.Checkpoint == q.OperatorIntent || q.Checkpoint == q.Plan || q.Plan == q.OperatorIntent ||
		!bootPattern.MatchString(q.PreviousBootID) || !bootPattern.MatchString(q.BootID) || q.PreviousBootID == q.BootID {
		return false
	}
	return q.Decision == q.digest()
}

func (q rebootDecision) digest() string {
	const domain = "shapebox/ins01-reboot-rollback/v1\x00"
	return hash([]byte(domain + q.Checkpoint + q.OperatorIntent + q.Plan + q.PreviousBootID + q.BootID))
}

// The witness includes a plan, the public historical observation and every
// file stamp. Its constituent documents have independent bounds. Keep the
// smaller, single-record journal limit unchanged.
func canonicalRebootDocument(raw []byte, limit int, dst any) bool {
	if len(raw) == 0 || len(raw) > limit || decode(raw, dst) != nil {
		return false
	}
	b, err := json.Marshal(dst)
	return err == nil && bytes.Equal(raw, b)
}

// Reproduce the original owner's exact bytes using the historical clock.
// Do not call installedLaunchScope here: an expired launch must stay expired.
func (c rebootCheckpoint) matchesOrigin(q rebootDecision, p upgradeHistoricalProof, a ownerAttemptRecord, now time.Time) bool {
	if c.Version != 1 || !c.Stop.valid() || c.Stop.Signal != 9 || c.Stop.Plan != q.Plan || c.Stop.Generation != p.Generation.SHA256() ||
		c.Certificate == ([32]byte{}) || !validHash(c.IdentitySHA256) || !validHash(c.Trust) ||
		!upgradegrant.ValidServiceInvocation(c.PreviousHelper) || !upgradegrant.ValidServiceInvocation(c.PreviousNode) || c.PreviousHelper == c.PreviousNode ||
		p.Generation.BootID != q.PreviousBootID || p.Host.DataIdentity().BootID != q.PreviousBootID || p.Host.DataDir != p.Installed.Config.Installer.DataDir ||
		p.Installed.Forwarding != nil || p.Installed.Config.ResourceEnvelope ||
		p.Generation.HelperSHA256 != p.Installed.Agent.SHA256 || p.IntentTime != c.Times[0] || !now.Before(p.CertificateExpires) || len(p.Consumed) != 0 ||
		!a.Forward.Add(upgradeCleanupGrace).Equal(a.Until) || c.OwnerStamp.Dev != a.Slot.Dev || c.OwnerStamp.Ino != a.Slot.Ino {
		return false
	}
	for i, stamp := range c.Times {
		if stamp.IsZero() || stamp.Location() != time.UTC || stamp.After(now) || !stamp.Before(a.Forward) || i > 0 && stamp.Before(c.Times[i-1]) {
			return false
		}
	}
	raw, err := json.Marshal(p.upgradePlanEvidence)
	if err != nil {
		return false
	}
	scope := upgradeLaunchScope{reviewed: q.Plan, boot: q.PreviousBootID, installation: p.Installed.Digest, node: p.NodeID,
		generation: c.Stop.Generation, dataDir: p.Host.DataDir, observation: hash(raw), data: p.Host.DataIdentity(), forward: a.Forward, until: a.Until}
	units := installationUnits(p.Installed)
	if copy(scope.units[:], units) != len(units) || c.Owner != string(scope.ownerRecord(c.Trust, a.Directory, a.Lock, a.Slot)) {
		return false
	}
	return c.Intent == (reservedUpgradeIntent{1, p.NodeID, q.Plan, a.Admission, scope.observation, hash([]byte(c.Historical)), p.IntentTime})
}

func (c rebootCheckpoint) matchesIntent(dir *os.File, q rebootDecision) bool {
	if !q.valid() || c.Stop.Plan != q.Plan {
		return false
	}
	raw, st, err := readRebootEntry(dir, q.Plan+".intent", reservedIntentLimit)
	var record reservedUpgradeIntent
	slot := ownerAttempt{stamp: c.OwnerStamp, raw: c.Owner}
	archive := upgradeIntentArchive{owner: slot.commitment()}
	return err == nil && validHash(archive.owner) && canonicalUpgradeRecord(string(raw), &record) && record == c.Intent &&
		archive.commitment(raw, st) == q.OperatorIntent
}
