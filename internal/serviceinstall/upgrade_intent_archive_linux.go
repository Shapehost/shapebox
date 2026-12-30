package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// The independent owner supplies a separate persistent directory and a
// dedicated custodian connection. No path, role or time comes from the child.
type upgradeIntentArchive struct {
	dir   *os.File
	pin   IntentPinClient
	owner string // occupied slot commitment, derived under the service owner lock
}

// This is a reservation, not evidence that intent was ever appended. Keep
// the entire observation and trust inputs out of the local record.
type reservedUpgradeIntent struct {
	Version                 int
	Node, Plan, Admission   string
	Observation, Historical string
	At                      time.Time
}

const reservedIntentLimit = 1024

func (a upgradeIntentArchive) valid() bool {
	return a.dir != nil && a.pin.Open != nil && upgradeID.MatchString(a.pin.Node) &&
		len(a.pin.Plan) == 64 && validHash(a.pin.Plan) && (a.owner == "" || validHash(a.owner))
}

func (a upgradeIntentArchive) provisioned(scope upgradeLaunchScope, owner *os.File) bool {
	var st unix.Stat_t
	return a.separate(scope, owner) &&
		unix.Fstatat(int(a.dir.Fd()), a.pin.Plan+".intent", &st, unix.AT_SYMLINK_NOFOLLOW) == unix.ENOENT
}

func (a upgradeIntentArchive) separate(scope upgradeLaunchScope, owner *os.File) bool {
	if a.owner != "" || !a.valid() || owner == nil || a.pin.Node != scope.node || a.pin.Plan != scope.reviewed ||
		a.dir.Name() == scope.dataDir || strings.HasPrefix(a.dir.Name(), scope.dataDir+"/") {
		return false
	}
	dir, ok := ownerDirectoryStamp(a.dir)
	other, held := ownerDirectoryStamp(owner)
	var fs unix.Statfs_t
	fd := int(a.dir.Fd())
	return ok && held && (dir.Dev != other.Dev || dir.Ino != other.Ino) &&
		(dir.Dev != scope.data.DataDevice || dir.Ino != scope.data.DataInode) &&
		unix.Fstatfs(fd, &fs) == nil && uint32(fs.Type) != unix.TMPFS_MAGIC && uint32(fs.Type) != unix.RAMFS_MAGIC
}

// Bind the exact file identity as well as the bytes. A copied file must
// not reestablish continuity after a restart.
func (a upgradeIntentArchive) commitment(raw []byte, stamp retirementStamp) string {
	id, err := json.Marshal(upgradeJournalStamp{stamp.dev, stamp.ino, stamp.changed, stamp.size})
	if err != nil {
		return ""
	}
	base := hash([]byte("shapebox/upgrade-intent/v1\x00" + hash(id) + hash(raw)))
	if a.owner == "" {
		return base
	}
	// Owner-bound readers never try the standalone commitment on failure.
	return hash([]byte("shapebox/upgrade-owner-intent/v1\x00" + a.owner + base))
}

func (a upgradeIntentArchive) retain(ctx context.Context, scope upgradeLaunchScope, admission string, at time.Time, historical string, syncFile func(*os.File) error) error {
	if !a.valid() || a.pin.Node != scope.node || a.pin.Plan != scope.reviewed || !validHash(admission) ||
		!validHash(scope.observation) || at.IsZero() || at.Location() != time.UTC || at.After(time.Now()) ||
		!at.Before(scope.forward) || len(historical) == 0 || len(historical) > 128<<10 || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	var proof upgradeHistoricalProof
	if decode([]byte(historical), &proof) != nil || proof.NodeID != scope.node || proof.IntentTime != at {
		return ErrRecoveryRequired
	}
	original, err := json.Marshal(proof.upgradePlanEvidence)
	canonical, check := json.Marshal(proof)
	if err != nil || hash(original) != scope.observation || check != nil || string(canonical) != historical {
		return ErrRecoveryRequired
	}
	record := reservedUpgradeIntent{1, scope.node, scope.reviewed, admission, scope.observation, hash([]byte(historical)), at}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > reservedIntentLimit {
		return ErrRecoveryRequired
	}
	stamp, err := publishPrivateObservation(ctx, a.dir, record.Plan+".intent", reservedIntentLimit, syncFile, func(f *os.File) error {
		n, err := f.Write(raw)
		if err != nil || n != len(raw) {
			return ErrRecoveryRequired
		}
		return nil
	})
	if err != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	digest := a.commitment(raw, stamp)
	if err := a.pin.Publish(ctx, digest); err != nil {
		return ErrRecoveryRequired
	}
	got, err := a.load(ctx)
	if err != nil || got != record || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

// Always challenge the custodian on both sides of the protected read.
// Neither a missing pin nor a lost publication reply permits republishing.
func (a upgradeIntentArchive) load(ctx context.Context) (reservedUpgradeIntent, error) {
	var zero, record reservedUpgradeIntent
	if !a.valid() || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	before, err := retirementOpened(a.dir, true)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	digest, err := a.pin.Current(ctx)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	name := a.pin.Plan + ".intent"
	var raw []byte
	stamp, err := readPrivateEntry(a.dir, before.dev, name, false, reservedIntentLimit, func(f *os.File, size int64) error {
		raw = make([]byte, size)
		if _, err := io.ReadFull(f, raw); err != nil || !canonicalUpgradeRecord(string(raw), &record) ||
			record.Version != 1 || record.Node != a.pin.Node || record.Plan != a.pin.Plan || !validHash(record.Admission) ||
			!validHash(record.Observation) || !validHash(record.Historical) || record.At.IsZero() ||
			record.At.Location() != time.UTC || record.At.After(time.Now()) || upgradeReviewExpired(ctx) ||
			f.Sync() != nil || a.dir.Sync() != nil {
			return ErrRecoveryRequired
		}
		return nil
	})
	if err != nil || a.commitment(raw, stamp) != digest {
		return zero, ErrRecoveryRequired
	}
	again, err := a.pin.Current(ctx)
	named, lookup := privateEntryNamed(a.dir, name, false, reservedIntentLimit)
	after, statErr := retirementOpened(a.dir, true)
	if err != nil || again != digest || lookup != nil || named != stamp || statErr != nil || before != after || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return record, nil
}

// The reviewer independently supplies the original admission commitment,
// canonical observation, node, plan, signed histories and protected roots.
// Keep DATA locked throughout. A reservation alone cannot show an intent,
// authorize a restart, or settle or release the owner's pending attempt.
func (w upgradeIssuerWitness) reviewReservedReleasesLocked(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, observation, admission string, a upgradeIntentArchive) (upgradeDisposition, bool, error) {
	refuse := func() (upgradeDisposition, bool, error) {
		return upgradeRetainUnknown, false, ErrRecoveryRequired
	}
	if data == nil || opt == nil || !a.valid() || a.pin.Node != s.NodeID || a.pin.Plan != reviewed ||
		len(admission) != 64 || !validHash(admission) || len(observation) > 128<<10 || upgradeReviewExpired(ctx) ||
		len(w.Key) != ed25519.PublicKeySize || !s.boundedPins() || rows == nil || len(rows) > 1024 {
		return refuse()
	}
	// Detach mutable trust before opening the first custody connection.
	w.Key = slices.Clone(w.Key)
	s = s.clonePins()
	rows = slices.Clone(rows)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	reservation, err := a.reservation(ctx, data, observation, admission)
	if err != nil {
		return refuse()
	}
	releases := &interruptedReleases{opt: opt, confirmIntent: reservation.confirm}
	disposition, _, err := w.reviewInterruption(ctx, data, s, prior, rows, reviewed, reservation.historical, nil, releases, false)
	if err != nil {
		return refuse()
	}
	return disposition, releases.present, nil
}

// Both diagnostic paths recover the original time from independent
// custody. Each must confirm it again after verifying signed history.
type reservedReview struct {
	historical string
	confirm    func(context.Context) error
}

func (a upgradeIntentArchive) reservation(ctx context.Context, data *os.File, observation, admission string) (reservedReview, error) {
	refuse := func() (reservedReview, error) { return reservedReview{}, ErrRecoveryRequired }
	if data == nil || !a.valid() || len(observation) > 128<<10 || !validHash(admission) || upgradeReviewExpired(ctx) {
		return refuse()
	}
	root, err := lockedUpgradeDataStamp(data)
	if err != nil {
		return refuse()
	}
	// A held descriptor can still read a renamed directory. Keep the
	// protected name and mount bound across both custody challenges.
	archive, ok := ownerDirectoryStamp(a.dir)
	if !ok || (archive.Dev == root.Dev && archive.Ino == root.Ino) {
		return refuse()
	}
	intact := func() bool {
		now, ok := ownerDirectoryStamp(a.dir)
		return ok && now == archive
	}
	first, err := a.load(ctx)
	current, check := lockedUpgradeDataStamp(data)
	if check != nil || current != root || !intact() {
		return refuse()
	}
	var evidence upgradePlanEvidence
	if err != nil || first.Admission != admission || first.Observation != hash([]byte(observation)) ||
		decode([]byte(observation), &evidence) != nil || evidence.NodeID != a.pin.Node {
		return refuse()
	}
	canonical, err := json.Marshal(evidence)
	if err != nil || string(canonical) != observation {
		return refuse()
	}
	raw, err := json.Marshal(upgradeHistoricalProof{upgradePlanEvidence: evidence, IntentTime: first.At})
	if err != nil || hash(raw) != first.Historical {
		return refuse()
	}
	return reservedReview{historical: string(raw), confirm: func(step context.Context) error {
		last, err := a.load(step)
		if err != nil || last != first || !intact() {
			return ErrRecoveryRequired
		}
		return nil
	}}, nil
}
