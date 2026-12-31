//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"encoding/json"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// ins01LaunchTimeline belongs solely to the direct parent. Bind the first
// observer seen under a stage guard to the retained owner claim. Reading
// its final timeline is independent of the child and never happens from a
// guard callback. In particular a returned proposal cannot supply a clock.
type ins01LaunchTimeline struct {
	draft   *ins01LaunchDraft
	root    *os.File
	pin     upgradeOwnerPin
	archive upgradeIntentArchive
	trust   string
	guard   func(context.Context, bool) error
	stage   atomic.Pointer[stageObserver]
	slot    atomic.Pointer[ownerAttempt]
	record  atomic.Pointer[reservedUpgradeIntent]
	failed  atomic.Bool
}

func (t *ins01LaunchTimeline) holds(ctx context.Context) bool {
	if t == nil || t.failed.Load() || t.draft == nil || t.root == nil || t.pin.occupied == nil || !t.pin.occupied.Load() ||
		upgradeReviewExpired(ctx) || !time.Now().Before(t.draft.scope.forward) || !validHash(t.trust) {
		return false
	}
	dir, ok := ownerDirectoryStamp(t.root)
	if !ok || dir != t.pin.dir {
		return false
	}
	fd, err := openOwnerFile(t.root, upgradeOwnerLockName, unix.O_PATH)
	if err != nil {
		return false
	}
	file, ok := ownerFileStamp(fd, 0)
	if unix.Close(fd) != nil || !ok || file != t.pin.file {
		return false
	}
	expected := t.draft.scope.ownerRecord(t.trust, t.pin.dir, t.pin.file, t.pin.empty)
	if len(expected) == 0 {
		return false
	}
	stamp, ok := readOwnerAttempt(t.root, string(expected))
	if !ok || stamp.Dev != t.pin.empty.Dev || stamp.Ino != t.pin.empty.Ino || stamp == t.pin.empty {
		return false
	}
	current := ownerAttempt{stamp: stamp, raw: string(expected)}
	t.slot.CompareAndSwap(nil, &current)
	return *t.slot.Load() == current && !t.failed.Load() && !upgradeReviewExpired(ctx)
}

func (t *ins01LaunchTimeline) protect(ctx context.Context, stopped bool) error {
	if t == nil || ctx == nil {
		return ErrRecoveryRequired
	}
	o, _ := ctx.Value(stageGuardKey{}).(*stageObserver)
	if !t.holds(ctx) || t.guard == nil || o == nil || o.failed.Load() || o.reviewed != t.draft.reviewed ||
		o.state != t.draft.in.state || o.roots == nil || *o.roots != t.draft.in.roots || o.initial != (upgradeInitialInstall{Plan: t.draft.in.catalog.Initial.Plan, HelperPreflight: t.draft.in.catalog.Initial.HelperPreflight}) ||
		t.guard(ctx, stopped) != nil || !t.holds(ctx) {
		t.failed.Store(true)
		return ErrRecoveryRequired
	}
	t.stage.CompareAndSwap(nil, o)
	if t.stage.Load() != o || t.failed.Load() {
		t.failed.Store(true)
		return ErrRecoveryRequired
	}
	return nil
}

// The separate custodial pin covers the original slot, exact file bytes
// and inode. Reopen it for both observations, before and after the operator.
func (t *ins01LaunchTimeline) intent(ctx context.Context) (time.Time, error) {
	if !t.holds(ctx) || t.stage.Load() == nil || t.stage.Load().failed.Load() || !t.draft.in.roots.intact() ||
		!t.archive.separate(t.draft.scope, t.root) || t.draft.in.protected(ctx) != nil {
		return time.Time{}, ErrRecoveryRequired
	}
	copy := t.archive
	copy.owner = t.slot.Load().commitment()
	if !validHash(copy.owner) {
		return time.Time{}, ErrRecoveryRequired
	}
	r, err := copy.load(ctx)
	s := t.draft.scope
	if err != nil || r.Admission != hash(s.admissionTicket(t.trust)) || r.Observation != s.observation ||
		r.Node != s.node || r.Plan != s.reviewed || !r.At.Before(s.forward) {
		return time.Time{}, ErrRecoveryRequired
	}
	raw, err := json.Marshal(upgradeHistoricalProof{upgradePlanEvidence: t.stage.Load().evidence, IntentTime: r.At})
	if err != nil || hash(raw) != r.Historical || !t.holds(ctx) || !t.archive.separate(s, t.root) || t.draft.in.protected(ctx) != nil {
		return time.Time{}, ErrRecoveryRequired
	}
	t.record.CompareAndSwap(nil, &r)
	if *t.record.Load() != r || t.failed.Load() || upgradeReviewExpired(ctx) {
		return time.Time{}, ErrRecoveryRequired
	}
	return r.At, nil
}

// The release signal follows the restored helper check. The earlier
// boundary merely begins the start and is not sufficient for this proof.
func (t *ins01LaunchTimeline) restart(ctx context.Context) (time.Time, error) {
	if !t.holds(ctx) || t.record.Load() == nil || t.stage.Load() == nil {
		return time.Time{}, ErrRecoveryRequired
	}
	o, r := t.stage.Load(), t.record.Load()
	result, err := o.wait(ctx, t.draft.reviewed)
	if err != nil || !t.holds(ctx) || result.journal == nil || len(result.journal.attempts) != 1 || len(result.times) != 9 ||
		!result.times[0].Equal(r.At) || hash([]byte(result.historical)) != r.Historical || result.helperFrom == 0 {
		return time.Time{}, ErrRecoveryRequired
	}
	dir := "0001-" + t.draft.reviewed
	records := result.journal.records[dir]
	at := result.times[len(result.times)-1]
	if result.journal.attempts[0] != dir || len(records) != 10 || records["helper_started.json"] == "" || records["rollback_intent.json"] == "" ||
		at.Location() != time.UTC || at.Before(r.At) || at.After(time.Now()) || !at.Before(t.draft.scope.forward) || !t.holds(ctx) {
		return time.Time{}, ErrRecoveryRequired
	}
	return at, nil
}
