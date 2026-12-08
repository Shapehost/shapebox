//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// refusalPrepare runs one hooked preparation of c under a fresh request.
func refusalPrepare(f *PersistentFleet, c CheckpointResumeRetirementCommand, window time.Duration, hook func(string) error) (CheckpointResumeRetirementPreparationRequest, CheckpointResumeRetirementPreparation, error) {
	now := time.Now().UTC()
	q := CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(window)}
	p, e := f.prepareCheckpointResumeRetirementHooked(context.Background(), q, func(CheckpointResumeRetirementPolicy) bool { return true }, func(context.Context, Profile) (checkpoint.Compatibility, error) {
		return c.Resume.CurrentCompatibility, nil
	}, hook)
	return q, p, e
}

// refusedCommand derives, from the fixture's correct command c, a command of
// another retirement operation for the same attempt that the helper refuses
// for reason.
func refusedCommand(t *testing.T, c CheckpointResumeRetirementCommand, reason string) CheckpointResumeRetirementCommand {
	t.Helper()
	bad := c
	bad.OperationID = strings.Repeat("7", 32)
	switch reason {
	case ResumeRetirementRefusedOwnership:
		exit := *c.ExpectedOwnership.SourceExit
		exit.ReceiptSHA256 = strings.Repeat("c", 64)
		bad.ExpectedOwnership.SourceExit = &exit
	case ResumeRetirementRefusedPolicy:
		bad.HistoricalHelperSHA256 = strings.Repeat("d", 64)
	default:
		t.Fatal("reason", reason)
	}
	if !bad.Valid() {
		t.Fatal("refused command fixture invalid", reason)
	}
	return bad
}

// retirementRefusalState is everything a refusal must leave untouched: the
// staged attempt copy, the protected ownership record and the absence of any
// retirement history of the attempt.
func retirementRefusalState(t *testing.T, f *PersistentFleet, c CheckpointResumeRetirementCommand) string {
	t.Helper()
	source := filepath.Join(f.dir, c.Resume.Manifest.Source.DiskOwnerOperationID)
	id := c.Resume.Identity.OperationID
	staged, e := os.ReadFile(filepath.Join(source, "persistent-disks", id, "partial-memory.bin"))
	if e != nil {
		t.Fatal("staged copy", e)
	}
	owner, e := os.ReadFile(filepath.Join(source, "checkpoint-artifacts", c.Resume.Manifest.CheckpointID, checkpoint.StateFileName))
	if e != nil {
		t.Fatal("ownership", e)
	}
	if retirementHistoryAbsent(source, id) != nil {
		t.Fatal("refusal left retirement history")
	}
	return string(staged) + "\x00" + string(owner)
}

func refusalFile(f *PersistentFleet, c CheckpointResumeRetirementCommand) string {
	return filepath.Join(f.dir, c.Resume.Manifest.Source.DiskOwnerOperationID, resumeRetirementRefusalFamily, c.OperationID+".json")
}

// CKP-103 crash points around the durable refusal. Before the receipt is
// published nothing durable exists and the next preparation stamps a fresh
// refusal under its own request; once it is published, lookup finds it and
// every later preparation replays it unchanged with the helper-set marker.
// The attempt's copy and ownership are untouched throughout, and the
// corrected command of the same attempt then prepares and retires.
func TestRetirementRefusalDurableReceiptCrashPoints(t *testing.T) {
	for _, reason := range []string{ResumeRetirementRefusedOwnership, ResumeRetirementRefusedPolicy} {
		for _, boundary := range []string{"none", "before_refusal_time", "refusal_stamped", "refusal_published"} {
			t.Run(reason+"/"+boundary, func(t *testing.T) {
				f, c := claimedRetirementFleetFixture(t)
				bad := refusedCommand(t, c, reason)
				before := retirementRefusalState(t, f, c)
				stop := errors.New("simulated loss at boundary")
				q, _, e := refusalPrepare(f, bad, 2*time.Minute, func(point string) error {
					if point == boundary {
						return stop
					}
					return nil
				})
				durable := boundary == "none" || boundary == "refusal_published"
				var refused *CheckpointResumeRetirementRefusedError
				if boundary == "none" {
					if !errors.As(e, &refused) || refused.Refusal.ExistingResultSHA256 != "" || !refused.Refusal.Result.StampedUnder(q) || refused.Refusal.Result.Reason != reason {
						t.Fatalf("fresh refusal: %v", e)
					}
					if !errors.Is(e, ErrRecoveryRequired) {
						t.Fatal("refusal is not a recovery-required preparation error")
					}
				} else if !errors.Is(e, stop) || errors.As(e, &refused) {
					t.Fatalf("boundary %s not reached: %v", boundary, e)
				}
				if len(f.resumeRetirementSessions) != 0 {
					t.Fatal("refusal left a preparation session")
				}
				found, ok, e := f.LookupCheckpointResumeRetirementRefusal(context.Background(), bad)
				if e != nil || ok != durable || ok && !found.StampedUnder(q) {
					t.Fatalf("lookup after %s: found=%v err=%v", boundary, ok, e)
				}
				if _, e = os.Lstat(refusalFile(f, bad)); os.IsNotExist(e) == durable {
					t.Fatal("refusal file presence", e)
				}
				// The next delivery's preparation.
				q2, _, e := refusalPrepare(f, bad, 2*time.Minute, nil)
				if !errors.As(e, &refused) {
					t.Fatalf("second preparation: %v", e)
				}
				if durable {
					if !refused.Refusal.Replayed() || refused.Refusal.Result.SHA256() != found.SHA256() || refused.Refusal.Result.StampedUnder(q2) {
						t.Fatal("published refusal not replayed unchanged with its marker")
					}
				} else if refused.Refusal.ExistingResultSHA256 != "" || !refused.Refusal.Result.StampedUnder(q2) {
					t.Fatal("unpublished refusal not stamped fresh under the next request")
				}
				if retirementRefusalState(t, f, c) != before {
					t.Fatal("refusal changed the attempt copy or ownership")
				}
				if _, ok, e := f.LookupCheckpointResumeRetirement(context.Background(), bad); e != nil || ok {
					t.Fatal("refused command has a retirement receipt", e)
				}
				// A corrected retirement of the same attempt completes.
				execution := prepareClaimedFixture(t, f, c)
				r, e := f.RetireCheckpointResume(context.Background(), execution)
				if e != nil || !r.ValidFor(c) {
					t.Fatal("corrected retirement", e)
				}
				if _, ok, e := f.LookupCheckpointResumeRetirementRefusal(context.Background(), bad); e != nil || !ok {
					t.Fatal("refusal tombstone lost", e)
				}
				if _, ok, e := f.LookupCheckpointResumeRetirementRefusal(context.Background(), c); e != nil || ok {
					t.Fatal("completed command reported refused", e)
				}
			})
		}
	}
}

// The deadline is decided once, at the stamp (CKP-18). A deadline before the
// stamp leaves no receipt; a deadline that passes after the stamp does not
// prevent publication, and the receipt stays inside its request window.
func TestRetirementRefusalDeadlineDecidedAtStamp(t *testing.T) {
	f, c := claimedRetirementFleetFixture(t)
	bad := refusedCommand(t, c, ResumeRetirementRefusedOwnership)
	window := 1500 * time.Millisecond
	_, _, e := refusalPrepare(f, bad, window, func(point string) error {
		if point == "before_refusal_time" {
			time.Sleep(window + 200*time.Millisecond)
		}
		return nil
	})
	var refused *CheckpointResumeRetirementRefusedError
	if e == nil || errors.As(e, &refused) {
		t.Fatalf("expired before the stamp: %v", e)
	}
	if _, ok, e := f.LookupCheckpointResumeRetirementRefusal(context.Background(), bad); e != nil || ok {
		t.Fatal("receipt without a stamp", e)
	}
	q, _, e := refusalPrepare(f, bad, window, func(point string) error {
		if point == "refusal_stamped" {
			time.Sleep(window + 200*time.Millisecond)
		}
		return nil
	})
	if !errors.As(e, &refused) || !refused.Refusal.Result.StampedUnder(q) || time.Now().Before(q.ExpiresAt) {
		t.Fatalf("deadline after the stamp refused publication: %v", e)
	}
	if found, ok, e := f.LookupCheckpointResumeRetirementRefusal(context.Background(), bad); e != nil || !ok || found.SHA256() != refused.Refusal.Result.SHA256() {
		t.Fatal("stamped refusal not durable", e)
	}
}

// Never release a copy a retirement intent might reference: once any
// retirement history of the attempt exists, a mismatch is returned as before
// and no refusal is written, so the completion path stays the only exit.
func TestRetirementRefusalNeverWithRetirementHistory(t *testing.T) {
	for _, reason := range []string{ResumeRetirementRefusedOwnership, ResumeRetirementRefusedPolicy} {
		for _, boundary := range []string{"fence_published", "plan_published"} {
			t.Run(reason+"/"+boundary, func(t *testing.T) {
				f, c := claimedRetirementFleetFixture(t)
				stop := errors.New("simulated loss after intent")
				if _, e := f.retireCheckpointResume(context.Background(), prepareClaimedFixture(t, f, c), func(point string) error {
					if point == boundary {
						return stop
					}
					return nil
				}); !errors.Is(e, stop) {
					t.Fatal("intent boundary", e)
				}
				bad := refusedCommand(t, c, reason)
				_, _, e := refusalPrepare(f, bad, 2*time.Minute, nil)
				var refused *CheckpointResumeRetirementRefusedError
				if e == nil || errors.As(e, &refused) {
					t.Fatalf("refusal with a retirement intent: %v", e)
				}
				if reason == ResumeRetirementRefusedOwnership && boundary == "fence_published" && !errors.Is(e, checkpoint.ErrOwnershipMismatch) {
					t.Fatalf("original mismatch not returned: %v", e)
				}
				if _, ok, e := f.LookupCheckpointResumeRetirementRefusal(context.Background(), bad); e != nil || ok {
					t.Fatal("refusal written beside an intent", e)
				}
				if _, e := os.Lstat(filepath.Join(f.dir, c.Resume.Manifest.Source.DiskOwnerOperationID, resumeRetirementRefusalFamily)); !os.IsNotExist(e) {
					t.Fatal("refusal directory created beside an intent", e)
				}
				// The interrupted command still completes by its own path.
				r, e := f.RetireCheckpointResume(context.Background(), prepareClaimedFixture(t, f, c))
				if e != nil || !r.ValidFor(c) {
					t.Fatal("interrupted retirement repair", e)
				}
			})
		}
	}
}

// A refused command stays refused: the tombstone is read before any other
// check, so a policy later naming its digests does not reopen it, and an
// execution of a command that has a refusal never writes an intent.
func TestRetirementRefusalTombstone(t *testing.T) {
	f, c := claimedRetirementFleetFixture(t)
	bad := refusedCommand(t, c, ResumeRetirementRefusedPolicy)
	if _, _, e := refusalPrepare(f, bad, 2*time.Minute, nil); e == nil {
		t.Fatal("policy mismatch prepared")
	}
	reopened := &PersistentFleet{ctx: f.ctx, p: f.p, dir: f.dir, limits: f.limits, managers: f.managers}
	policy := *f.resumeRetirementPolicy
	policy.HistoricalHelperSHA256 = bad.HistoricalHelperSHA256
	if e := reopened.ConfigureCheckpointResumeRetirementPolicy(policy); e != nil {
		t.Fatal(e)
	}
	var refused *CheckpointResumeRetirementRefusedError
	if _, _, e := refusalPrepare(reopened, bad, 2*time.Minute, nil); !errors.As(e, &refused) || !refused.Refusal.Replayed() || refused.Refusal.Result.Reason != ResumeRetirementRefusedPolicy {
		t.Fatalf("tombstone reopened by a later policy: %v", e)
	}

	// Execution gate: a refusal recorded for a command with a live
	// preparation session (not reachable through preparation) still stops
	// it before the intent.
	execution := prepareClaimedFixture(t, f, c)
	root, e := unix.Open(filepath.Join(f.dir, c.Resume.Manifest.Source.DiskOwnerOperationID), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(root)
	now := time.Now().UTC()
	q := CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	r := CheckpointResumeRetirementRefusal{Version: 1, Command: c, RequestSHA256: q.SHA256(), Reason: ResumeRetirementRefusedSession, RefusedAt: now}
	fd, e := retirementEnsureDirectory(root, resumeRetirementRefusalFamily)
	if e != nil {
		t.Fatal(e)
	}
	unix.Close(fd)
	if e = retirementWriteExactFrom(root, resumeRetirementRefusalFamily, c.OperationID+".json", r, resumeRetirementRefusalFamily); e != nil {
		t.Fatal(e)
	}
	if _, e = f.RetireCheckpointResume(context.Background(), execution); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("refused command executed: %v", e)
	}
	if _, e = os.Lstat(filepath.Join(f.dir, c.Resume.Manifest.Source.DiskOwnerOperationID, "persistent-checkpoints", c.Resume.Identity.OperationID+".resume-retirement-intent.json")); !os.IsNotExist(e) {
		t.Fatal("intent written for a refused command", e)
	}
}

// A live session that is not the retained exited source of this checkpoint
// is a typed refusal too (the W3c shape before #555), and the refusal leaves
// the session and the manager exactly as they were.
func TestRetirementRefusalActiveSession(t *testing.T) {
	f, c := claimedRetirementFleetFixture(t)
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	fence := &checkpointFenceBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}}
	source := c.Resume.Manifest.Source
	m.session = fence
	m.active = PersistentStatus{OperationID: source.StartOperationID, CommandSHA256: source.StartCommandSHA256, State: "suspended", GuestBootID: source.GuestBootID}
	before := retirementRefusalState(t, f, c)
	q, _, e := refusalPrepare(f, c, 2*time.Minute, nil)
	var refused *CheckpointResumeRetirementRefusedError
	if !errors.As(e, &refused) || refused.Refusal.Result.Reason != ResumeRetirementRefusedSession || !refused.Refusal.Result.StampedUnder(q) || !strings.Contains(e.Error(), "fleet_activity") {
		t.Fatalf("active session: %v", e)
	}
	if m.session != fence || fence.stops != 0 || fence.calls != 0 || len(f.resumeRetirementSessions) != 0 || retirementRefusalState(t, f, c) != before {
		t.Fatal("refusal changed the session, manager or attempt")
	}
	raw, e := os.ReadFile(refusalFile(f, c))
	if e != nil || !bytes.Contains(raw, []byte(ResumeRetirementRefusedSession)) {
		t.Fatal("refusal record", e)
	}
	var st unix.Stat_t
	if unix.Stat(refusalFile(f, c), &st) != nil || st.Mode&07777 != 0600 || st.Uid != 0 || unix.Stat(filepath.Dir(refusalFile(f, c)), &st) != nil || st.Mode&07777 != 0700 {
		t.Fatal("refusal record mode")
	}
}

// CKP-103 review: a refusal read back from disk (a preparation replay or a
// lookup) is acted on only after its family directory is fsynced, because the
// writer's publish rename may have outlived its process without that fsync.
// A failed fsync is an error, never a refusal or a found lookup.
func TestRetirementRefusalReplaySyncsDirectory(t *testing.T) {
	f, c := claimedRetirementFleetFixture(t)
	bad := refusedCommand(t, c, ResumeRetirementRefusedPolicy)
	var refused *CheckpointResumeRetirementRefusedError
	if _, _, e := refusalPrepare(f, bad, 2*time.Minute, nil); !errors.As(e, &refused) || refused.Refusal.Replayed() {
		t.Fatalf("fresh refusal: %v", e)
	}
	label := "replay:" + resumeRetirementRefusalFamily
	synced, failing := 0, false
	injected := errors.New("injected EIO")
	durableHook = func(op durableOp) error {
		if op.Kind != "dirfsync" || op.Label != label {
			return nil
		}
		if !op.Done {
			synced++
			return nil
		}
		if failing {
			return injected
		}
		return nil
	}
	defer func() { durableHook = nil }()
	if _, _, e := refusalPrepare(f, bad, 2*time.Minute, nil); !errors.As(e, &refused) || !refused.Refusal.Replayed() || synced != 1 {
		t.Fatalf("replay: synced=%d %v", synced, e)
	}
	if _, ok, e := f.LookupCheckpointResumeRetirementRefusal(context.Background(), bad); e != nil || !ok || synced != 2 {
		t.Fatalf("lookup: synced=%d found=%v %v", synced, ok, e)
	}
	failing = true
	if _, _, e := refusalPrepare(f, bad, 2*time.Minute, nil); errors.As(e, &refused) || !errors.Is(e, injected) {
		t.Fatalf("replay after a failed directory fsync: %v", e)
	}
	if _, ok, e := f.LookupCheckpointResumeRetirementRefusal(context.Background(), bad); ok || !errors.Is(e, injected) {
		t.Fatalf("lookup after a failed directory fsync: found=%v %v", ok, e)
	}
}

// CKP-103 review: a tombstone under the command's operation name that is not
// a refusal of exactly that command is a conflict, never a replay, a found
// lookup or an execution of the command.
func TestRetirementRefusalTombstoneOfAnotherCommandConflicts(t *testing.T) {
	f, c := claimedRetirementFleetFixture(t)
	bad := refusedCommand(t, c, ResumeRetirementRefusedPolicy)
	// A refusal of another command filed under bad's operation name.
	other := refusedCommand(t, c, ResumeRetirementRefusedOwnership)
	other.OperationID = bad.OperationID
	if !other.Valid() || other.SHA256() == bad.SHA256() {
		t.Fatal("other command fixture")
	}
	now := time.Now().UTC()
	q := CheckpointResumeRetirementPreparationRequest{Version: 1, Command: other, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	r := CheckpointResumeRetirementRefusal{Version: 1, Command: other, RequestSHA256: q.SHA256(), Reason: ResumeRetirementRefusedOwnership, RefusedAt: now}
	root, e := unix.Open(filepath.Join(f.dir, c.Resume.Manifest.Source.DiskOwnerOperationID), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(root)
	fd, e := retirementEnsureDirectory(root, resumeRetirementRefusalFamily)
	if e != nil {
		t.Fatal(e)
	}
	unix.Close(fd)
	if e = retirementWriteExactFrom(root, resumeRetirementRefusalFamily, bad.OperationID+".json", r, resumeRetirementRefusalFamily); e != nil {
		t.Fatal(e)
	}
	var refused *CheckpointResumeRetirementRefusedError
	if _, _, e = refusalPrepare(f, bad, 2*time.Minute, nil); errors.As(e, &refused) || !errors.Is(e, ErrProfileConflict) {
		t.Fatalf("substituted tombstone replayed: %v", e)
	}
	if _, ok, e := f.LookupCheckpointResumeRetirementRefusal(context.Background(), bad); ok || !errors.Is(e, ErrProfileConflict) {
		t.Fatalf("substituted tombstone found: %v %v", ok, e)
	}
}
