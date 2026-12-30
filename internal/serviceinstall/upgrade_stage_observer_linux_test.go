package serviceinstall

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Signal when a reader reaches its wait without relying on a sleep.
type stageWaitContext struct {
	context.Context
	entered chan struct{}
}

func (c stageWaitContext) Done() <-chan struct{} {
	select {
	case c.entered <- struct{}{}:
	default:
	}
	return c.Context.Done()
}

func TestCandidateRemainingBudget(t *testing.T) {
	const from = 100
	for _, name := range []string{"last_microsecond", "expired", "regressed", "wrong_boundary", "before_append", "rollback", "overlap", "canceled", "failed", "retired", "no_observer"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			now := uint64(from + helperBudgetUsec - 1)
			o := &stageObserver{candidateFrom: from, lastTick: from + 1, clock: func() (uint64, error) { return now, nil }}
			o.admissionClosed.Store(true)
			o.times = make([]time.Time, 8)
			o.journal = &upgradeJournalSnapshot{}
			switch name {
			case "last_microsecond":
				if got := o.remainingCandidate(ctx, from); got != time.Microsecond {
					t.Fatalf("remaining budget = %v", got)
				}
				now++
			case "expired":
				now++
			case "regressed":
				now = from
			case "wrong_boundary":
				o.candidateFrom++
			case "before_append":
				o.times = o.times[:7]
			case "rollback":
				o.complete = true
			case "overlap":
				o.mu.Lock()
				defer o.mu.Unlock()
			case "canceled":
				cancel()
			case "failed":
				o.failed.Store(true)
			case "retired":
				o.retired.Store(true)
			case "no_observer":
				o = nil
			}
			c := &stageClient{local: o}
			if o.remainingCandidate(ctx, from) != 0 || c.finishCandidate(ctx, from) != ErrRecoveryRequired || !c.failed.Load() || c.seq != 0 {
				t.Fatal("sent a completion request without a live candidate budget")
			}
		})
	}
}

func TestStageRetirement(t *testing.T) {
	for _, name := range []string{"forward", "not_waiting", "failed", "canceled", "lost_reply"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			o := &stageObserver{done: make(chan struct{}), reviewed: hash(nil)}
			if o.forwardDone(ctx, true) {
				t.Fatal("retired before acknowledgement")
			}
			if name == "lost_reply" {
				o.fail()
			} else {
				o.retire()
			}
			if name == "failed" {
				o.fail()
			}
			if name == "canceled" {
				cancel()
			}
			if o.forwardDone(ctx, name != "not_waiting") != (name == "forward") {
				t.Fatal("wrong listener outcome")
			}
			if r, err := o.wait(ctx, o.reviewed); err != ErrRecoveryRequired || !reflect.ValueOf(r).IsZero() {
				t.Fatal("retired reader obtained evidence")
			}
		})
	}
}

func TestStageSourceReady(t *testing.T) {
	for _, name := range []string{"live", "wrong_plan", "wrong_install", "wrong_generation", "wrong_boot", "wrong_digest", "closed", "failed", "terminal", "canceled", "missing_clock", "missing_channel"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f := newUpgradeFixture(t)
			o := &stageObserver{reviewed: hash([]byte("plan")), done: make(chan struct{}), evidence: f.e}
			source := restoredFleetSource{reviewed: o.reviewed, installation: f.e.Installed.Digest, generation: f.e.Generation.SHA256(), boot: f.e.Generation.BootID, captured: 4, process: upgradeHelperProcess{pid: 42, start: 2, digest: f.e.Installed.Agent.SHA256, executable: upgradeJournalStamp{Dev: 1, Ino: 2, Size: 3}}}
			switch name {
			case "wrong_plan":
				source.reviewed = hash(nil)
			case "wrong_install":
				source.installation = hash(nil)
			case "wrong_generation":
				source.generation = hash(nil)
			case "wrong_boot":
				source.boot = "other"
			case "wrong_digest":
				source.process.digest = hash(nil)
			case "closed":
				o.admissionClosed.Store(true)
			case "failed":
				o.fail()
			case "terminal":
				o.signal()
			case "canceled":
				cancel()
			case "missing_clock":
				o = nil
			case "missing_channel":
				o.done = nil
			}
			calls := 0
			err := o.sourceReady(ctx, source, func(context.Context) error { calls++; return nil })
			if name == "live" {
				if err != nil || calls != 1 {
					t.Fatal("missed readiness", err)
				}
			} else if err != ErrRecoveryRequired || calls != 0 {
				t.Fatal("unsafe shutdown signal", err, calls)
			}
		})
	}
}

func checkRejectedCandidate(t *testing.T, ctx context.Context, o *stageObserver, name string, replace func()) {
	t.Helper()
	const start uint64 = helperBudgetUsec + 100
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	live := true
	ctx = context.WithValue(ctx, stagePeerKey{}, func() bool { return live })
	var remote uint64
	switch name {
	case "candidate_remote_future":
		remote = start + 1
	case "candidate_remote_stale":
		remote = start - helperBudgetUsec
	}
	ticks := 0
	o.clock = func() (uint64, error) {
		ticks++
		if ticks == 1 {
			switch name {
			case "candidate_zero":
				return 0, nil
			case "candidate_error":
				return start, ErrRecoveryRequired
			case "candidate_reentrant":
				if got, err := o.boundaryAt(ctx, "candidate", 0); got != 0 || err != ErrRecoveryRequired {
					t.Fatal("overlapping candidate observation")
				}
			case "candidate_guard":
				o.protected = func(context.Context, bool) error { return ErrRecoveryRequired }
			case "candidate_journal":
				replace()
			}
		} else {
			switch name {
			case "candidate_clock_regression":
				return start - 1, nil
			case "candidate_elapsed":
				return start + helperBudgetUsec, nil
			case "candidate_peer_lost":
				live = false
			case "candidate_canceled":
				cancel()
			}
		}
		return start, nil
	}
	from, err := o.boundaryAt(ctx, "candidate", remote)
	if name == "candidate_replay" {
		journalOK(t, err)
		from, err = o.boundaryAt(ctx, "candidate", remote)
	}
	if err != ErrRecoveryRequired || from != 0 || !o.failed.Load() || o.helperFrom != 0 || o.released || o.complete ||
		(name != "candidate_replay" && o.candidateFrom != 0) {
		t.Fatal("unsafe candidate dispatch", from, err)
	}
	if from, err := o.boundaryAt(t.Context(), "candidate", 0); from != 0 || err != ErrRecoveryRequired {
		t.Fatal("retried a refused candidate")
	}
}

func TestUpgradeStageObserver(t *testing.T) {
	for _, name := range []string{
		"candidate_early", "candidate_missing", "candidate_replay", "candidate_zero", "candidate_error",
		"candidate_reentrant", "candidate_guard", "candidate_journal", "candidate_clock_regression",
		"candidate_elapsed", "candidate_peer_lost", "candidate_canceled", "candidate_remote_future",
		"candidate_remote_stale", "candidate_started_timeout", "forward_timeout", "forward_regression",
		"boundary_final_timeout", "boundary_final_regression", "boundary_before_candidate",
		"mirror_valid", "mirror_future", "mirror_intent", "mirror_boundary", "mirror_lost_peer",
		"forward_valid", "forward_missing", "forward_unlinked", "forward_replaced",
		"forward_extra", "forward_identity", "forward_guard", "forward_late_replacement",
		"wait_release", "wait_failure", "wait_canceled", "wait_reentrant", "wait_scope",
		"boundary_early", "boundary_zero", "boundary_error", "boundary_guard", "boundary_identity",
		"boundary_journal", "boundary_marker", "boundary_canceled", "boundary_reentrant", "boundary_replay",
		"release_early", "release_wrong", "release_error", "release_guard", "release_identity",
		"release_journal", "release_marker", "release_canceled", "release_reentrant", "release_replay",
		"release_regression", "release_expired", "release_last_tick",
		"boundary_late_guard", "boundary_late_identity", "release_late_guard", "release_late_identity",
		"release_final_error", "release_final_expired", "release_final_regression", "release_final_canceled", "release_final_reentrant",
		"swap", "helper", "retry_swap", "retry_helper", "wrong_review", "omitted_consumption",
		"swap_state_writer", "swap_data_floor", "swap_candidate_floor",
		"helper_state_writer", "helper_data_floor", "helper_candidate_floor",
		"skipped", "duplicate", "early_rollback", "adjacent", "unlinked", "extra",
		"plan_replaced", "stage_replaced", "install_replaced", "receipt_replaced", "late_replacement",
		"identity_replaced", "marker", "guard", "canceled", "backwards", "reentrant", "after_rollback",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			fixture, seq, n := "initial", 1, 8
			switch name {
			case "retry_swap", "retry_helper", "receipt_replaced":
				fixture, seq = "after rollback", 2
			case "omitted_consumption":
				fixture, seq = "omitted consumption", 2
			case "adjacent":
				n = 7
			}
			if name == "swap" || name == "retry_swap" || strings.HasPrefix(name, "swap_") {
				n = 6
			}
			var c lockedCatalogFixture
			rejectRollback := false
			if boundary, risk, _ := strings.Cut(name, "_"); boundary == "swap" || boundary == "helper" {
				c = restoreRiskFixture(t, risk)
				rejectRollback = risk == "state_writer" || risk == "data_floor" || risk == "candidate_floor" && n >= 7
			} else {
				c = newLockedCatalogFixture(t, fixture)
			}
			forward := strings.HasPrefix(name, "forward_")
			prefix := n
			if forward {
				prefix++ // Keep helper_verified for a separate, unsampled append.
			}
			_, tail := interruptedUpgradeFixture(t, c.f, prefix)
			if !forward {
				addRollbackIntent(t, tail, upgradeRollbackPredecessor(n))
			}
			data, err := os.Open(c.j.data.Name())
			journalOK(t, err)
			defer data.Close()
			files := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
			agent, err := files.open(data, "service-agent", true)
			journalOK(t, err)
			defer agent.Close()
			state := restoredObserverState{data, agent}
			identity := filepath.Join(agent.Name(), upgradeIdentityName)
			writeIdentity := func(path string) {
				t.Helper()
				journalOK(t, exclusive(path, []byte("identity"), 0600))
				journalOK(t, os.Chown(path, int(UID), int(GID)))
			}
			writeIdentity(identity)
			dir := filepath.Join(data.Name(), "service-upgrade", fmt.Sprintf("%04d-%s", seq, tail.Reviewed))
			journalOK(t, os.MkdirAll(dir, 0700))
			replace := func(path string) {
				t.Helper()
				raw, err := os.ReadFile(path)
				journalOK(t, err)
				journalOK(t, exclusive(path+".new", raw, 0600))
				journalOK(t, os.Rename(path+".new", path))
			}

			reviewed := tail.Reviewed
			if name == "wrong_review" {
				reviewed = hash(nil)
			}
			var o *stageObserver
			var index, checks int
			guard := func(step context.Context, stopped bool) error {
				checks++
				// Index zero is the plan reservation. The node stays live
				// through intent and staging.
				if stopped != (index >= 3) {
					t.Fatal("wrong service guard", index, stopped)
				}
				if index == 4 && checks == 2 {
					switch name {
					case "guard":
						return ErrRecoveryRequired
					case "late_replacement":
						replace(filepath.Join(dir, "helper_quiescent.json"))
					case "reentrant":
						if at, err := o.sample(step, "helper_quiescent"); err != ErrRecoveryRequired || !at.IsZero() {
							t.Fatal("overlapping observation")
						}
					}
				}
				return nil
			}
			o, err = newStageObserver(state, reviewed, string(upgradeJSON(t, c.f.e)), guard)
			journalOK(t, err)
			now := tail.Proof.IntentTime
			o.now = func() time.Time { return now }
			const candidateStart uint64 = 1_000_000
			o.clock = func() (uint64, error) { return candidateStart, nil }
			refuse := func(stage string) {
				t.Helper()
				if at, err := o.sample(ctx, stage); err != ErrRecoveryRequired || !at.IsZero() {
					t.Fatal("accepted uncertain boundary", stage, at, err)
				}
				if _, err := o.sample(t.Context(), stage); err != ErrRecoveryRequired {
					t.Fatal("reused failed observer")
				}
				if result, err := o.result(); err != ErrRecoveryRequired || !reflect.ValueOf(result).IsZero() {
					t.Fatal("released failed timeline")
				}
			}
			stages := append([]string{"plan"}, upgradegrant.CompletedStages()[:n]...)
			if !forward {
				stages = append(stages, "rollback_intent")
			}
			var times []time.Time
			for i, stage := range stages {
				index, checks = i, 0
				if _, err := o.result(); err == nil {
					t.Fatal("released incomplete timeline")
				}
				now = tail.Proof.IntentTime.Add(time.Duration(i) * time.Second)
				if stage == "swapped" && name == "candidate_early" {
					if from, err := o.boundaryAt(ctx, "candidate", 0); err != ErrRecoveryRequired || from != 0 || !o.failed.Load() {
						t.Fatal("candidate start before swap")
					}
					return
				}
				if stage == "helper_started" && name != "candidate_missing" {
					if strings.HasPrefix(name, "candidate_") && name != "candidate_started_timeout" {
						checkRejectedCandidate(t, ctx, o, name, func() { replace(filepath.Join(dir, "swapped.json")) })
						return
					}
					if strings.HasPrefix(name, "mirror_") {
						if !o.confirmPacket(ctx, "candidate", 0, "1000000") {
							t.Fatal("candidate mirror refused")
						}
					} else if from, err := o.boundaryAt(ctx, "candidate", 0); err != nil || from != candidateStart {
						t.Fatal("candidate dispatch refused", from, err)
					}
					if checks != 4 || o.candidateFrom != candidateStart || o.helperFrom != 0 || o.complete ||
						o.released || !slices.Equal(o.times, times) {
						t.Fatal("candidate boundary changed the timeline or missed a stopped check")
					}
					checks = 0
					if name == "candidate_started_timeout" {
						o.clock = func() (uint64, error) { return candidateStart + helperBudgetUsec, nil }
					}
				}
				file := stage + ".json"
				body := tail.Records[file]
				if stage == "rollback_intent" && name == "unlinked" {
					var rec upgradeJournalStage
					if !canonicalUpgradeRecord(body, &rec) {
						t.Fatal("invalid fixture")
					}
					rec.PreviousSHA256 = tail.Reviewed
					body = string(upgradeJSON(t, rec))
				}
				journalOK(t, exclusive(filepath.Join(dir, file), []byte(body), 0600))
				if stage == "rollback_intent" && rejectRollback {
					refuse(stage)
					if checks != 0 || !slices.Equal(o.times, times) {
						t.Fatal("unsafe rollback reached the service guard or changed the timeline", checks)
					}
					return
				}
				if stage == "helper_started" && (name == "candidate_missing" || name == "candidate_started_timeout") {
					refuse(stage)
					return
				}
				if stage == "plan" && (name == "wrong_review" || name == "omitted_consumption") ||
					stage == "rollback_intent" && (name == "adjacent" || name == "unlinked") {
					refuse(stage)
					return
				}
				if i == 4 {
					reject := true
					switch name {
					case "skipped":
						refuse("helper_stopped")
						return
					case "duplicate":
						refuse("admission_closed")
						return
					case "early_rollback":
						refuse("rollback_intent")
						return
					case "extra":
						journalOK(t, exclusive(filepath.Join(dir, "helper_stopped.json"), []byte(tail.Records["helper_stopped.json"]), 0600))
					case "plan_replaced":
						replace(filepath.Join(dir, "plan.json"))
					case "stage_replaced":
						replace(filepath.Join(dir, "staged.json"))
					case "install_replaced":
						replace(filepath.Join(data.Name(), "service-install", "complete.json"))
					case "receipt_replaced":
						replace(filepath.Join(data.Name(), "service-upgrade", o.journal.attempts[0], "receipt.json"))
					case "identity_replaced":
						writeIdentity(identity + ".new")
						journalOK(t, os.Rename(identity+".new", identity))
					case "marker":
						journalOK(t, exclusive(c.j.pending, []byte("{}"), 0600))
					case "canceled":
						cancel()
					case "backwards":
						now = tail.Proof.IntentTime
					case "guard", "late_replacement", "reentrant":
						// Inject during the final ownership check.
					default:
						reject = false
					}
					if reject {
						refuse(stage)
						return
					}
				}
				if name == "boundary_early" && stage == "rollback_intent" {
					if from, err := o.boundary(ctx); err != ErrRecoveryRequired || from != 0 {
						t.Fatal("accepted dispatch before rollback intent")
					}
					refuse(stage)
					return
				}
				if strings.HasPrefix(name, "mirror_") {
					at := now
					if stage == "intent" {
						at = tail.Proof.IntentTime
					}
					refuse := name == "mirror_future" && stage == "plan" || name == "mirror_intent" && stage == "intent"
					if refuse {
						at = at.Add(time.Nanosecond)
					}
					now = now.Add(50 * time.Millisecond)
					if name == "mirror_future" {
						now = tail.Proof.IntentTime
					}
					if o.confirmPacket(ctx, stage, 0, at.Format(time.RFC3339Nano)) == refuse {
						t.Fatal("wrong mirror result", stage)
					}
					if refuse {
						return
					}
					if stage != "plan" {
						times = append(times, at)
					}
					continue
				}
				at, err := o.sample(ctx, stage)
				journalOK(t, err)
				want := now
				if stage == "intent" {
					want = tail.Proof.IntentTime
				}
				if at != want || checks < 2 {
					t.Fatal("incorrect boundary", stage, at, checks)
				}
				if stage != "plan" {
					times = append(times, at)
				}
			}
			if forward {
				const file = "helper_verified.json"
				body := tail.Records[file]
				if name == "forward_unlinked" {
					var rec upgradeJournalStage
					if !canonicalUpgradeRecord(body, &rec) {
						t.Fatal("invalid forward fixture")
					}
					rec.PreviousSHA256 = tail.Reviewed
					body = string(upgradeJSON(t, rec))
				}
				if name != "forward_missing" {
					journalOK(t, exclusive(filepath.Join(dir, file), []byte(body), 0600))
				}
				switch name {
				case "forward_timeout":
					o.clock = func() (uint64, error) { return candidateStart + helperBudgetUsec, nil }
				case "forward_regression":
					o.clock = func() (uint64, error) { return candidateStart - 1, nil }
				case "forward_replaced":
					replace(filepath.Join(dir, "helper_started.json"))
				case "forward_extra":
					addRollbackIntent(t, tail, upgradeRollbackPredecessor(n))
					journalOK(t, exclusive(filepath.Join(dir, "rollback_intent.json"), []byte(tail.Records["rollback_intent.json"]), 0600))
				case "forward_identity":
					writeIdentity(identity + ".new")
					journalOK(t, os.Rename(identity+".new", identity))
				}
				// Standalone observers can verify the journal under lock, but
				// must never authorize the installed path without pinned roots.
				if o.forwardStages(ctx) {
					t.Fatal("accepted forward completion without installed roots")
				}
				checks = 0
				o.protected = func(step context.Context, stopped bool) error {
					if err := guard(step, stopped); err != nil || name == "forward_guard" {
						return ErrRecoveryRequired
					}
					if name == "forward_late_replacement" && checks == 2 {
						replace(filepath.Join(dir, file))
					}
					return nil
				}
				o.mu.Lock()
				defer o.mu.Unlock()
				got := o.verifyForwardAppend(ctx)
				if got != (name == "forward_valid") {
					t.Fatal("unexpected forward verification", got, checks)
				}
				if got {
					current, err := scanUpgradeRecords(data)
					journalOK(t, err)
					if !reflect.DeepEqual(o.journal, current) || checks < 4 || o.verifyForwardAppend(ctx) {
						t.Fatal("unconfirmed or reusable helper verification")
					}
				}
				if !slices.Equal(o.times, times) || o.complete || o.released {
					t.Fatal("forward verification changed rollback timeline")
				}
				return
			}
			if name == "after_rollback" {
				refuse("rollback_intent")
				return
			}
			held := func() {
				t.Helper()
				if result, err := o.result(); err != ErrRecoveryRequired || !reflect.ValueOf(result).IsZero() {
					t.Fatal("released unverified timeline")
				}
			}
			const start uint64 = 10_000_000
			latched := func() {
				t.Helper()
				if !o.failed.Load() {
					t.Fatal("refusal did not invalidate the attempt")
				}
				held()
				if from, err := o.boundary(t.Context()); err != ErrRecoveryRequired || from != 0 {
					t.Fatal("retried refused boundary")
				}
				if err := o.release(t.Context(), start); err != ErrRecoveryRequired {
					t.Fatal("retried refused release")
				}
			}
			held()
			if name == "release_early" {
				if o.release(ctx, start) != ErrRecoveryRequired {
					t.Fatal("released before dispatch")
				}
				latched()
				return
			}
			if strings.HasPrefix(name, "mirror_") {
				o.clock = func() (uint64, error) { return start + 2, nil }
				raw := "10000000"
				if name == "mirror_boundary" {
					raw = "10000003"
				}
				if o.confirmPacket(ctx, "boundary", 0, raw) == (name == "mirror_boundary") {
					t.Fatal("wrong dispatch result")
				}
				if name == "mirror_boundary" {
					latched()
					return
				}
				if name == "mirror_lost_peer" {
					step := context.WithValue(ctx, stagePeerKey{}, func() bool { return false })
					if o.confirmPacket(step, "release", start, "ok") {
						t.Fatal("lost sender released evidence")
					}
					latched()
					return
				}
				if !o.confirmPacket(ctx, "release", start, "ok") {
					t.Fatal("lost valid release")
				}
				got, err := o.result()
				if err != nil || got.helperFrom != start || !slices.Equal(got.times, times) {
					t.Fatal("changed remote timeline", err)
				}
				return
			}
			phase := "boundary"
			ticks := 0
			checks = 0
			o.protected = func(step context.Context, stopped bool) error {
				if err := guard(step, stopped); err != nil || checks == 2 && name == phase+"_guard" {
					return ErrRecoveryRequired
				}
				if name == "wait_reentrant" {
					bounded, stop := context.WithTimeout(step, time.Second)
					defer stop()
					got, err := o.wait(bounded, reviewed)
					if err != ErrRecoveryRequired || bounded.Err() != nil || !reflect.ValueOf(got).IsZero() {
						t.Fatal("guard blocked on its own observation")
					}
					held()
				}
				if checks == 4 {
					switch name {
					case phase + "_late_guard":
						return ErrRecoveryRequired
					case phase + "_late_identity":
						writeIdentity(identity + ".new")
						journalOK(t, os.Rename(identity+".new", identity))
					}
				}
				return nil
			}
			o.clock = func() (uint64, error) {
				ticks++
				if checks != 2*ticks {
					t.Fatal("clock read outside protected scans", phase, ticks, checks)
				}
				if phase == "boundary" && name == "boundary_before_candidate" {
					return candidateStart - 1, nil
				}
				if phase == "boundary" && ticks == 2 {
					switch name {
					case "boundary_final_timeout":
						return start + helperBudgetUsec, nil
					case "boundary_final_regression":
						return start - 1, nil
					}
				}
				if phase == "release" && ticks == 2 {
					switch name {
					case "release_final_error":
						return start + 2, ErrRecoveryRequired
					case "release_final_expired":
						return start + helperBudgetUsec, nil
					case "release_final_regression":
						return start, nil
					case "release_final_canceled":
						cancel()
					case "release_final_reentrant":
						if o.release(ctx, start) != ErrRecoveryRequired {
							t.Fatal("accepted nested release")
						}
					case "release_last_tick":
						return start + helperBudgetUsec - 1, nil
					}
					return start + 2, nil
				}
				switch name {
				case phase + "_error":
					return start, ErrRecoveryRequired
				case phase + "_identity":
					writeIdentity(identity + ".new")
					journalOK(t, os.Rename(identity+".new", identity))
				case phase + "_journal":
					replace(filepath.Join(dir, "rollback_intent.json"))
				case phase + "_marker":
					journalOK(t, exclusive(c.j.pending, []byte("{}"), 0600))
				case phase + "_canceled":
					cancel()
				case phase + "_reentrant":
					if from, err := o.boundary(ctx); err != ErrRecoveryRequired || from != 0 {
						t.Fatal("accepted nested dispatch")
					}
				}
				if phase == "release" {
					switch name {
					case "release_regression":
						return start - 1, nil
					case "release_expired":
						return start + helperBudgetUsec, nil
					}
					return start + 1, nil
				}
				if name == "boundary_zero" {
					return 0, nil
				}
				return start, nil
			}
			from, err := o.boundary(ctx)
			if name == "boundary_replay" {
				journalOK(t, err)
				from, err = o.boundary(ctx)
			}
			if strings.HasPrefix(name, "boundary_") {
				if err != ErrRecoveryRequired || from != 0 {
					t.Fatal("accepted uncertain dispatch", from, err)
				}
				latched()
				return
			}
			if err != nil || from != start || checks != 4 || ticks != 2 {
				t.Fatal("unprotected dispatch", from, err, checks)
			}
			held()
			phase, checks, ticks = "release", 0, 0
			if name == "release_wrong" {
				from++
			}
			if name == "wait_release" || name == "wait_failure" || name == "wait_canceled" {
				step, stop := context.WithTimeout(ctx, 10*time.Second)
				defer stop()
				type delivery struct {
					value observedRollbackStages
					err   error
				}
				const readers = 4
				results := make(chan delivery, readers)
				for range readers {
					c := stageWaitContext{step, make(chan struct{}, 1)}
					go func() {
						got, err := o.wait(c, reviewed)
						results <- delivery{got, err}
					}()
					select {
					case <-c.entered:
					case <-results:
						t.Fatal("returned before release")
					case <-step.Done():
						t.Fatal("waiter did not start")
					}
				}
				switch name {
				case "wait_release":
					journalOK(t, o.release(ctx, from))
				case "wait_failure":
					if o.release(ctx, from+1) != ErrRecoveryRequired {
						t.Fatal("accepted wrong dispatch")
					}
				case "wait_canceled":
					stop()
				}
				limit := time.After(5 * time.Second)
				for range readers {
					select {
					case got := <-results:
						if name != "wait_release" {
							if got.err != ErrRecoveryRequired || !reflect.ValueOf(got.value).IsZero() {
								t.Fatal("delivered refused timeline")
							}
							continue
						}
						if got.err != nil || got.value.helperFrom != from || !slices.Equal(got.value.times, times) ||
							!reflect.DeepEqual(got.value.journal, o.journal) {
							t.Fatal("inconsistent delivery", got.err)
						}
						got.value.times[0] = time.Time{}
						clear(got.value.journal.records[filepath.Base(dir)])
					case <-limit:
						t.Fatal("blocked waiting for terminal state")
					}
				}
				if name == "wait_failure" {
					latched()
				} else if name == "wait_canceled" {
					held()
				} else if _, err := o.wait(step, reviewed); err != nil {
					t.Fatal("late consumer lost released evidence", err)
				}
				return
			}
			err = o.release(ctx, from)
			if name == "release_replay" {
				journalOK(t, err)
				err = o.release(ctx, from)
			}
			if strings.HasPrefix(name, "release_") && name != "release_last_tick" {
				if err != ErrRecoveryRequired {
					t.Fatal("accepted uncertain release")
				}
				latched()
				return
			}
			if err != nil || checks != 4 || ticks != 2 {
				t.Fatal("unprotected release", err, checks, ticks)
			}
			if name == "wait_scope" {
				step, stop := context.WithTimeout(ctx, time.Second)
				defer stop()
				reject := func(current context.Context, plan string) {
					t.Helper()
					got, err := o.wait(current, plan)
					if err != ErrRecoveryRequired || !reflect.ValueOf(got).IsZero() {
						t.Fatal("released outside reviewed scope")
					}
				}
				reject(step, hash(nil))
				reject(context.Background(), reviewed)
				reject(nil, reviewed)
				stop()
				reject(step, reviewed)
			}
			got, err := o.result()
			journalOK(t, err)
			pin, err := state.identityPin()
			journalOK(t, err)
			current, err := scanUpgradeRecords(data)
			journalOK(t, err)
			if got.helperFrom != start || got.identity != pin || got.historical != string(upgradeJSON(t, tail.Proof)) || !slices.Equal(got.times, times) || !reflect.DeepEqual(got.journal, current) {
				t.Fatal("timeline does not describe the observed attempt")
			}
			got.times[0] = time.Time{}
			clear(got.journal.records[filepath.Base(dir)])
			clear(got.journal.stamps)
			clear(got.journal.install)
			got.journal.attempts[0] = ""
			again, err := o.result()
			journalOK(t, err)
			if !reflect.DeepEqual(again.journal, current) || !slices.Equal(again.times, times) {
				t.Fatal("consumer changed the supervisor timeline")
			}
		})
	}
}
