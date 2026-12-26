package serviceinstall

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeStageObserver(t *testing.T) {
	for _, name := range []string{
		"swap", "helper", "retry_swap", "retry_helper", "wrong_review", "omitted_consumption",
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
			if name == "swap" || name == "retry_swap" {
				n = 6
			}
			c := newLockedCatalogFixture(t, fixture)
			_, tail := interruptedUpgradeFixture(t, c.f, n)
			addRollbackIntent(t, tail, upgradeRollbackPredecessor(n))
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
			stages = append(stages, "rollback_intent")
			var times []time.Time
			for i, stage := range stages {
				index, checks = i, 0
				if _, err := o.result(); err == nil {
					t.Fatal("released incomplete timeline")
				}
				now = tail.Proof.IntentTime.Add(time.Duration(i) * time.Second)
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
			if name == "after_rollback" {
				refuse("rollback_intent")
				return
			}
			got, err := o.result()
			journalOK(t, err)
			pin, err := state.identityPin()
			journalOK(t, err)
			current, err := scanUpgradeRecords(data)
			journalOK(t, err)
			if got.identity != pin || got.historical != string(upgradeJSON(t, tail.Proof)) || !slices.Equal(got.times, times) || !reflect.DeepEqual(got.journal, current) {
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
