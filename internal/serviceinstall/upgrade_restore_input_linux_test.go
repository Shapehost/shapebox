package serviceinstall

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func TestObserverSourceReady(t *testing.T) {
	for _, name := range []string{"stable", "lost_before", "ready_error", "cancel_ready", "lost_ready", "wait_error", "cancel_wait", "lost_wait"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			source := restoredFleetSource{process: upgradeHelperProcess{pid: 42, start: 9}, invocation: "original", captured: 70}
			live := name != "lost_before"
			phase := 0
			ready := func(context.Context) error {
				if phase != 0 {
					t.Fatal("repeated source readiness")
				}
				phase++
				switch name {
				case "ready_error":
					return ErrRecoveryRequired
				case "cancel_ready":
					cancel()
				case "lost_ready":
					live = false
				}
				return nil
			}
			observe := func(step context.Context, s restoredFleetSource) (modernRestartObserver, error) {
				if step.Err() != nil || phase != 1 || s != source || !live {
					t.Fatal("wrong source or ordering")
				}
				phase++
				var o modernRestartObserver
				o.registration.Sequence = 18
				switch name {
				case "wait_error":
					return o, ErrRecoveryRequired
				case "cancel_wait":
					cancel()
				case "lost_wait":
					live = false
				}
				return o, nil
			}
			o, err := observeAfterCapture(ctx, source, ready, func() bool { return live }, observe)
			want := 2
			switch name {
			case "lost_before":
				want = 0
			case "ready_error", "cancel_ready", "lost_ready":
				want = 1
			}
			if phase != want {
				t.Fatalf("phase %d, want %d", phase, want)
			}
			if name == "stable" {
				if err != nil || o.registration.Sequence != 18 {
					t.Fatal("lost capture")
				}
			} else if err != ErrRecoveryRequired || !reflect.DeepEqual(o, modernRestartObserver{}) {
				t.Fatal("returned partial observer")
			}
		})
	}
}

func TestObserverCaptureOnce(t *testing.T) {
	for _, name := range []string{"success", "failure", "cancel", "reentrant"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			original := restoredFleetSource{process: upgradeHelperProcess{pid: 42, start: 9}, invocation: "original", captured: 70}
			in := &pinnedObservationInput{}
			in.enrolled = [32]byte{9}
			in.ca = []byte("fixture")
			calls := 0
			original.reviewed = hash([]byte("plan"))
			in.wait = func(ctx context.Context, reviewed string) (observedRollbackStages, error) {
				if reviewed != original.reviewed {
					t.Fatal("wrong plan")
				}
				calls++
				if calls != 1 {
					t.Fatal("reused capture")
				}
				e := observedRollbackStages{helperFrom: 90}
				switch name {
				case "failure":
					return e, ErrRecoveryRequired
				case "cancel":
					cancel()
				case "reentrant":
					if _, err := in.capture(ctx, restoredFleetSource{}); err != ErrRecoveryRequired {
						t.Fatal("nested capture")
					}
				}
				return e, nil
			}
			got, err := in.capture(ctx, original)
			if name == "success" || name == "reentrant" {
				if err != nil || got.fleet != original || got.certificate != in.enrolled || !reflect.DeepEqual(got.nodeCA, in.ca) || got.helperFrom != 90 {
					t.Fatal("lost original source")
				}
			} else if err != ErrRecoveryRequired || !reflect.DeepEqual(got, restoredCapture{}) {
				t.Fatal("returned partial capture")
			}
			if _, err := in.capture(t.Context(), original); err != ErrRecoveryRequired || calls != 1 {
				t.Fatal("reused wait")
			}
		})
	}
}

func TestObservedFilePins(t *testing.T) {
	for _, tc := range []struct{ name, refuse string }{
		{"restored", ""}, {"mixed_swap", ""},
		{"wrong_original", "plan"}, {"changed_live", "intent"},
		{"backup_replaced", "intent"}, {"backup_directory", "staged"},
		{"missing_target", "staged"}, {"missing_installed", "staged"},
		{"installed_replaced", "rollback_intent"}, {"target_replaced", "boundary"},
		{"backup_after_swap", "boundary"}, {"not_restored", "boundary"},
		{"restored_replaced", "release"}, {"late_replacement", "capture"},
		{"late_backup_directory", "capture"}, {"late_target", "capture"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stamp := func(id uint64, size int64) upgradeJournalStamp {
				return upgradeJournalStamp{Dev: 1, Ino: id, Size: size}
			}
			var forms upgradeFormScan
			for i := range forms.dirs {
				forms.dirs[i] = stamp(uint64(i+1), 4096)
			}
			node := unitPath(nodeUnitName)
			for i := range forms.files {
				forms.files[i] = map[string]upgradeBackupFile{
					node:                           {body: "node", mode: 0644},
					unitPath(helperUnitName):       {body: "helper", mode: 0644},
					configRoot + "/preflight.json": {body: "{}", mode: 0600},
				}
				forms.stamps[i] = make(map[string]upgradeJournalStamp)
				for path, file := range forms.files[i] {
					forms.stamps[i][path] = stamp(uint64(10+i*3+len(forms.stamps[i])), int64(len(file.body)))
				}
			}
			releases := interruptedReleaseStamps{
				parents:   [3]upgradeJournalStamp{stamp(20, 4096), stamp(21, 4096), stamp(22, 4096)},
				installed: [2]upgradeJournalStamp{stamp(23, 4096), stamp(24, 100)},
			}
			var pins observedFilePins
			for _, stage := range []string{"plan", "intent", "staged", "rollback_intent", "boundary", "release", "capture"} {
				if stage == "staged" {
					releases.targetPresent = true
					releases.target = [2]upgradeJournalStamp{stamp(25, 4096), stamp(26, 120)}
				}
				// Mutate the caller's maps in place so retained observations
				// must be independent of the next input.
				if stage == "rollback_intent" && (tc.name == "mixed_swap" || tc.name == "not_restored") {
					forms.files[1][node] = upgradeBackupFile{body: "next", mode: 0644}
					forms.stamps[1][node] = stamp(30, 4)
				}
				if stage == "boundary" && tc.name == "mixed_swap" {
					forms.files[1][node] = forms.files[0][node]
					forms.stamps[1][node] = stamp(31, 4)
				}
				if stage == tc.refuse {
					switch tc.name {
					case "wrong_original", "changed_live":
						forms.files[1][node] = upgradeBackupFile{body: "next", mode: 0644}
					case "backup_replaced", "backup_after_swap":
						forms.stamps[0][node] = stamp(32, 4)
					case "backup_directory", "late_backup_directory":
						forms.dirs[0].Ino += 100
					case "missing_target":
						releases.targetPresent = false
						releases.target = [2]upgradeJournalStamp{}
					case "missing_installed":
						releases.installed[1] = upgradeJournalStamp{}
					case "installed_replaced":
						releases.installed[1].Ino += 100
					case "target_replaced", "late_target":
						releases.target[1].Ino += 100
					case "restored_replaced", "late_replacement":
						forms.stamps[1][node] = stamp(33, 4)
					}
				}
				if pins.accept(stage, forms, releases) != (stage != tc.refuse) {
					t.Fatalf("unexpected file pin result at %s", stage)
				}
				if stage == tc.refuse {
					return
				}
			}
			if tc.refuse != "" {
				t.Fatal("missed refusal stage")
			}
		})
	}
}
