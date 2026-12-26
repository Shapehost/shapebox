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
			in.wait = func(ctx context.Context) (stoppedEvidence, error) {
				calls++
				if calls != 1 {
					t.Fatal("reused capture")
				}
				e := stoppedEvidence{observedRollbackStages: observedRollbackStages{helperFrom: 90}}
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
