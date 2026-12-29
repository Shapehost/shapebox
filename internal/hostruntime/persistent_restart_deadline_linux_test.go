package hostruntime

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

func TestRestartDeadlineDuringHandoff(t *testing.T) {
	for _, tc := range []struct {
		name     string
		service  bool
		expireAt int
	}{
		{"grant_root", false, 1},
		{"grant_data", false, 2},
		{"service_root", true, 1},
		{"service_data", true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, r := restartFixture(t)
			id := r.Spec.OperationID
			phase := restartPhaseForTest(t, m, id)
			synctest.Test(t, func(t *testing.T) {
				const budget = 5 * time.Second
				limited, cancel := context.WithTimeout(t.Context(), budget)
				defer cancel()
				service, request := t.Context(), limited
				if tc.service {
					service, request = limited, t.Context()
				}
				launch, _, release := persistentLaunchContexts(service, request)
				defer release()
				calls := 0
				err := prepareRestartHandoffWithClone(launch, m.p, phase, func(dst, src int) error {
					calls++
					if launch.Err() != nil {
						t.Fatal("started another copy after deadline")
					}
					if calls == tc.expireAt {
						// A late clone must not proceed to the mode change.
						if err := unix.Fchmod(dst, 0400); err != nil {
							t.Fatal(err)
						}
						// A clone already in progress can finish after the deadline.
						time.Sleep(budget)
						synctest.Wait()
					}
					return copyCloneForTest(dst, src)
				})
				if calls != tc.expireAt || !errors.Is(err, context.DeadlineExceeded) || launchAdmissionError(request, launch) != context.DeadlineExceeded {
					t.Fatal("expected expired handoff", calls, err, launch.Err())
				}
			})

			jail, err := openRetainedJail(m.p.Workspace, id)
			if err != nil {
				t.Fatal(err)
			}
			var st unix.Stat_t
			err = unix.Fstatat(jail, []string{"root.ext4", "data.ext4"}[tc.expireAt-1], &st, unix.AT_SYMLINK_NOFOLLOW)
			unix.Close(jail)
			if err != nil || st.Mode&0777 != 0400 {
				t.Fatal("expired clone metadata changed", st.Mode, err)
			}
			// Even two copied files are unverified staging until preparation
			// succeeds. The original owner must still match both exact seals.
			phase = restartPhaseForTest(t, m, id)
			if !sameRestartRecord(phase.Record, r) || phase.Prepared || phase.Committed || phase.Retired || phase.Launch {
				t.Fatal("deadline advanced restart lineage", phase)
			}
			if err := verifyRestartPair(t.Context(), m.p, testID, r, true); err != nil {
				t.Fatal("predecessor changed", err)
			}
			copies := 0
			err = prepareRestartHandoffWithClone(t.Context(), m.p, phase, func(dst, src int) error {
				copies++
				return copyCloneForTest(dst, src)
			})
			if err != nil || copies != 2 {
				t.Fatal("retry did not rebuild both disks", copies, err)
			}
			phase = restartPhaseForTest(t, m, id)
			if !sameRestartRecord(phase.Record, r) || !phase.Prepared || !phase.Committed || !phase.Retired || phase.Launch {
				t.Fatal("unexpected retry lineage", phase)
			}
			if err := persistentDeletedAbsent(m.p.Workspace, testID); err != nil {
				t.Fatal("predecessor still present", err)
			}
			if err := verifyRestartPair(t.Context(), m.p, id, r, false); err != nil {
				t.Fatal("successor changed", err)
			}
		})
	}
}
