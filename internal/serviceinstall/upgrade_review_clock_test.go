package serviceinstall

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestUpgradeReviewClock(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		elapsed, jump, limit time.Duration
		certificate          bool
		want                 error
	}{
		{"before grant", time.Second - time.Nanosecond, 0, time.Second, false, nil},
		{"at grant", time.Second, 0, time.Second, false, ErrRecoveryRequired},
		{"at certificate margin", time.Second, 0, time.Second, true, nil},
		{"below certificate margin", time.Second + time.Nanosecond, 0, time.Second, true, ErrRecoveryRequired},
		{"middle jump then stall", time.Second, 3 * time.Second, 4 * time.Second, false, ErrRecoveryRequired},
		{"middle jump before expiry", time.Second - time.Nanosecond, 3 * time.Second, 4 * time.Second, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now().Round(0)
				wall := start
				calls := 0
				timer := upgradeReviewClock{clock: func() time.Time {
					calls++
					if calls == 2 {
						time.Sleep(tc.elapsed)
					}
					return wall
				}}
				if timer.sample() != start {
					t.Fatal("wrong initial sample")
				}
				wall = wall.Add(tc.jump)
				if timer.sample() != wall || timer.sample() != wall {
					t.Fatal("elapsed estimate changed the supplied wall time")
				}
				grant, cert := start.Add(time.Minute), start.Add(time.Hour)
				if tc.certificate {
					cert = start.Add(30*time.Minute + tc.limit)
				} else {
					grant = start.Add(tc.limit)
				}
				if got := timer.check(t.Context(), grant, cert); got != tc.want || calls != 3 {
					t.Fatalf("got %v after %d samples, want %v after three", got, calls, tc.want)
				}
			})
		})
	}
}
