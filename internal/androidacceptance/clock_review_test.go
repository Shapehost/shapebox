package androidacceptance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestClockReview(t *testing.T) {
	for _, n := range []int{1, 2, 100, 300} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			r := run(t, nil, n)
			r.RunID = "android-accept-abcdef123456"
			raw, err := json.MarshalIndent(r, "", "  ")
			if err != nil || !r.Passed {
				t.Fatal(err, r.Failures)
			}
			raw = append(raw, '\n')
			review := func(data []byte, count int, dwell, tolerance time.Duration) bool {
				return ReviewClock(data, r.RunID, r.Identity["machine_id"], r.Identity["source_create_operation_id"], count, dwell, tolerance)
			}
			if !review(raw, n, 0, 0) {
				t.Fatal("valid report refused")
			}
			if review(raw, n+1, 0, 0) || review(raw, n, 6*time.Second, 0) || review(raw, n, 0, time.Second) || review(bytes.Replace(raw, []byte(`"version": 1`), []byte(`"version": 1,"version": 1`), 1), n, 0, 0) {
				t.Fatal("wrong pins or duplicate accepted")
			}
			if n != 100 {
				return
			}
			var clock *Assertion
			for i, a := range r.Assertions {
				if a.Cycle == n && a.ID == "M0-10.clock" {
					clock = &r.Assertions[i]
				}
			}
			c := &r.Cycles[n-1]
			check := func(want bool) {
				t.Helper()
				v, e := json.MarshalIndent(r, "", "  ")
				if e != nil || review(append(v, '\n'), n, 0, 0) != want {
					t.Fatalf("expected consistency=%t: %v", want, e)
				}
			}
			set := func(before, after int64) {
				c.ClockSample.HostBeforeUnixM = before
				c.ClockSample.HostAfterUnixM = after
				skew, _ := c.ClockSample.compare(r.ClockToleranceMS)
				c.ClockSkewMS = &skew
				clock.Observed = fmt.Sprintf("skew %dms", skew)
			}
			guest := c.ClockSample.GuestUnixS * 1000
			set(guest-1, guest+20000)
			check(true)
			set(guest+5001, guest+5002)
			check(false)
			set(guest+5000, guest+5001)
			check(true)
			clock.Observed = "skew 0ms"
			check(false)
			set(guest, guest)
			c.DwellSeconds = 4.999
			check(false)
			c.DwellSeconds = 5
			check(true)
			c.ClockSample.CurrentOperation = r.Cycles[0].ResumeOperationID
			check(false)
		})
	}
}
