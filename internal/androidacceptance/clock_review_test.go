package androidacceptance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestClockReview(t *testing.T) {
	for _, n := range []int{1, 2, 10, 11, 19, 20, 100, 300} {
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
			for _, m := range r.Measurements {
				if m.Metric == "checkpoint_resume_to_frame" && len(m.Values) != n {
					t.Fatalf("got %d frame times for %d cycles", len(m.Values), n)
				}
			}
			if n != 100 {
				return
			}
			var clock, suspend, resume *Assertion
			for i, a := range r.Assertions {
				if a.Cycle != n {
					continue
				}
				switch a.ID {
				case "M0-10.suspend":
					suspend = &r.Assertions[i]
				case "M0-10.resume":
					resume = &r.Assertions[i]
				case "M0-10.clock":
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
			// A monotone sequence can still contradict the measured sleep.
			at := resume.AtSecond
			resume.AtSecond = suspend.AtSecond + c.DwellSeconds
			check(true)
			resume.AtSecond -= 1e-6
			check(false)
			resume.AtSecond = at
			check(true)
			set := func(before, after int64) {
				c.ClockSample.HostBeforeUnixM = before
				c.ClockSample.HostAfterUnixM = after
				skew, _ := c.ClockSample.compare(r.ClockToleranceMS)
				c.ClockSkewMS = &skew
				clock.Observed = fmt.Sprintf("skew %dms", skew)
			}
			guest := c.ClockSample.GuestUnixS * 1000
			if ReviewClock(raw, r.RunID, r.Identity["machine_id"], r.Identity["cold_restart_operation_id"], n, 0, 0) {
				t.Fatal("wrong owner accepted")
			}
			original := c.ClockSample
			c.ClockSample = nil // legacy skew alone
			check(false)
			c.ClockSample = original
			*c.ClockSkewMS++
			check(false)
			*c.ClockSkewMS--
			for i, m := range r.Measurements {
				switch m.Metric {
				case "checkpoint_cycle":
					r.Measurements[i].Metric = "missing"
				case "checkpoint_suspend":
					r.Measurements[i].Median++
				case "checkpoint_collect":
					r.Measurements[i].Samples++
				case "checkpoint_resume":
					r.Measurements[i].P95 = nil
				case "checkpoint_resume_to_frame":
					r.Measurements[i].Values = nil
					check(false)
					r.Measurements[i] = m
					r.Measurements[i].Values = m.Values[:n-1]
					check(false)
					// Even a self-consistent summary cannot excuse a bad last frame.
					frames := append([]float64(nil), m.Values...)
					for _, bad := range []float64{c.ResumeSeconds / 2, c.TotalSeconds + 1} {
						frames[n-1] = bad
						r.Measurements[i] = summarize(m.Metric, frames)
						check(false)
					}
					r.Measurements[i] = m
					r.Measurements[i].P95 = nil
					check(false)
					r.Measurements[i] = m
					r.Measurements[i].Min = c.ResumeSeconds / 2
					check(false)
					r.Measurements[i] = m
					r.Measurements[i].Max = c.TotalSeconds + 1
				default:
					continue
				}
				check(false)
				r.Measurements[i] = m
			}
			check(true)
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
