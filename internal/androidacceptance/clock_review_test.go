package androidacceptance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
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
			last := *c
			c.SourceRuntimeSHA256 = r.Cycles[0].SourceRuntimeSHA256
			check(false)
			*c = last
			c.ResumeRuntimeSHA256 = r.Cycles[0].ResumeRuntimeSHA256
			check(false)
			*c = last
			c.ResumeRuntimeSHA256 = ""
			check(false)
			*c = last
			check(true)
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

func checkReportEvidence(t *testing.T, r *Report, want bool) {
	t.Helper()
	if ok := r.checkCycleEvidence() == nil; ok != want {
		t.Errorf("live review accepted=%t, want %t", ok, want)
	}
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if ok := ReviewClock(append(raw, '\n'), r.RunID, r.Identity["machine_id"], r.Identity["source_create_operation_id"], r.RequestedCycle, 0, 0); ok != want {
		t.Errorf("archived review accepted=%t, want %t", ok, want)
	}
}

func checkLaunchEvidence(t *testing.T, r *Report) {
	t.Helper()
	find := func(id string) int {
		t.Helper()
		i := slices.IndexFunc(r.Assertions, func(a Assertion) bool { return a.ID == id })
		if i < 0 {
			t.Fatal("missing fixture assertion", id)
		}
		return i
	}
	for _, id := range []string{"M6-02.apk_upload", "M6-02.apk_install", "M6-02.apk_list", "M6-02.apk_launch", "M0-10.cold_package_retained", "M0-10.cold_relaunch"} {
		t.Run(id, func(t *testing.T) {
			i := find(id)
			original := r.Assertions
			defer func() { r.Assertions = original }()
			r.Assertions = slices.Delete(slices.Clone(original), i, i+1)
			checkReportEvidence(t, r, false)
			r.Assertions = slices.Insert(slices.Clone(original), i, original[i])
			checkReportEvidence(t, r, false)
		})
	}
	t.Run("apk_identity", func(t *testing.T) {
		saved := r.Identity["apk_sha256"]
		defer func() { r.Identity["apk_sha256"] = saved }()
		delete(r.Identity, "apk_sha256")
		checkReportEvidence(t, r, false)
		r.Identity["apk_sha256"] = strings.Repeat("e", 64)
		checkReportEvidence(t, r, false)
	})
	t.Run("cold_launch_before_list", func(t *testing.T) {
		i, j := find("M0-10.cold_package_retained"), find("M0-10.cold_relaunch")
		a, b := r.Assertions[i], r.Assertions[j]
		defer func() { r.Assertions[i], r.Assertions[j] = a, b }()
		r.Assertions[i], r.Assertions[j] = b, a
		r.Assertions[i].AtSecond, r.Assertions[j].AtSecond = a.AtSecond, b.AtSecond
		checkReportEvidence(t, r, false)
	})
	tapped := r.Assertions[find("M6-02.input.tap")].Observed
	for _, tc := range []struct{ name, id, observed string }{
		{"upload_hash", "M6-02.apk_upload", "sha256=" + strings.Repeat("e", 64)},
		{"install_hash", "M6-02.apk_install", ProbePackage + " " + strings.Repeat("d", 64)},
		{"initial_package", "M6-02.apk_list", ProbePackage + ".other"},
		{"initial_launcher", "M6-02.apk_launch", "com.example.other/.MainActivity"},
		{"cold_package", "M0-10.cold_package_retained", ProbePackage + ".other"},
		{"cold_duplicate", "M0-10.cold_package_retained", ProbePackage + "," + ProbePackage},
		{"cold_launcher", "M0-10.cold_relaunch", "com.example.other/.MainActivity"},
		{"initial_tap", "M6-02.input.tap", "button " + strings.Repeat("a", 64)},
		{"cold_retained_tap", "M0-10.cold.probe_visible", "swipe none " + tapped},
		{"initial_left_button", "M6-02.input.swipe_left", "swipe left button " + strings.Repeat("a", 64)},
		{"cold_left_button", "M0-10.cold.swipe_left", "swipe left button " + strings.Repeat("a", 64)},
		{"cold_wrong_direction", "M0-10.cold.swipe_left", "swipe right"},
		{"cold_wrong_screenshot", "M0-10.cold.screenshot", "png sha256 " + strings.Repeat("f", 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &r.Assertions[find(tc.id)]
			saved := a.Observed
			defer func() { a.Observed = saved }()
			a.Observed = tc.observed
			checkReportEvidence(t, r, false)
		})
	}
	for _, label := range []string{"M6-02.input-initial", "M0-10.cold-initial"} {
		t.Run(label, func(t *testing.T) {
			saved := r.Screenshots[label]
			defer func() { r.Screenshots[label] = saved }()
			delete(r.Screenshots, label)
			checkReportEvidence(t, r, false)
			r.Screenshots[label] = "invalid"
			checkReportEvidence(t, r, false)
			// Valid hashes cannot describe both the untouched and changed frame.
			r.Screenshots[label] = r.Screenshots[strings.TrimSuffix(label, "-initial")+"-after-input"]
			checkReportEvidence(t, r, false)
		})
	}
	t.Run("unchanged_button", func(t *testing.T) {
		original := r.Assertions
		defer func() { r.Assertions = original }()
		r.Assertions = slices.Clone(original)
		for _, prefix := range []string{"M6-02.input", "M0-10.cold"} {
			r.Assertions[find(prefix+".probe_visible")].Observed = "swipe none " + tapped
		}
		checkReportEvidence(t, r, false)
	})
	t.Run("missing_cold_reset", func(t *testing.T) {
		i := find("M0-10.cold.probe_visible")
		original := r.Assertions
		defer func() { r.Assertions = original }()
		r.Assertions = slices.Delete(slices.Clone(original), i, i+1)
		checkReportEvidence(t, r, false)
	})
	t.Run("probe_before_binding", func(t *testing.T) {
		i, j := find("M6-01.binding_matches_node"), find("M6-02.apk_upload")
		a, b := r.Assertions[i], r.Assertions[j]
		defer func() { r.Assertions[i], r.Assertions[j] = a, b }()
		r.Assertions[i], r.Assertions[j] = b, a
		r.Assertions[i].AtSecond, r.Assertions[j].AtSecond = a.AtSecond, b.AtSecond
		checkReportEvidence(t, r, false)
	})
	t.Run("cold_before_boot", func(t *testing.T) {
		i, j := find("M0-10.cold_new_boot"), find("M0-10.cold.probe_visible")
		a, b := r.Assertions[i], r.Assertions[j]
		defer func() { r.Assertions[i], r.Assertions[j] = a, b }()
		r.Assertions[i], r.Assertions[j] = b, a
		r.Assertions[i].AtSecond, r.Assertions[j].AtSecond = a.AtSecond, b.AtSecond
		checkReportEvidence(t, r, false)
	})
	t.Run("checkpoint_id", func(t *testing.T) {
		c := &r.Cycles[len(r.Cycles)-1]
		saved := c.CheckpointID
		defer func() { c.CheckpointID = saved }()
		for _, bad := range []string{saved[:31], saved + "0", strings.Repeat("A", 32), strings.Repeat("g", 32)} {
			c.CheckpointID = bad
			checkReportEvidence(t, r, false)
		}
	})
}

func TestCheckpointObservationsMatchVerdict(t *testing.T) {
	for _, n := range []int{2, 100} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			r := run(t, nil, n)
			r.RunID = "android-accept-abcdef123456"
			checkReportEvidence(t, r, true)
			t.Run("skipped_step", func(t *testing.T) {
				r.Skipped = []string{"checkpoint_cycles: context ended"}
				defer func() { r.Skipped = nil }()
				checkReportEvidence(t, r, false)
			})
			t.Run("launch_evidence", func(t *testing.T) { checkLaunchEvidence(t, r) })
			t.Run("relabelled_clock", func(t *testing.T) {
				prior, last := r.Cycles[n-2], &r.Cycles[n-1]
				saved := *last
				j := slices.IndexFunc(r.Assertions, func(a Assertion) bool {
					return a.Cycle == n && a.ID == "M0-10.clock"
				})
				a := &r.Assertions[j]
				original := a.Observed
				defer func() { *last, a.Observed = saved, original }()
				// Use the previous bracket with the current runtime ID.
				// All per-cycle measurements, including skew, still agree.
				sample := *prior.ClockSample
				sample.CurrentOperation = last.ResumeOperationID
				last.ClockSample = &sample
				last.ClockSkewMS = prior.ClockSkewMS
				a.Observed = fmt.Sprintf("skew %dms", *prior.ClockSkewMS)
				checkReportEvidence(t, r, false)
				for _, delta := range []int64{0, 1} {
					sample.HostBeforeUnixM = prior.ClockSample.HostAfterUnixM + delta
					sample.HostAfterUnixM = sample.HostBeforeUnixM + 1
					sample.GuestUnixS = sample.HostBeforeUnixM / 1000
					skew, within := sample.compare(r.ClockToleranceMS)
					if !within {
						t.Fatal("boundary sample outside tolerance")
					}
					last.ClockSkewMS = &skew
					a.Observed = fmt.Sprintf("skew %dms", skew)
					checkReportEvidence(t, r, delta == 1)
				}
			})
			t.Run("readiness_after_resume", func(t *testing.T) {
				original := r.Assertions
				defer func() { r.Assertions = original }()
				r.Assertions = slices.Clone(original)
				at := func(id string) *float64 {
					t.Helper()
					i := slices.IndexFunc(r.Assertions, func(a Assertion) bool { return a.Cycle == n && a.ID == "M0-10."+id })
					if i < 0 {
						t.Fatal("missing assertion", id)
					}
					return &r.Assertions[i].AtSecond
				}
				suspend, resume, ready := at("suspend"), at("resume"), at("binder_display_ready")
				c := r.Cycles[n-1]
				// Keep the entire dwell between assertions. The resume assertion
				// itself can precede the end of the resume timer.
				*resume = *suspend + c.DwellSeconds
				*ready = *resume + c.ResumeSeconds
				checkReportEvidence(t, r, true)
				// Preserve the verification interval while moving readiness too early.
				*ready -= 2e-9
				*at("input_after_resume") -= 2e-9
				checkReportEvidence(t, r, false)
			})
			t.Run("restored_frame_interval", func(t *testing.T) {
				var ready, display float64
				for _, a := range r.Assertions {
					if a.Cycle != n {
						continue
					}
					switch a.ID {
					case "M0-10.binder_display_ready":
						ready = a.AtSecond
					case "M0-10.display":
						display = a.AtSecond
					}
				}
				if ready <= 0 || display-ready <= 2e-9 {
					t.Fatal("expected measurable readiness-to-display interval")
				}
				const metric = "checkpoint_resume_to_frame"
				i := slices.IndexFunc(r.Measurements, func(m Measurement) bool { return m.Metric == metric })
				if i < 0 {
					t.Fatal("missing frame latency")
				}
				samples, summary := r.samples[metric], r.Measurements[i]
				defer func() { r.samples[metric], r.Measurements[i] = samples, summary }()
				frames := slices.Clone(samples)
				r.samples[metric] = frames
				// Recompute the published summary so only chronology
				// distinguishes the invalid report from the valid one.
				frames[n-1] = r.Cycles[n-1].ResumeSeconds + (display - ready)
				r.Measurements[i] = summarize(metric, frames)
				checkReportEvidence(t, r, true)
				frames[n-1] -= 2e-9
				r.Measurements[i] = summarize(metric, frames)
				checkReportEvidence(t, r, false)
			})
			t.Run("shared_interval", func(t *testing.T) {
				const metric = "checkpoint_cycle"
				i := slices.IndexFunc(r.Measurements, func(m Measurement) bool { return m.Metric == metric })
				last := slices.IndexFunc(r.Assertions, func(a Assertion) bool { return a.Cycle == n })
				if i < 0 || last < 1 {
					t.Fatal("missing cycle boundary")
				}
				original, finish, assertions := r.Cycles, r.FinishedAt, r.Assertions
				samples, summary := r.samples[metric], r.Measurements[i]
				defer func() {
					r.Cycles, r.FinishedAt, r.Assertions = original, finish, assertions
					r.samples[metric], r.Measurements[i] = samples, summary
				}()
				r.Assertions = slices.Clone(assertions)
				r.Cycles = slices.Clone(original)
				r.samples[metric] = slices.Clone(samples)
				// Insert one gap at the last cycle boundary, plus unrelated
				// idle time at the end. Either cycle can use the gap alone.
				extra := finish.Sub(r.StartedAt) + time.Second
				for j := last; j < len(r.Assertions); j++ {
					r.Assertions[j].AtSecond += extra.Seconds()
				}
				r.FinishedAt = finish.Add(2 * extra)
				extend := func(j int) {
					r.Cycles[j].TotalSeconds += extra.Seconds()
					r.samples[metric][j] = r.Cycles[j].TotalSeconds
					r.Measurements[i] = summarize(metric, r.samples[metric])
				}
				extend(n - 2)
				checkReportEvidence(t, r, true)
				extend(n - 1)
				r.Cycles[n-2] = original[n-2]
				r.samples[metric][n-2] = samples[n-2]
				r.Measurements[i] = summarize(metric, r.samples[metric])
				checkReportEvidence(t, r, true)
				// Both isolated claims fit. Together they exceed the available time.
				extend(n - 2)
				checkReportEvidence(t, r, false)
			})
			t.Run("cycle_interval", func(t *testing.T) {
				const metric = "checkpoint_cycle"
				i := slices.IndexFunc(r.Measurements, func(m Measurement) bool { return m.Metric == metric })
				if i < 0 {
					t.Fatal("missing cycle latency")
				}
				samples, summary := r.samples[metric], r.Measurements[i]
				c := &r.Cycles[n-1]
				total, finish := c.TotalSeconds, r.FinishedAt
				defer func() {
					c.TotalSeconds, r.FinishedAt = total, finish
					r.samples[metric], r.Measurements[i] = samples, summary
				}()
				// Extra time after cleanup cannot extend the last cycle, even
				// when the measured sample and its published summary agree.
				extra := finish.Sub(r.StartedAt) + time.Second
				r.FinishedAt = finish.Add(extra)
				checkReportEvidence(t, r, true)
				c.TotalSeconds += extra.Seconds()
				values := slices.Clone(samples)
				values[n-1] = c.TotalSeconds
				r.samples[metric] = values
				r.Measurements[i] = summarize(metric, values)
				checkReportEvidence(t, r, false)
			})
			t.Run("verification_interval", func(t *testing.T) {
				var ready, input float64
				for _, a := range r.Assertions {
					if a.Cycle != n {
						continue
					}
					switch a.ID {
					case "M0-10.binder_display_ready":
						ready = a.AtSecond
					case "M0-10.input_after_resume":
						input = a.AtSecond
					}
				}
				span := input - ready
				if ready <= 0 || span <= 2e-9 {
					t.Fatal("expected measurable readiness-to-input interval")
				}
				c := &r.Cycles[n-1]
				saved := c.VerifySeconds
				defer func() { c.VerifySeconds = saved }()
				c.VerifySeconds = span
				checkReportEvidence(t, r, true)
				c.VerifySeconds = span - 2e-9
				checkReportEvidence(t, r, false)
			})
			observations := make(map[string]*string)
			for i, a := range r.Assertions {
				if a.Cycle == 1 && a.ID == "M0-10.same_incarnation" {
					observations["M0-10.first_incarnation"] = &r.Assertions[i].Observed
				}
				if a.Cycle == n || a.ID == "M0-10.cold_new_boot" {
					observations[a.ID] = &r.Assertions[i].Observed
				}
			}
			if observations["M0-10.same_incarnation"] == nil || observations["M0-10.cold_new_boot"] == nil {
				t.Fatal("missing incarnation or cold boot in fixture")
			}
			t.Run("reused_initial_boot", func(t *testing.T) {
				// Even a consistent series of warm resumes cannot establish
				// a cold restart if the first boot never changed.
				i := slices.IndexFunc(r.Assertions, func(a Assertion) bool { return a.ID == "M6-01.binding_matches_node" })
				if i < 0 {
					t.Fatal("missing initial binding")
				}
				a := &r.Assertions[i]
				saved := *a
				defer func() { *a = saved }()
				_, container, ok := strings.Cut(saved.Observed, " ")
				if !ok {
					t.Fatal("missing initial container")
				}
				a.Observed = *observations["M0-10.cold_new_boot"] + " " + container
				checkReportEvidence(t, r, false)
				a.Observed = "invalid " + container
				checkReportEvidence(t, r, false)
				a.ID = "other"
				checkReportEvidence(t, r, false)
			})
			t.Run("uniform_malformed_epoch", func(t *testing.T) {
				// Equality across resumes alone would accept this malformed epoch.
				saved := r.Assertions
				defer func() { r.Assertions = saved }()
				r.Assertions = append([]Assertion(nil), saved...)
				for i, a := range r.Assertions {
					if a.ID == "M0-10.same_incarnation" {
						r.Assertions[i].Observed = "boot " + *observations["M0-10.cold_new_boot"] +
							" container_epoch abc agent_match=true profile_match=true"
					}
				}
				checkReportEvidence(t, r, false)
			})
			const otherBoot = "ffffffff-ffff-ffff-ffff-ffffffffffff"
			for _, tc := range []struct{ step, bad string }{
				{"cold_new_boot", otherBoot},
				{"first_incarnation", strings.Replace(*observations["M0-10.same_incarnation"], *observations["M0-10.cold_new_boot"], otherBoot, 1)},
				{"suspend", "running"},
				{"resume", "running warm=false"},
				{"binder_display_ready", "ready " + otherBoot},
				{"same_incarnation", strings.Replace(*observations["M0-10.same_incarnation"], "agent_match=true", "agent_match=false", 1)},
				{"same_incarnation", "boot " + *observations["M0-10.cold_new_boot"] + " container_epoch " + strings.Repeat("f", 64) + " agent_match=true profile_match=true"},
				{"adb_loopback_only", "unexpected listener"},
				{"display", "1280x720"},
				{"collect", "running"},
			} {
				t.Run(tc.step, func(t *testing.T) {
					value := observations["M0-10."+tc.step]
					if value == nil || *value == tc.bad {
						t.Fatal("missing or unchanged fixture observation")
					}
					saved := *value
					defer func() { *value = saved }()
					*value = tc.bad
					checkReportEvidence(t, r, false)
				})
			}
		})
	}
}

func TestTeardownObservationsMatchVerdict(t *testing.T) {
	r := run(t, map[string]int{"pending_restart_operation": 1}, 2)
	r.RunID = "android-accept-abcdef123456"
	checkReportEvidence(t, r, true)
	ops := r.Teardown["operations"].([]string)
	extra := slices.Index(ops, hexN(0xffff, 32))
	if extra < 0 {
		t.Fatal("fixture did not scan the transient runtime")
	}
	short := slices.Delete(slices.Clone(ops), extra, extra+1)
	t.Run("omitted transient runtime", func(t *testing.T) {
		defer func() { r.Teardown["operations"] = ops }()
		r.Teardown["operations"] = short
		checkReportEvidence(t, r, false)
	})
	for _, tc := range []struct{ name, id, observed string }{
		{"failed stop", "teardown.stop", "running"},
		{"mixed deletion paths", "teardown.deleted", "already deleted"},
		{"unretired checkpoint", "teardown.checkpoint_delete", "running"},
		{"running machine", "teardown.deleted", "running"},
		{"live process", "teardown.leaks", fmt.Sprintf("%+v", Leaks{Version: 1, Verb: "leaks", Operations: ops, LiveProcesses: []string{"firecracker 123"}})},
		{"partial scan", "teardown.leaks", fmt.Sprintf("%+v", Leaks{Version: 1, Verb: "leaks", Operations: short})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := slices.IndexFunc(r.Assertions, func(a Assertion) bool { return a.ID == tc.id })
			if i < 0 {
				t.Fatalf("missing %s", tc.id)
			}
			saved := r.Assertions[i]
			defer func() { r.Assertions[i] = saved }()
			r.Assertions[i].Observed = tc.observed
			checkReportEvidence(t, r, false)
		})
	}
	// The driver can find a source already deleted with a matching receipt.
	withStop := slices.Clone(r.Assertions)
	r.Assertions = slices.DeleteFunc(r.Assertions, func(a Assertion) bool { return a.ID == "teardown.stop" })
	checkReportEvidence(t, r, true)
	for i, a := range r.Assertions {
		switch a.ID {
		case "teardown.checkpoint_delete":
			r.Assertions[i].Expected = "existing deletion has a matching checkpoint cleanup receipt"
		case "teardown.deleted":
			r.Assertions[i].Observed = "already deleted"
		}
	}
	checkReportEvidence(t, r, true)
	for i, a := range withStop {
		if a.ID == "teardown.stop" {
			r.Assertions = slices.Insert(r.Assertions, i, a)
			checkReportEvidence(t, r, false)
			break
		}
	}
}
