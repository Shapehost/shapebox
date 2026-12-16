package soak

import (
	"math"
	"slices"
	"strings"
)

// Both product targets export these unlabelled gauges even when idle.
const (
	processFDs        = "shapebox_process_open_fds"
	processGoroutines = "shapebox_go_goroutines"
	processRSS        = "shapebox_process_resident_memory_bytes"
	processPause      = "shapebox_go_gc_pause_p99_seconds"
)

var processGauges = [...]string{processFDs, processGoroutines, processRSS, processPause}

// Check every successful observation, including those outside the shared
// endpoints of combined runs. A later tenant cannot supply a missing gauge.
func processEvidence(target string, t *targetSamples) Check {
	c := Check{Name: "process_evidence", Target: target, Status: "fail", Limit: "complete process gauges on every successful scrape"}
	if t.lastObserved == nil {
		c.Detail = "no successful process observation"
		return c
	}
	for i := range t.all {
		s := &t.all[i]
		if !s.OK {
			continue
		}
		for _, metric := range processGauges {
			v, ok := s.Values[metric]
			if !ok || !validProcessGauge(metric, v) {
				c.Detail = "missing or invalid " + metric + " during " + s.Phase
				return c
			}
		}
		// Combine may select either of two simultaneous endpoint scrapes.
		// Never let run order decide whether a leak passes.
		for _, endpoint := range []*Sample{t.lastBaseline, t.lastFinal} {
			if endpoint == nil || endpoint.Phase != s.Phase || !endpoint.Time.Equal(s.Time) {
				continue
			}
			for _, metric := range processGauges {
				if endpoint.Values[metric] != s.Values[metric] {
					c.Detail = "conflicting " + metric + " at " + s.Phase + " endpoint"
					return c
				}
			}
		}
		for key := range s.Values {
			name, _, labelled := strings.Cut(key, "{")
			if labelled && slices.Contains(processGauges[:], name) {
				c.Detail = "unexpected labels on " + name + " during " + s.Phase
				return c
			}
		}
	}
	c.Status = "pass"
	return c
}

func validProcessGauge(metric string, v float64) bool {
	if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return false
	}
	switch metric {
	case processPause:
		return true
	case processFDs:
		// Older unversioned readings saturated at 65536. A recording
		// at that boundary cannot establish the true descriptor count.
		return v < 65536 && math.Trunc(v) == v
	default:
		return v > 0 && math.Trunc(v) == v
	}
}
