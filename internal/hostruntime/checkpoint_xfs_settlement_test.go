package hostruntime

import (
	"testing"
	"testing/synctest"
	"time"
)

// Capture the counter and its monotonic offset together. Time spent logging
// a reading cannot extend the observed interval or shorten the following gap.
type xfsSpaceSample struct {
	elapsed   time.Duration
	available int64
}

// A gap between free-space readings also includes previous disk checks
// and logging. Time only the write callback, including sync and close.
func xfsTimedWrite(write func(), sample func() xfsSpaceSample) (time.Duration, xfsSpaceSample) {
	start := time.Now()
	write()
	elapsed := time.Since(start)
	return elapsed, sample()
}

func TestXFSTimedWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		time.Sleep(70 * time.Millisecond) // earlier comparison
		duration, current := xfsTimedWrite(func() {
			defer time.Sleep(2 * time.Millisecond) // close
			time.Sleep(5 * time.Millisecond)       // write and sync
		}, func() xfsSpaceSample {
			time.Sleep(3 * time.Millisecond) // read mount counters
			row := xfsSpaceSample{elapsed: time.Since(start), available: 4096}
			time.Sleep(20 * time.Millisecond) // log sample
			return row
		})
		if duration != 7*time.Millisecond || current.elapsed != 80*time.Millisecond ||
			current.available != 4096 || time.Since(start) != 100*time.Millisecond {
			t.Fatal("incorrect synced write or sample boundary", duration, current)
		}
	})
}

// The 15-second trace contains at most 61 readings at the fixture cadence.
// Report only the final uninterrupted run at or above the starting baseline.
func xfsReclaimWindow(samples []xfsSpaceSample, baseline, pre int64, deleted time.Duration) (time.Duration, bool) {
	if len(samples) == 0 || pre >= baseline {
		return 0, false
	}
	last := samples[len(samples)-1]
	if last.elapsed < deleted || last.elapsed-deleted > 15*time.Second || last.available < baseline {
		return 0, false
	}
	first := last.elapsed
	for i := len(samples) - 2; i >= 0; i-- {
		s := samples[i]
		if s.elapsed < deleted || s.elapsed >= first {
			return 0, false
		}
		if s.available < baseline || first-s.elapsed > 500*time.Millisecond {
			break
		}
		first = s.elapsed
	}
	if last.elapsed-first < 2*time.Second {
		return 0, false
	}
	return first - deleted, true
}

func TestXFSReclaimWindow(t *testing.T) {
	const deleted = 30 * time.Second
	const baseline = 4096
	trace := func(offsets ...int) []xfsSpaceSample {
		var rows []xfsSpaceSample
		for _, ms := range offsets {
			rows = append(rows, xfsSpaceSample{elapsed: deleted + time.Duration(ms)*time.Millisecond, available: baseline})
		}
		return rows
	}
	for name, rows := range map[string][]xfsSpaceSample{
		"no observations": nil,
		// If logging the last sample takes 180 ms, using the clock after
		// logging would incorrectly credit two seconds of observations.
		"slow final log": trace(0, 260, 520, 780, 1040, 1300, 1560, 1820),
		// One ms spent logging the second reading can mask a 501 ms gap.
		"delayed earlier log": trace(0, 250, 751, 1001, 1251, 1501, 1751, 2001),
		"late confirmation":   trace(13001, 13501, 14001, 14501, 15001),
		"before removal":      trace(-1, 499, 999, 1499, 1999),
		"clock regression":    trace(0, 500, 450, 950, 1450, 1950, 2450),
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := xfsReclaimWindow(rows, baseline, baseline-1, deleted); ok {
				t.Fatal("credited incomplete reclamation evidence")
			}
		})
	}
	rows := trace(12500, 13000, 13500, 14000, 14500, 15000)
	rows[0].available--
	if first, ok := xfsReclaimWindow(rows, baseline, baseline-1, deleted); !ok || first != 13*time.Second {
		t.Fatal("expected recovery exactly at the deadline", first, ok)
	}
	if _, ok := xfsReclaimWindow(rows, baseline, baseline, deleted); ok {
		t.Fatal("no growth before cleanup")
	}
	rows[2].available--
	if _, ok := xfsReclaimWindow(rows, baseline, baseline-1, deleted); ok {
		t.Fatal("credited discontinuous observations")
	}
}
