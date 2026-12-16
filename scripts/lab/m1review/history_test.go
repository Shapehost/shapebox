package m1review

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// Seconds 150-152 precede the one-shot process. It runs from 153 to 163,
// and the last read at 193 completes the settlement period.
func historyFixture() []ShowRead {
	old := strings.NewReplacer("=104", "=100", "153000000", "100000000", "163000000", "120000000").Replace(nodeShow)
	running := strings.NewReplacer("MainPID=0", "MainPID=104", "inactive", "active", "dead", "running", "Code=1", "Code=0", "Status=77", "Status=0", "163000000", "0").Replace(nodeShow)
	var reads []ShowRead
	for i := 150; i <= 193; i++ {
		raw := nodeShow
		if i < 153 {
			raw = old
		} else if i < 163 {
			raw = running
		}
		reads = append(reads, ShowRead{Raw: raw, At: time.Duration(i) * time.Second})
	}
	return reads
}

func collectedShow() string {
	return strings.NewReplacer("=153000000", "=0", "=163000000", "=0", "=104", "=0", "Code=1", "Code=0", "Status=77", "Status=0").Replace(nodeShow)
}

func TestReviewHistory(t *testing.T) {
	reads := historyFixture()
	for i := 20; i < len(reads); i++ {
		reads[i].Raw = collectedShow()
	}
	check := func(reads []ShowRead, watch bool, prior int, start time.Duration) {
		t.Helper()
		e, s, err := ReviewHistory(reads, watch, prior)
		if err != nil || e.Sample != s.Sample || e.ExecPID != 104 || e.At != 163*time.Second || e.Code != 1 || e.Status != 77 || e.Result != "success" ||
			s.StartedAt != start || s.ExitedAt != 163*time.Second || len(e.Settle) != 30 || e.Settle[0].ExecPID != 104 || e.Settle[29].ExecPID != 0 || e.Settle[29].At != 193*time.Second ||
			e.Journal != (Journal{}) || e.Marker != (Marker{}) {
			t.Fatalf("wrong history verdict: %v, snapshot %+v, settle count %d", err, s, len(e.Settle))
		}
	}
	check(reads[3:], true, 0, 153*time.Second)
	check(reads, false, 100, 153*time.Second)
	reads[2].Raw = collectedShow()
	check(reads, false, 100, 153*time.Second)
	// A fast exit may be the first evidence of the new process.
	for i := 0; i < 13; i++ {
		reads[i].Raw = collectedShow()
	}
	for i := 13; i < 20; i++ {
		reads[i].Raw = strings.Replace(nodeShow, "153000000", "162500000", 1)
	}
	check(reads, false, 100, 162500*time.Millisecond)
}

func TestRefuseHistory(t *testing.T) {
	reject := func(reads []ShowRead, watch bool, prior int) {
		t.Helper()
		if e, s, err := ReviewHistory(reads, watch, prior); err == nil || e.Complete || s.Complete {
			t.Fatal("accepted invalid poll history")
		}
	}
	reads := historyFixture()
	reject(nil, true, 0)
	reject(reads, true, 0)
	reject(reads[3:], true, 100)
	reject(reads[3:], false, 100)
	reject(reads, false, 0)
	reject(reads, false, 101)
	reject(reads[:13], false, 100)
	reject(reads[:43], false, 100)
	reject(append(reads, make([]ShowRead, 4001-len(reads))...), false, 100)
	for name, change := range map[string]func([]ShowRead){
		"failed prior read":         func(r []ShowRead) { r[1].RC = 1 },
		"malformed running":         func(r []ShowRead) { r[6].Raw += "\n" },
		"failed final read":         func(r []ShowRead) { r[43].RC = 1 },
		"gap before exit":           func(r []ShowRead) { r[12].At-- },
		"gap in settlement":         func(r []ShowRead) { r[42].At++ },
		"duplicate time":            func(r []ShowRead) { r[3].At = r[2].At },
		"collected prior reappears": func(r []ShowRead) { r[1].Raw = collectedShow() },
		"collected exit reappears":  func(r []ShowRead) { r[42].Raw = collectedShow() },
		"collected before exit":     func(r []ShowRead) { r[13].Raw = collectedShow() },
		"running at end":            func(r []ShowRead) { r[43].Raw = r[3].Raw },
		"pid reused":                func(r []ShowRead) { r[3].Raw = strings.ReplaceAll(r[3].Raw, "=104", "=100") },
		"earlier process":           func(r []ShowRead) { r[3].Raw = strings.Replace(r[3].Raw, "153000000", "151999999", 1) },
		"runtime over ten seconds": func(r []ShowRead) {
			for i := 3; i < len(r); i++ {
				r[i].Raw = strings.Replace(r[i].Raw, "153000000", "152999999", 1)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := historyFixture()
			change(r)
			reject(r, false, 100)
		})
	}
	for _, c := range []struct {
		i        int
		from, to string
	}{
		{0, "Status=77", "Status=1"}, {1, "120000000", "120000001"}, {2, "100000000", "100000001"},
		{4, "153000000", "153000001"}, {5, "=104", "=105"}, {8, "NRestarts=0", "NRestarts=1"},
		{13, "Status=77", "Status=1"}, {13, "163000000", "161999999"},
		{43, "Status=77", "Status=1"}, {43, "163000000", "163000001"}, {43, "NRestarts=0", "NRestarts=1"},
	} {
		r := historyFixture()
		r[c.i].Raw = strings.ReplaceAll(r[c.i].Raw, c.from, c.to)
		reject(r, false, 100)
	}
}

func TestHistoryExitObservationBounds(t *testing.T) {
	// Preserve a full settlement and a valid process lifetime. Only the
	// elapsed time to the first observed exit changes at each boundary.
	for _, watch := range []bool{false, true} {
		prior, limit := 100, 90*time.Second
		baseline, started := collectedShow(), 90750*time.Millisecond
		if watch {
			prior, limit = 0, 600*time.Second
			baseline = strings.ReplaceAll(historyFixture()[3].Raw, "153000000", "1000000")
			started = time.Second
		}
		exit := time.Second + limit
		stopped := strings.NewReplacer("153000000", strconv.FormatInt(started.Microseconds(), 10),
			"163000000", strconv.FormatInt(exit.Microseconds(), 10)).Replace(nodeShow)
		for _, late := range []time.Duration{0, 1} {
			var reads []ShowRead
			for at := time.Second; at <= exit+30*time.Second; at += 500 * time.Millisecond {
				raw := baseline
				if at >= exit {
					raw = stopped
				}
				reads = append(reads, ShowRead{Raw: raw, At: at + late})
			}
			reads[0].At = time.Second
			_, _, err := ReviewHistory(reads, watch, prior)
			if (err != nil) != (late > 0) {
				t.Errorf("watch=%v late=%v: %v", watch, late, err)
			}
		}
	}
	for _, late := range []time.Duration{0, 1} {
		reads := historyFixture()[3:]
		for i := 10; i < len(reads); i++ {
			reads[i].Raw = strings.ReplaceAll(reads[i].Raw, "163000000", "162750000")
		}
		// Keep the cadence intact by moving all observation times together.
		for i := range reads {
			reads[i].At += late
		}
		_, _, err := ReviewHistory(reads, true, 0)
		if (err != nil) != (late > 0) {
			t.Errorf("watch capture late=%v: %v", late, err)
		}
	}
}
