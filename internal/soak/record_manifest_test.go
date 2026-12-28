package soak

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/streamdriver"
)

func TestReplayChecksEveryRecordedFile(t *testing.T) {
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	rec, err := OpenRecorder(dir)
	must(err)
	for i, phase := range []string{PhaseBaseline, PhaseSteady, PhaseFinal, PhaseFinal} {
		// Match the legacy peer's simultaneous observations. The cases
		// below isolate recording integrity from accounting conflicts.
		reserved := 0.0
		if phase == PhaseSteady {
			reserved = 5
		}
		must(rec.Sample(Sample{Time: at(i), Phase: phase, Target: "cp", OK: true, Values: withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": reserved})}))
	}
	for i := 1; i <= 2; i++ {
		must(rec.Event(Event{Time: at(1), Phase: PhaseSteady, Worker: i, Action: "stream_terminal", Machine: "m00001", Outcome: "success"}))
		must(rec.Stream(StreamRecord{Time: at(1), Phase: PhaseSteady, Worker: i, Machine: "m00001", Result: streamdriver.Result{Kind: streamdriver.Terminal, Streams: 1, Steps: 1, Latency: testStepLatency(1)}}))
	}
	must(rec.Event(Event{Time: at(2), Phase: PhaseDrain, Machine: "m00001", Action: "drain_delete", Outcome: "success"}))
	records, err := rec.closeWithManifest()
	must(err)
	info := RunInfo{Workers: 2, RecordVersion: 1, Records: records, RunID: "new", Started: at(0), SteadyStart: at(1), DrainStart: at(2), Finished: at(3), Duration: Duration{time.Minute}, Targets: []string{"cp"}, Mix: Mix{Stream: 1}}
	writeInfo := func(i RunInfo) {
		raw, err := json.Marshal(i)
		must(err)
		must(os.WriteFile(filepath.Join(dir, RunFile), raw, 0600))
	}
	// A legacy peer may supply shared measurements, never missing records.
	info.Tolerances = Tolerances{OpenFDs: 1, Goroutines: 1, ActionFailure: 0.5, ScrapeFailure: 0.5}
	writeInfo(info)
	peer := writeRun(t, fakeRun{id: "archive", baseline: []int{0}, steady: 1, drain: 2, final: []int{3}, finished: 3})
	if rep, err := BuildReport(dir); err != nil || !rep.Pass {
		t.Fatalf("clean single: %v %+v", err, rep.Checks)
	}
	if rep, err := Combine([]string{peer, dir}); err != nil || !rep.Pass {
		t.Fatalf("clean mixed archive: %v %+v", err, rep.Checks)
	}
	refuse := func(t *testing.T) {
		t.Helper()
		if rep, err := BuildReport(dir); err == nil || rep.Pass {
			t.Error("accepted damaged run")
		}
		if rep, err := Combine([]string{peer, dir}); err == nil || rep.Pass {
			t.Error("pooled damaged run")
		}
	}
	for _, file := range []string{SamplesFile, EventsFile, StreamsFile} {
		path := filepath.Join(dir, file)
		raw, err := os.ReadFile(path)
		must(err)
		first, _, _ := bytes.Cut(raw, []byte("\n"))
		prefix := raw[:bytes.LastIndexByte(raw[:len(raw)-1], '\n')+1]
		for name, data := range map[string][]byte{
			"missing":                 nil,
			"lost complete last row":  prefix,
			"extra duplicate":         bytes.Join([][]byte{raw, first, {'\n'}}, nil),
			"replace last with first": bytes.Join([][]byte{prefix, first, {'\n'}}, nil),
			"missing newline":         raw[:len(raw)-1],
			"partial tail":            bytes.Join([][]byte{raw, {'{'}}, nil),
		} {
			t.Run(file+"/"+name, func(t *testing.T) {
				if data == nil {
					must(os.Remove(path))
				} else {
					must(os.WriteFile(path, data, 0600))
				}
				refuse(t)
				must(os.WriteFile(path, raw, 0600))
			})
		}
	}
	for _, name := range []string{"unknown version", "missing manifest", "wrong count", "missing streams"} {
		t.Run(name, func(t *testing.T) {
			broken := info
			broken.Records = maps.Clone(info.Records)
			switch name {
			case "unknown version":
				broken.RecordVersion++
			case "missing manifest":
				broken.Records = nil
			case "wrong count":
				entry := broken.Records[EventsFile]
				entry.Rows++
				broken.Records[EventsFile] = entry
			case "missing streams":
				delete(broken.Records, StreamsFile)
			}
			writeInfo(broken)
			refuse(t)
		})
	}
}

func TestRunnerPublishesRecordingManifest(t *testing.T) {
	var dir string
	runFake(t, newFakeCluster(), func(c *Config) { dir = c.OutputDirectory })
	run, err := loadRun(dir)
	if err != nil {
		t.Fatal(err)
	}
	if run.info.RecordVersion != 1 || run.info.Records[SamplesFile].Rows != int64(len(run.samples)) ||
		run.info.Records[EventsFile].Rows != int64(len(run.events)) || run.info.Records[StreamsFile].Rows != 0 {
		t.Fatal("finished run missing recording manifest")
	}
	if err := os.WriteFile(filepath.Join(dir, StreamsFile), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildReport(dir); err == nil {
		t.Fatal("accepted unrecorded stream file")
	}
}
