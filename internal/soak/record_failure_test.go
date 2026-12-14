package soak

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Read-only descriptors reject appends but can still be closed cleanly.
// A successful later close must not erase the first missing observation.
func TestLostObservationCannotPublishFinishedRun(t *testing.T) {
	for _, name := range []string{SamplesFile, EventsFile, StreamsFile} {
		t.Run(name, func(t *testing.T) {
			f := newFakeCluster()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(f.cpMetrics())) }))
			defer srv.Close()
			c := testConfig(t, Target{Name: "control-plane", URL: srv.URL + "/metrics"})
			c.Workers, c.MaxMachines, c.SessionWorkers = 1, 1, 0
			c.Mix = Mix{Create: 1}
			c.Duration = Duration{time.Hour}
			rec, err := OpenRecorder(c.OutputDirectory)
			if err != nil {
				t.Fatal(err)
			}
			r := &Runner{Cfg: c, API: f, Rec: rec, Scraper: NewScraper(c.KeepBucketsFor)}
			if name == StreamsFile {
				// A pre-existing path must make the lazy stream open fail.
				if err := os.WriteFile(filepath.Join(c.OutputDirectory, name), nil, 0600); err != nil {
					t.Fatal(err)
				}
				r.API = &streamCluster{fakeCluster: f}
				r.Cfg.Mix.Stream = 1
				r.Rand = func(n int) int { return n - 1 }
				r.Cfg.SampleInterval, r.Cfg.PollInterval = Duration{time.Second}, Duration{time.Second}
				if err := r.Cfg.Validate(); err != nil {
					t.Fatal(err)
				}
				r.Cfg.SampleInterval, r.Cfg.PollInterval = c.SampleInterval, c.PollInterval
			} else {
				p := &rec.events
				if name == SamplesFile {
					p = &rec.samples
				}
				if err := (*p).Close(); err != nil {
					t.Fatal(err)
				}
				*p, err = os.Open(filepath.Join(c.OutputDirectory, name))
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if rep, err := r.Run(ctx, "missing"); err == nil || rep.Pass || ctx.Err() != nil || r.recordingErr == nil {
				t.Fatalf("missing evidence failed to stop work: %v", err)
			}
			if len(f.machines) != 0 || (name != SamplesFile && r.actions.Load() < 2) {
				t.Fatal("failed event recording skipped ordinary drain")
			}
			raw, err := os.ReadFile(filepath.Join(c.OutputDirectory, RunFile))
			if err != nil {
				t.Fatal(err)
			}
			var info RunInfo
			if json.Unmarshal(raw, &info) != nil || !info.Finished.IsZero() {
				t.Fatal("published finished metadata over missing evidence")
			}
			if rep, err := BuildReport(c.OutputDirectory); err == nil && rep.Pass {
				t.Fatal("replayed incomplete run passed")
			}
		})
	}
}
