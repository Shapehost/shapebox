package serviceinstall

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestRestoredFleetSource(t *testing.T) {
	c := newConfiguredLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
		f.e.CertificateExpires = time.Now().UTC().Truncate(time.Second).Add(time.Hour)
	})
	f := newModernObserverFixture(t, c, 8)
	reviewed := hash([]byte(f.records["plan.json"]))
	original := restoredFleetSource{
		installation: f.proof.Installed.Digest, reviewed: reviewed, generation: f.proof.Generation.SHA256(), boot: f.proof.Generation.BootID,
		capacity: f.proof.Installed.Config.Runtime.Capacity, process: f.helper.process,
		invocation: strings.Repeat("a", 32), captured: f.helper.helper.started - 1,
	}
	// The kernel may reuse the numeric PID. Start ticks and systemd's
	// monotonic start timestamp must each advance in their own units.
	original.process.start--
	t.Run("reused_pid", func(t *testing.T) {
		if !original.matches(f.proof, reviewed, f.helper) {
			t.Fatal("refused restored helper with a fresh invocation and later start")
		}
	})
	for _, tc := range []struct {
		name   string
		change func(*restoredFleetSource)
	}{
		{"installation", func(s *restoredFleetSource) { s.installation = hash([]byte("other installation")) }},
		{"plan", func(s *restoredFleetSource) { s.reviewed = hash([]byte("other plan")) }},
		{"generation", func(s *restoredFleetSource) { s.generation = f.reg.Generation }},
		{"boot", func(s *restoredFleetSource) { s.boot = hiBootB }},
		{"capacity", func(s *restoredFleetSource) { s.capacity.DiskMiB++ }},
		{"executable", func(s *restoredFleetSource) { s.process.executable.Ino++ }},
		{"digest", func(s *restoredFleetSource) { s.process.digest = f.plan.Binding.TargetAgentSHA256 }},
		{"unpinned", func(s *restoredFleetSource) { s.process.start = 0 }},
		{"invocation", func(s *restoredFleetSource) { s.invocation = f.helper.helper.invocation }},
		{"invalid_invocation", func(s *restoredFleetSource) { s.invocation = strings.Repeat("0", 32) }},
		{"zero_capture", func(s *restoredFleetSource) { s.captured = 0 }},
		{"capture_at_start", func(s *restoredFleetSource) { s.captured = f.helper.helper.started }},
		{"capture_after_start", func(s *restoredFleetSource) { s.captured = f.helper.helper.started + 1 }},
		{"equal_ticks", func(s *restoredFleetSource) { s.process.start = f.helper.process.start }},
		{"older_restart", func(s *restoredFleetSource) { s.process.start = f.helper.process.start + 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := original
			tc.change(&source)
			if source.matches(f.proof, reviewed, f.helper) {
				t.Fatal("accepted inconsistent pre-upgrade fleet observation")
			}
		})
	}
}

func TestCaptureRestoredFleetSource(t *testing.T) {
	c := newConfiguredLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
		f.e.CertificateExpires = time.Now().UTC().Truncate(time.Second).Add(time.Hour)
	})
	f := newModernObserverFixture(t, c, 8)
	installed := f.proof.Installed
	g := f.proof.Generation
	u := f.units
	// Sample the original running helper before the restart moves its cgroup.
	u.cgroupDevice, u.cgroupInode = g.CgroupDevice, g.CgroupInode
	want := restoredFleetSource{
		installation: installed.Digest, reviewed: f.reg.Binding.PlanSHA256, generation: g.SHA256(), boot: g.BootID,
		units: u.stageUnitsDigest(), capacity: installed.Config.Runtime.Capacity, process: u.process,
		invocation: u.helper.invocation, captured: u.node.changed + 1,
	}
	for _, name := range []string{"success", "wrong_generation", "drift", "node_drift", "node_missing", "node_clock", "forwarding_clock", "first_owner", "second_owner", "stale_clock", "canceled"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			var steps []string
			var reads, checks int
			live := runningReportReview{
				observe: func(_ context.Context, p Plan, digest string) (runningUpgradeUnits, error) {
					steps = append(steps, "observe")
					if p.Digest != installed.Digest || digest != u.process.digest {
						t.Fatal("wrong installation or helper digest")
					}
					reads++
					sample := u
					if name == "forwarding_clock" {
						sample.forwarding.changed = want.captured + 1
					}
					if name == "node_drift" && reads == 2 {
						sample.nodeProcess.start++
					}
					if name == "node_missing" {
						sample.nodeProcess.pid = 0
					}
					if name == "drift" && reads == 2 {
						sample.process.start++
					}
					return sample, nil
				},
				generation: func(_ context.Context, pid int) (hostruntime.GenerationObservation, error) {
					steps = append(steps, "generation")
					if pid != u.process.pid {
						t.Fatal("wrong helper PID")
					}
					observed := g
					if name == "wrong_generation" {
						observed.WorkspaceInode++
					}
					return hostruntime.GenerationObservation{
						Version: 1, Scope: "generation_observation", Generation: observed, SHA256: observed.SHA256(),
					}, nil
				},
			}
			owns := func(_ context.Context, process upgradeHelperProcess) bool {
				steps = append(steps, "owns")
				if process != u.process {
					t.Fatal("unexpected helper identity")
				}
				checks++
				if name == "canceled" && checks == 2 {
					cancel()
				}
				return !(name == "first_owner" && checks == 1 || name == "second_owner" && checks == 2)
			}
			clock := func() (uint64, error) {
				steps = append(steps, "clock")
				if name == "node_clock" {
					return u.node.changed - 1, nil
				}
				if name == "stale_clock" {
					return u.helper.changed - 1, nil
				}
				return want.captured, nil
			}
			got, err := captureRestoredFleetSource(ctx, installed, want.reviewed, want.generation, live, owns, clock)
			if name == "success" {
				if err != nil || got != want || strings.Join(steps, "/") != "observe/owns/generation/observe/clock/owns" {
					t.Fatal("incomplete source observation", steps, err)
				}
				return
			}
			if !errors.Is(err, ErrRecoveryRequired) || got != (restoredFleetSource{}) {
				t.Fatal("unexpected source observation after failed review", steps, err)
			}
		})
	}
}

func testStageSource() restoredFleetSource {
	return restoredFleetSource{
		units: hash([]byte("units")), installation: hash([]byte("installation")), reviewed: hash([]byte("plan")),
		generation: hash([]byte("generation")), boot: hiBootA,
		capacity: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 131072, VCPUs: 2, MemoryMiB: 2048, DiskMiB: 4096},
		process: upgradeHelperProcess{
			pid: 42, start: 17, digest: hash([]byte("helper")),
			executable: upgradeJournalStamp{Dev: 1, Ino: 2, Size: 128},
		},
		invocation: strings.Repeat("a", 32), captured: 97,
	}
}

func TestRestoredFleetStageDigest(t *testing.T) {
	source := testStageSource()
	t.Run("observation", func(t *testing.T) {
		f := newUpgradeFixture(t)
		raw := string(upgradeJSON(t, f.e))
		original := source.observationDigest(raw)
		trust := hash([]byte("trust"))
		bound := source.boundDigest(raw, trust)
		if !validHash(bound) || bound == source.boundDigest(raw, hash(nil)) || source.boundDigest(raw, "") != "" {
			t.Fatal("ignored trust pins")
		}
		observer := &stageObserver{done: make(chan struct{}), evidence: f.e, reviewed: source.reviewed}
		if observer.bindSource(t.Context(), source, trust, func(context.Context) bool { return true }) != nil || observer.readySource.Load().digest != bound {
			t.Fatal("independent source binding")
		}
		other := source
		other.captured++
		f.e.Host.ObservedAt = f.e.Host.ObservedAt.Add(time.Microsecond)
		if !validHash(original) || other.observationDigest(raw) != original || source.observationDigest(string(upgradeJSON(t, f.e))) == original ||
			source.observationDigest("") != "" || source.observationDigest(strings.Repeat("x", 128<<10+1)) != "" {
			t.Fatal("wrong observation binding")
		}
		other.invocation = ""
		if other.observationDigest(raw) != "" {
			t.Fatal("missing source identity")
		}
	})
	want := source.stageDigest()
	if !validHash(want) || source.stageDigest() != want {
		t.Fatal("missing or unstable source digest")
	}
	t.Run("capture_time", func(t *testing.T) {
		other := source
		other.captured++
		if other.stageDigest() != want {
			t.Fatal("independent captures of the same source must agree")
		}
	})
	for _, tc := range []struct {
		name   string
		change func(*restoredFleetSource)
	}{
		{"installation", func(s *restoredFleetSource) { s.installation = hash([]byte("other")) }},
		{"plan", func(s *restoredFleetSource) { s.reviewed = hash([]byte("other")) }},
		{"generation", func(s *restoredFleetSource) { s.generation = hash([]byte("other")) }},
		{"boot", func(s *restoredFleetSource) { s.boot = hiBootB }},
		{"units", func(s *restoredFleetSource) { s.units = hash(nil) }},
		{"uid", func(s *restoredFleetSource) { s.capacity.UIDBase++ }},
		{"gid", func(s *restoredFleetSource) { s.capacity.GIDBase++ }},
		{"vcpus", func(s *restoredFleetSource) { s.capacity.VCPUs++ }},
		{"memory", func(s *restoredFleetSource) { s.capacity.MemoryMiB++ }},
		{"disk", func(s *restoredFleetSource) { s.capacity.DiskMiB++ }},
		{"zero_capacity", func(s *restoredFleetSource) { s.capacity = hostruntime.FleetLimits{} }},
		{"pid", func(s *restoredFleetSource) { s.process.pid++ }},
		{"start", func(s *restoredFleetSource) { s.process.start++ }},
		{"digest", func(s *restoredFleetSource) { s.process.digest = hash([]byte("other")) }},
		{"device", func(s *restoredFleetSource) { s.process.executable.Dev++ }},
		{"inode", func(s *restoredFleetSource) { s.process.executable.Ino++ }},
		{"size", func(s *restoredFleetSource) { s.process.executable.Size++ }},
		{"ctime_sec", func(s *restoredFleetSource) { s.process.executable.Changed.Sec++ }},
		{"ctime_nsec", func(s *restoredFleetSource) { s.process.executable.Changed.Nsec++ }},
		{"invocation", func(s *restoredFleetSource) { s.invocation = strings.Repeat("b", 32) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := source
			tc.change(&other)
			if got := other.stageDigest(); !validHash(got) || got == want {
				t.Fatal("source change did not yield a distinct digest")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*restoredFleetSource)
	}{
		{"missing_units", func(s *restoredFleetSource) { s.units = "" }},
		{"bad_installation", func(s *restoredFleetSource) { s.installation = "" }},
		{"bad_plan", func(s *restoredFleetSource) { s.reviewed = strings.Repeat("x", 64) }},
		{"bad_generation", func(s *restoredFleetSource) { s.generation = s.generation[:63] }},
		{"bad_boot", func(s *restoredFleetSource) { s.boot = "unknown" }},
		{"bad_pid", func(s *restoredFleetSource) { s.process.pid = 1 }},
		{"bad_start", func(s *restoredFleetSource) { s.process.start = 0 }},
		{"bad_digest", func(s *restoredFleetSource) { s.process.digest = strings.Repeat("A", 64) }},
		{"bad_inode", func(s *restoredFleetSource) { s.process.executable.Ino = 0 }},
		{"bad_size", func(s *restoredFleetSource) { s.process.executable.Size = 0 }},
		{"oversize", func(s *restoredFleetSource) { s.process.executable.Size = 512<<20 + 1 }},
		{"bad_invocation", func(s *restoredFleetSource) { s.invocation = strings.Repeat("g", 32) }},
		{"zero_invocation", func(s *restoredFleetSource) { s.invocation = strings.Repeat("0", 32) }},
		{"zero_capture", func(s *restoredFleetSource) { s.captured = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := source
			tc.change(&other)
			if other.stageDigest() != "" {
				t.Fatal("invalid source yielded a digest")
			}
		})
	}
}
