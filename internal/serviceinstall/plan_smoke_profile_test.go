package serviceinstall

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	protected "github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

func TestPlanSmokeProfile(t *testing.T) {
	for _, tc := range []struct {
		name                                     string
		automatic, restricted, delegated, accept bool
	}{
		{"automatic", true, true, true, true},
		{"manual", false, false, true, true},
		{"missing restriction", true, false, true, false},
		{"wrong cgroup", true, true, false, false},
		{"manual wrong cgroup", false, false, false, false},
		{"validation failed", true, true, true, false},
		{"private read failed", true, true, true, false},
		{"changed policy", true, true, true, false},
		{"changed formatting", true, true, true, false},
		{"manual changed formatting", false, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "profile.json")
			profile := hostruntime.Profile{RestrictedNetwork: tc.restricted}
			if tc.delegated {
				profile.CgroupRoot = hostruntime.DelegatedCgroupRoot
			}
			raw, err := json.Marshal(profile)
			if err != nil {
				t.Fatal(err)
			}
			write := func(b []byte) {
				t.Helper()
				if err := os.WriteFile(path, b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			write(raw)
			loads, reads := 0, 0
			// Stand in for the root namespace and full artifact scan. Change
			// the input only after decoding the originally protected read.
			load := func(ctx context.Context, file string) (hostruntime.Profile, string, error) {
				loads++
				b, err := protected.ReadSecret(file)
				var p hostruntime.Profile
				if err != nil || json.Unmarshal(b, &p) != nil {
					t.Fatal("invalid fixture", err)
				}
				switch tc.name {
				case "validation failed":
					return p, "", errors.New("artifact mismatch")
				case "private read failed":
					if err := os.Chmod(file, 0644); err != nil {
						t.Fatal(err)
					}
				case "changed formatting", "manual changed formatting":
					write(append(b, '\n'))
				case "changed policy":
					write([]byte(`{"restricted_network":false}`))
				}
				return p, hash(b), nil
			}
			pin := func(file string) (Pin, error) {
				reads++
				b, err := protected.ReadSecret(file)
				return Pin{file, hash(b)}, err
			}
			got, err := planSmokeProfile(t.Context(), Config{SmokeProfileFile: path}, tc.automatic, 1, load, pin)
			if loads != 1 || reads > 1 {
				t.Fatalf("full validations=%d protected rechecks=%d", loads, reads)
			}
			if tc.accept {
				if err != nil || got == nil || *got != (Pin{path, hash(raw)}) || reads != 1 {
					t.Fatalf("pin=%v reads=%d error=%v", got, reads, err)
				}
			} else if err == nil || got != nil {
				t.Fatalf("unexpected pin=%v error=%v", got, err)
			}
		})
	}
}

func TestPlanWithoutSmokeProfile(t *testing.T) {
	for _, automatic := range []bool{false, true} {
		if got, err := planSmokeProfile(t.Context(), Config{}, automatic, 1, nil, nil); got != nil || (err != nil) != automatic {
			t.Fatalf("automatic=%t pin=%v error=%v", automatic, got, err)
		}
	}
}

func TestPlanSmokeProfileQualificationReserve(t *testing.T) {
	// The Linux product reserve fits its explicit shape but exceeds the default.
	product := runtimeprofile.Shape{Version: 1, VCPUs: 1, MemoryMiB: 1024, OverheadMiB: 512, DiskMiB: 3072, SnapshotMiB: 3072, PidsMax: 64}
	defaultReserve := hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}
	productReserve := hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 1536, DiskMiB: 6144}
	limits := hostruntime.FleetLimits{UIDBase: 200000, GIDBase: 200000, VCPUs: 2, MemoryMiB: 3072, DiskMiB: 12288}
	for _, tc := range []struct {
		name    string
		shape   *runtimeprofile.Shape
		reserve hostruntime.QualificationReserve
		cpus    int64
		uid     uint32
		gid     uint32
		refusal string
	}{
		{"default", nil, defaultReserve, 3, 61001, 61001, ""},
		{"explicit", &product, productReserve, 3, 61001, 61001, ""},
		{"default with product reserve", nil, productReserve, 3, 61001, 61001, "vcpus=1, memory_mib=768, disk_mib=768"},
		{"explicit with default reserve", &product, defaultReserve, 3, 61001, 61001, "vcpus=1, memory_mib=1536, disk_mib=6144"},
		{"wrong CPUs", nil, hostruntime.QualificationReserve{VCPUs: 2, MemoryMiB: 768, DiskMiB: 768}, 4, 61001, 61001, "must match"},
		{"missing overhead", &product, hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 1024, DiskMiB: 6144}, 3, 61001, 61001, "must match"},
		{"missing snapshot", &product, hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 1536, DiskMiB: 3072}, 3, 61001, 61001, "must match"},
		{"insufficient CPUs", nil, defaultReserve, 2, 61001, 61001, "exceed available CPUs"},
		{"tenant UID", &product, productReserve, 3, limits.UIDBase, 61001, "identity overlaps"},
		{"tenant GID", nil, defaultReserve, 3, 61001, limits.GIDBase + 1023, "identity overlaps"},
		{"outside ranges", nil, defaultReserve, 3, limits.UIDBase + 1024, limits.GIDBase + 1024, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := hostruntime.Profile{Version: 1, RuntimeProfile: tc.shape, CgroupRoot: hostruntime.DelegatedCgroupRoot, RestrictedNetwork: true, UID: tc.uid, GID: tc.gid}
			if tc.shape != nil {
				profile.RuntimeProfileSHA256 = tc.shape.SHA256()
			}
			raw, err := json.Marshal(profile)
			if err != nil {
				t.Fatal(err)
			}
			want := Pin{"/etc/source/profile.json", hash(raw)}
			cfg := Config{SmokeProfileFile: want.Path, Runtime: &RuntimeConfig{Capacity: limits, QualificationReserve: &tc.reserve}}
			load := func(context.Context, string) (hostruntime.Profile, string, error) {
				return profile, want.SHA256, nil
			}
			pin := func(path string) (Pin, error) { return Pin{path, want.SHA256}, nil }
			got, err := planSmokeProfile(t.Context(), cfg, true, tc.cpus, load, pin)
			if tc.refusal != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refusal) || got != nil {
					t.Fatalf("want refusal containing %q, got pin=%v error=%v", tc.refusal, got, err)
				}
			} else if err != nil || got == nil || *got != want {
				t.Fatalf("want exact profile pin, got pin=%v error=%v", got, err)
			}
		})
	}
}

func TestHistoricalQualificationPlanStillParses(t *testing.T) {
	// An interrupted install can have an old plan whose profile is no longer
	// available. Recovery must still be able to inspect the recorded inputs.
	p := envelopeFixture()
	p.Config.Runtime.QualificationReserve = &hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 1536, DiskMiB: 6144}
	p = sealFixture(p)
	raw, err := PlanFileBytes(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePlan(raw)
	if err != nil || got.Digest != p.Digest {
		t.Fatalf("historical plan digest=%q error=%v", got.Digest, err)
	}
}
