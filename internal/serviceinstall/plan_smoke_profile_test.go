package serviceinstall

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	protected "github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/hostruntime"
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
			got, err := planSmokeProfile(t.Context(), path, tc.automatic, load, pin)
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
		if got, err := planSmokeProfile(t.Context(), "", automatic, nil, nil); got != nil || (err != nil) != automatic {
			t.Fatalf("automatic=%t pin=%v error=%v", automatic, got, err)
		}
	}
}
