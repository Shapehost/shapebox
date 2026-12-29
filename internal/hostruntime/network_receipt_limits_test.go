package hostruntime

import (
	"reflect"
	"testing"

	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

func TestNetworkReceiptLimits(t *testing.T) {
	defaults := runtimeprofile.DefaultNetworkLimits()
	shape := runtimeprofile.Legacy()
	shape.Network.EgressKbps = 2000
	applied := shape.EffectiveNetworkLimits()
	bad := applied
	bad.MaxConnections = -1
	for _, tc := range []struct {
		name   string
		shape  *runtimeprofile.Shape
		limits *runtimeprofile.NetworkLimits
		valid  bool
	}{
		{"legacy", nil, nil, true},
		{"default", nil, &defaults, true},
		{"default_drift", nil, &applied, false},
		{"custom", &shape, &applied, true},
		{"missing", &shape, nil, false},
		{"partial", &shape, &shape.Network, false},
		{"invalid", &shape, &bad, false},
		{"wrong", &shape, &defaults, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := qualificationReceiptFixture()
			r.HostGeneration.RuntimeProfile = tc.shape
			r.HostGeneration.RuntimeProfileSHA256 = profileRuntimeHash(tc.shape)
			r.GenerationSHA256 = r.HostGeneration.hash()
			n := r.Evidence.Network
			n.Limits = tc.limits
			if n.Passed() != (tc.limits == nil || tc.limits.Complete()) {
				t.Fatal("limit completeness")
			}
			if n.appliedLimitsMatch(r.HostGeneration.EffectiveRuntimeProfile()) != (tc.valid && tc.limits != nil) {
				t.Fatal("live probe limits")
			}
			if n.PassedForProfile(r.HostGeneration.EffectiveRuntimeProfile()) != tc.valid || r.ValidQualificationEvidence() != tc.valid || r.ValidSmokeEvidence() != tc.valid {
				t.Fatal("smoke profile binding")
			}
			s := PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", RuntimeProfile: tc.shape, RuntimeProfileSHA256: profileRuntimeHash(tc.shape), NetworkMode: n.Mode, OperationID: r.OperationID, CommandSHA256: r.GenerationSHA256, ProfileSHA256: r.ProfileSHA256, StartedAt: r.StartedAt, GuestBootID: r.Evidence.GuestBootID, Evidence: r.Evidence, State: "running"}
			s.Evidence.Storage = nil
			s.Evidence.CleanupVerified = false
			if s.ValidObservation() != tc.valid || s.StartedSuccessfully() != tc.valid {
				t.Fatal("running profile binding")
			}
			s.State = "stopped"
			s.StoppedAt = &r.CompletedAt
			s.Evidence.CleanupVerified = true
			if s.ValidObservation() != tc.valid {
				t.Fatal("stopped profile binding")
			}
		})
	}
}

func TestSmokeLimitMismatchReplay(t *testing.T) {
	p, f := fixture(t)
	p.RestrictedNetwork = true
	n := validRetryNetwork()
	n.AllowRetry = nil
	l := runtimeprofile.DefaultNetworkLimits()
	l.MaxConnections++
	n.Limits = &l
	f.e.Network = n
	r, err := run(t.Context(), p, testID, f, fixedGeneration)
	if err != nil || r.Success || r.ErrorCode != "smoke_failed" {
		t.Fatal("mismatched rate accepted", err)
	}
	again, err := run(t.Context(), p, testID, f, fixedGeneration)
	if err != nil || !reflect.DeepEqual(r, again) || f.calls != 1 {
		t.Fatal("failed receipt replay", err)
	}
}
