package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func artifactGeneration(ctx context.Context, p Profile) (HostGeneration, error) {
	g, e := fixedGeneration(ctx, p)
	g.Artifacts = &RuntimeArtifacts{Architecture: g.Architecture, Helper: g.HelperSHA256, Firecracker: p.Firecracker.SHA256, Jailer: p.Jailer.SHA256, Kernel: p.Kernel.SHA256, RootFS: p.RootFS.SHA256, DataDisk: p.DataDisk.SHA256}
	g.PreflightPolicySHA256 = profileHash(p)
	return g, e
}
func TestArtifactGenerationEqualityUsesContent(t *testing.T) {
	p, f := fixture(t)
	a, _ := artifactGeneration(context.Background(), p)
	b, _ := artifactGeneration(context.Background(), p)
	if a.Artifacts == b.Artifacts || a.hash() != b.hash() {
		t.Fatal("equal artifact content must have equal canonical generation digest")
	}
	r, e := run(context.Background(), p, testID, f, artifactGeneration)
	if e != nil || !r.Success {
		t.Fatalf("separate equal artifact allocations caused drift: %+v %v", r, e)
	}
	if _, e = run(context.Background(), p, testID, f, artifactGeneration); e != nil || f.calls != 1 {
		t.Fatal("content-identical replay failed", e)
	}
}
func TestEachArtifactChangeInvalidatesGeneration(t *testing.T) {
	changes := map[string]func(*RuntimeArtifacts){
		"helper":      func(a *RuntimeArtifacts) { a.Helper = strings.Repeat("a", 64) },
		"firecracker": func(a *RuntimeArtifacts) { a.Firecracker = strings.Repeat("a", 64) },
		"jailer":      func(a *RuntimeArtifacts) { a.Jailer = strings.Repeat("a", 64) },
		"kernel":      func(a *RuntimeArtifacts) { a.Kernel = strings.Repeat("a", 64) },
		"rootfs":      func(a *RuntimeArtifacts) { a.RootFS = strings.Repeat("a", 64) },
		"data_disk":   func(a *RuntimeArtifacts) { a.DataDisk = strings.Repeat("a", 64) },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			p, f := fixture(t)
			first, e := run(context.Background(), p, testID, f, artifactGeneration)
			if e != nil {
				t.Fatal(e)
			}
			changed := func(ctx context.Context, p Profile) (HostGeneration, error) {
				g, e := artifactGeneration(ctx, p)
				change(g.Artifacts)
				if name == "helper" {
					g.HelperSHA256 = g.Artifacts.Helper
				}
				return g, e
			}
			g, e := changed(context.Background(), p)
			if e != nil || !g.valid() || g.hash() == first.GenerationSHA256 {
				t.Fatal("artifact not bound", e)
			}
			if _, e = run(context.Background(), p, testID, f, changed); !errors.Is(e, ErrGenerationConflict) || f.calls != 1 {
				t.Fatal("artifact change replayed or relaunched", e)
			}
		})
	}
}
func qualificationReceipt(t *testing.T) Receipt {
	t.Helper()
	p, f := fixture(t)
	f.e.GuestBootID = "01234567-89ab-cdef-0123-456789abcdef"
	f.e.Network = &NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true, PrivateDenied: true, MetadataDenied: true, GatewayDenied: true, OtherPortDenied: true, SpoofedIPDenied: true, SpoofedMACDenied: true, IPv6Denied: true, Counters: map[string]uint64{"private_drops": 2, "host_drops": 1, "other_drops": 1, "ip_spoof_drops": 1, "mac_spoof_drops": 1, "ipv6_drops": 1}}
	r, e := run(context.Background(), p, testID, f, artifactGeneration)
	if e != nil || !r.ValidQualificationEvidence() {
		t.Fatalf("invalid positive fixture: %+v %v", r, e)
	}
	return r
}
func TestArtifactsRequiredForQualificationButHistoryRemainsReadable(t *testing.T) {
	for _, name := range []string{"missing", "invalid_digest", "wrong_architecture", "helper_mismatch"} {
		t.Run(name, func(t *testing.T) {
			r := qualificationReceipt(t)
			switch name {
			case "missing":
				r.HostGeneration.Artifacts = nil
			case "invalid_digest":
				r.HostGeneration.Artifacts.RootFS = "invalid"
			case "wrong_architecture":
				r.HostGeneration.Artifacts.Architecture = "arm64"
			case "helper_mismatch":
				r.HostGeneration.Artifacts.Helper = strings.Repeat("a", 64)
			}
			r.GenerationSHA256 = r.HostGeneration.hash()
			data, e := json.Marshal(r)
			if e != nil {
				t.Fatal(e)
			}
			var historical Receipt
			if e = json.Unmarshal(data, &historical); e != nil {
				t.Fatal("historical evidence unreadable", e)
			}
			if historical.ValidQualificationEvidence() {
				t.Fatal("incomplete or invalid artifacts qualified")
			}
			if name == "missing" && !historical.ValidSmokeEvidence() {
				t.Fatal("legacy smoke evidence lost historical validity")
			}
		})
	}
}

func TestArtifactDriftDuringSmokeCannotPass(t *testing.T) {
	p, f := fixture(t)
	calls := 0
	observe := func(ctx context.Context, p Profile) (HostGeneration, error) {
		g, e := artifactGeneration(ctx, p)
		calls++
		if calls > 1 {
			g.Artifacts.RootFS = strings.Repeat("a", 64)
		}
		return g, e
	}
	r, e := run(context.Background(), p, testID, f, observe)
	if e != nil || r.Success || !r.Evidence.CleanupVerified || r.ErrorCode != "smoke_failed" {
		t.Fatal("artifact drift not rejected", r, e)
	}
}
