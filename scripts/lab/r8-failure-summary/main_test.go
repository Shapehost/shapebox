package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func failure() hostruntime.Receipt {
	h := strings.Repeat("a", 64)
	g := &hostruntime.HostGeneration{
		Version: 1, Architecture: "amd64", BootID: "11111111-2222-3333-4444-555555555555",
		MachineIDHash: h, Kernel: "private-host", CPUIdentitySHA256: h, HelperSHA256: h, ProfileSHA256: h,
		WorkspaceInode: 1, FilesystemType: 1, PreflightPolicySHA256: h,
		Artifacts: &hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: h, Firecracker: h, Jailer: h, Kernel: h, RootFS: h, DataDisk: h},
	}
	start := time.Date(2025, 1, 2, 3, 4, 5, 123456789, time.UTC)
	return hostruntime.Receipt{
		Version: 2, Scope: "linux_smoke_only", OperationID: strings.Repeat("b", 32),
		HostGeneration: g, GenerationSHA256: g.SHA256(), ProfileSHA256: h,
		StartedAt: start, CompletedAt: start.Add(46 * time.Second), ErrorCode: "smoke_failed",
		Evidence: hostruntime.Evidence{
			GuestBootID: "private-guest", GuestReady: true, BlockProbeVerified: true, CleanupVerified: true,
			Network: &hostruntime.NetworkEvidence{Mode: "restricted_ipv4_egress", FailedStage: "ipv6-deny", Counters: map[string]uint64{"private-counter": 4, "ipv6_drops": 0}},
		},
	}
}

func encode(t *testing.T, r hostruntime.Receipt) []byte {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRedactedFailure(t *testing.T) {
	r := failure()
	var out bytes.Buffer
	if !collect(bytes.NewReader(encode(t, r)), &out) {
		t.Fatal("valid receipt refused")
	}
	const want = `{"scope":"r8_qualification_failure","started_at":"2025-01-02T03:04:05.123456789Z","completed_at":"2025-01-02T03:04:51.123456789Z","error_code":"smoke_failed","guest_ready":true,"block_probe_verified":true,"cleanup_verified":true,"network_passed":false,"failed_stage":"ipv6-deny","ipv6_denied":false,"last_recorded_ipv6_drops":0}`
	if out.String() != want+"\n" {
		t.Fatalf("unexpected projection %s", out.String())
	}
	r.Evidence.Network.Counters["ipv6_drops"] = 73
	out.Reset()
	if !collect(bytes.NewReader(encode(t, r)), &out) || out.String() != strings.Replace(want, `"last_recorded_ipv6_drops":0`, `"last_recorded_ipv6_drops":73`, 1)+"\n" {
		t.Fatal("last recorded count changed")
	}
	delete(r.Evidence.Network.Counters, "ipv6_drops")
	out.Reset()
	if !collect(bytes.NewReader(encode(t, r)), &out) || strings.Contains(out.String(), "ipv6_drops") {
		t.Fatal("missing count reported as measured")
	}
	r.Evidence.Network.FailedStage = "ipv6-config"
	out.Reset()
	if !collect(bytes.NewReader(encode(t, r)), &out) || !strings.Contains(out.String(), `"failed_stage":"ipv6-config"`) || strings.Contains(out.String(), "ipv6_denied") {
		t.Fatal("configuration failure misclassified")
	}
	r.Evidence.Network.FailedStage = "private-stage"
	out.Reset()
	if !collect(bytes.NewReader(encode(t, r)), &out) || strings.Contains(out.String(), "private") || !strings.Contains(out.String(), `"failed_stage":"other"`) {
		t.Fatal("unsafe stage projection")
	}
	r.Evidence.Network = nil
	out.Reset()
	if !collect(bytes.NewReader(encode(t, r)), &out) || strings.Contains(out.String(), "failed_stage") {
		t.Fatal("invented stage")
	}
}

func TestRefusals(t *testing.T) {
	refuse := func(t *testing.T, raw []byte) {
		t.Helper()
		var out bytes.Buffer
		if collect(bytes.NewReader(raw), &out) || out.Len() != 0 {
			t.Fatal("invalid receipt produced output")
		}
	}
	for name, change := range map[string]func(*hostruntime.Receipt){
		"version":    func(r *hostruntime.Receipt) { r.Version = 1 },
		"scope":      func(r *hostruntime.Receipt) { r.Scope = "other" },
		"ready":      func(r *hostruntime.Receipt) { r.Ready = true },
		"success":    func(r *hostruntime.Receipt) { r.Success = true },
		"error":      func(r *hostruntime.Receipt) { r.ErrorCode = "private" },
		"time":       func(r *hostruntime.Receipt) { r.CompletedAt = r.StartedAt },
		"operation":  func(r *hostruntime.Receipt) { r.OperationID = "private" },
		"generation": func(r *hostruntime.Receipt) { r.HostGeneration = nil },
		"binding":    func(r *hostruntime.Receipt) { r.HostGeneration.Kernel = "other" },
		"profile":    func(r *hostruntime.Receipt) { r.ProfileSHA256 = strings.Repeat("c", 64) },
		"cleanup":    func(r *hostruntime.Receipt) { r.Evidence.CleanupVerified = false },
	} {
		t.Run(name, func(t *testing.T) {
			r := failure()
			change(&r)
			refuse(t, encode(t, r))
		})
	}
	raw := encode(t, failure())
	refuse(t, raw[:len(raw)-1])
	refuse(t, append(bytes.Clone(raw), raw...))
	refuse(t, bytes.Replace(raw, []byte(`"ready":false,`), nil, 1))
	refuse(t, bytes.Replace(raw, []byte(`"ready":false`), []byte(`"READY":false`), 1))
	refuse(t, bytes.Replace(raw, []byte(`"guest_ready":true`), []byte(`"guest_ready":false,"guest_ready":true`), 1))
	refuse(t, bytes.Replace(raw, []byte(`"guest_ready":true`), []byte(`"guest_ready":true,"unknown":"private"`), 1))
	refuse(t, bytes.Replace(raw, []byte("private-guest"), bytes.Repeat([]byte("x"), maxReceipt), 1))
}

func TestObservationSummary(t *testing.T) {
	for _, value := range []hostruntime.IPv6Observation{"incomplete", "unverified"} {
		r := failure()
		r.Evidence.Network.IPv6Observation = value
		var out bytes.Buffer
		if !collect(bytes.NewReader(encode(t, r)), &out) || !strings.Contains(out.String(), `"ipv6_observation":"`+string(value)+`"`) {
			t.Fatal("missing observation", out.String())
		}
	}
	for _, change := range []func(*hostruntime.NetworkEvidence){
		func(n *hostruntime.NetworkEvidence) { n.IPv6Observation = "private" },
		func(n *hostruntime.NetworkEvidence) { n.IPv6Denied = true },
		func(n *hostruntime.NetworkEvidence) { n.FailedStage = "" },
		func(n *hostruntime.NetworkEvidence) { n.FailedStage = "other" },
	} {
		r := failure()
		r.Evidence.Network.IPv6Observation = "incomplete"
		change(r.Evidence.Network)
		var out bytes.Buffer
		if collect(bytes.NewReader(encode(t, r)), &out) || out.Len() != 0 {
			t.Fatal("contradictory observation accepted")
		}
	}
}

func TestOptionalFailureEvidence(t *testing.T) {
	r := failure()
	project := func() map[string]json.RawMessage {
		t.Helper()
		var out bytes.Buffer
		var fields map[string]json.RawMessage
		if !collect(bytes.NewReader(encode(t, r)), &out) || json.Unmarshal(out.Bytes(), &fields) != nil {
			t.Fatal("valid receipt refused")
		}
		if strings.Contains(out.String(), "private") {
			t.Fatal("private evidence in summary")
		}
		return fields
	}
	r.Evidence.Network = nil
	if fields := project(); fields["network_passed"] != nil || fields["source_images_unchanged"] != nil {
		t.Fatal("invented absent evidence")
	}
	s := &hostruntime.StorageEvidence{Mode: "private-mode", SourceImagesUnchanged: true}
	r.Evidence.Storage = s
	for _, clones := range [][2]bool{{false, false}, {true, false}, {false, true}} {
		s.RootImageCloned, s.DataImageCloned = clones[0], clones[1]
		if project()["source_images_unchanged"] != nil {
			t.Fatal("reported source verification without both clones")
		}
	}
	s.RootImageCloned, s.DataImageCloned, s.SourceImagesUnchanged = true, true, false
	r.Evidence.Network = &hostruntime.NetworkEvidence{
		Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true, IPv6Denied: true,
		PrivateDenied: true, MetadataDenied: true, GatewayDenied: true, OtherPortDenied: true,
		SpoofedIPDenied: true, SpoofedMACDenied: true,
		Counters: map[string]uint64{"private_drops": 2, "host_drops": 1, "other_drops": 1,
			"ip_spoof_drops": 1, "mac_spoof_drops": 1, "ipv6_drops": 1, "private-counter": 7},
	}
	if fields := project(); string(fields["source_images_unchanged"]) != "false" || string(fields["network_passed"]) != "true" {
		t.Fatal("lost unverified source images or passing network checks")
	}
	s.SourceImagesUnchanged = true
	delete(r.Evidence.Network.Counters, "host_drops")
	if fields := project(); string(fields["source_images_unchanged"]) != "true" || string(fields["network_passed"]) != "false" {
		t.Fatal("lost source verification or ignored a missing network counter")
	}
}
