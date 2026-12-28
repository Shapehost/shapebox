//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
	"strings"
	"testing"
	"time"
)

func fullNetworkProof() *hostruntime.NetworkEvidence {
	return &hostruntime.NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true, PrivateDenied: true, MetadataDenied: true, GatewayDenied: true, OtherPortDenied: true, SpoofedIPDenied: true, SpoofedMACDenied: true, IPv6Denied: true, Counters: map[string]uint64{"private_drops": 2, "host_drops": 1, "other_drops": 1, "ip_spoof_drops": 1, "mac_spoof_drops": 1, "mac_spoof_ipv4_drops": 1, "inter_vm_drops": 1, "ipv6_drops": 1}}
}
func TestRestrictedNetworkQualificationAndCommandBinding(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); e != nil {
		t.Fatal(e)
	}
	key, _ := executiongrant.GenerateKey()
	s.signer, _ = executiongrant.NewSigner(key)
	spec := TemplateSpec{Name: "network", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512, NetworkMode: "restricted_ipv4_egress"}
	bad := spec
	bad.NetworkMode = "unrestricted"
	if _, _, e := s.RegisterTemplate(ctx, "admin", "bad-network", bad); !errors.Is(e, ErrInvalid) {
		t.Fatal("unknown network mode accepted", e)
	}
	template, eReplay, e := s.RegisterTemplate(ctx, "admin", "network-template", spec)
	if e != nil || eReplay || template.Spec.NetworkMode != spec.NetworkMode {
		t.Fatal(template, e)
	}
	if _, _, e = s.Create(ctx, "operator", "project", "unqualified", template.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("missing network proof admitted", e)
	}
	setProof := func(proof *hostruntime.NetworkEvidence) {
		t.Helper()
		raw, _ := json.Marshal(proof)
		requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Receipt: `jsonb_set(q.receipt,'{evidence,network}',$2::jsonb)`, Args: []any{string(raw)}})

	}
	proof := fullNetworkProof()
	proof.MetadataDenied = false
	setProof(proof)
	if _, _, e = s.Create(ctx, "operator", "project", "partial", template.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("partial network proof admitted", e)
	}
	mismatch := fullNetworkProof()
	limits := spec.EffectiveRuntimeProfile().EffectiveNetworkLimits()
	limits.MaxConnections++
	mismatch.Limits = &limits
	setProof(mismatch)
	if _, _, e = s.Create(ctx, "operator", "project", "network-create", template.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("wrong network limits admitted", e)
	}
	matching := fullNetworkProof()
	matching.Limits = spec.EffectiveNetworkLimits()
	setProof(matching)
	m, _, e := s.Create(ctx, "operator", "project", "network-create", template.ID)
	if e != nil {
		t.Fatal(e)
	}
	cert := deliveryCert(t, db, ctx, m.NodeID)
	setProof(nil)
	if command, e := s.NextCommand(ctx, cert); e != nil || command != nil {
		t.Fatal("unqualified command delivered", command, e)
	}
	setProof(fullNetworkProof())
	command, e := s.NextCommand(ctx, cert)
	if e != nil || command == nil || command.Template.NetworkMode != spec.NetworkMode {
		t.Fatal(command, e)
	}
	if _, e = s.AckCommand(ctx, cert, command.OperationID, command.SHA256()); e != nil {
		t.Fatal(e)
	}
	originalHash := command.SHA256()
	setProof(mismatch)
	if g, err := s.AuthorizeStart(ctx, cert, command.OperationID, originalHash); !errors.Is(err, ErrNoCapacity) || g != (executiongrant.Grant{}) {
		t.Fatal("wrong network limits authorized", err)
	}
	downgrade := *command
	downgrade.Template.NetworkMode = ""
	if downgrade.SHA256() == originalHash {
		t.Fatal("mode not signed")
	}
	setProof(nil)
	if _, e = s.AuthorizeStart(ctx, cert, command.OperationID, originalHash); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("stale qualification launch", e)
	}
	setProof(fullNetworkProof())
	if _, e = s.AuthorizeStart(ctx, cert, command.OperationID, originalHash); e != nil {
		t.Fatal(e)
	}
	report := runtimeReport(*command, "stopped", true)
	if _, _, e = s.ObserveRuntime(ctx, cert, report); !errors.Is(e, ErrConflict) {
		t.Fatal("mode downgrade observed", e)
	}
	report.Status.NetworkMode = "restricted_ipv4_egress"
	report.Status.Evidence.Network = mismatch
	if _, _, err := s.ObserveRuntime(ctx, cert, report); !errors.Is(err, ErrInvalid) {
		t.Fatal("wrong network limits recorded", err)
	}
	report.Status.Evidence.Network = fullNetworkProof()
	if _, _, e = s.ObserveRuntime(ctx, cert, report); e != nil {
		t.Fatal(e)
	}
	stop, _, e := s.Stop(ctx, "operator", "project", m.ID, "stop")
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: originalHash, Status: report.Status}); e != nil {
		t.Fatal(e)
	}
	setProof(nil)
	if _, _, e = s.Start(ctx, "operator", "project", m.ID, "restart"); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("restart ignored network qualification", e)
	}
	setProof(fullNetworkProof())
	if _, _, e = s.Start(ctx, "operator", "project", m.ID, "restart"); e != nil {
		t.Fatal(e)
	}
	late := report
	late.ReportKey = strings.Repeat("e", 32)
	late.ObservedAt = time.Now().UTC()
	late.Status.NetworkMode = "isolated_no_nic"
	late.Status.Evidence.Network = nil
	if _, _, e = s.ObserveRuntime(ctx, cert, late); !errors.Is(e, ErrConflict) {
		t.Fatal("historical mode binding lost", e)
	}
}
