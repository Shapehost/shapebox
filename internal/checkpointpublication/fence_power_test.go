package checkpointpublication

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func validPowerEvidence(i FenceIntent) PowerEvidence {
	target := PowerTarget{Kind: "libvirt", ID: "parent/domain", UUID: "01020304-0506-0708-090a-0b0c0d0e0f10"}
	binding := PowerBinding{
		Source: i.Source, Target: target, Current: true, RecordedAt: i.RevokedAt.Add(-2 * time.Hour),
		ConfirmedBy: i.Source, ConfirmedAt: i.RevokedAt.Add(-time.Hour),
		SystemUUIDSHA256:    "84b251d61b056af9123d2646e239557f09d683952e431d6e9d07659a10267a7e",
		UUIDHoldersComplete: true, UUIDHolderCount: 1, UUIDHolders: []ClassMember{i.Source},
	}
	return PowerEvidence{
		Binding: binding, Target: target, CheckpointID: i.CheckpointID, Attested: true, Nonce: i.Nonce, AcceptedAt: i.IntentAt.Add(i.CheckedAt.Sub(i.IntentAt) / 2),
		ObservedAt: i.IntentAt, Independent: true, State: "shut off", MemoryDiscarded: true,
		Libvirt: &LibvirtPowerState{Reason: "destroyed", NoManagedSave: true, NoMemorySnapshots: true},
	}
}

func powerIntentFixture() FenceIntent {
	closed := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	return FenceIntent{
		Source: ClassMember{NodeID: strings.Repeat("a", 32), HostID: strings.Repeat("b", 64)}, Nonce: strings.Repeat("d", 32),
		CheckpointID: strings.Repeat("c", 32), ClosedAt: closed, RevokedAt: closed, IntentAt: closed.Add(time.Minute), CheckedAt: closed.Add(2 * time.Minute),
	}
}

func TestPowerEvidenceCPClockAndKinds(t *testing.T) {
	i := powerIntentFixture()
	for _, skew := range []time.Duration{-24 * time.Hour, 24 * time.Hour} {
		p := validPowerEvidence(i)
		p.ObservedAt = i.IntentAt.Add(skew)
		for _, reason := range []string{"destroyed", "shutdown"} {
			p.Libvirt.Reason = reason
			if err := p.check(i); err != nil {
				t.Fatal(reason, skew, err)
			}
		}
		p.AcceptedAt = i.CheckedAt
		p.State = "powered off"
		p.Libvirt = nil
		for _, kind := range []string{"bmc", "provider"} {
			p.Target.Kind = kind
			p.Binding.Target = p.Target
			if err := p.check(i); err != nil {
				t.Fatal(kind, skew, err)
			}
			p.MemoryDiscarded = false
			if err := p.check(i); !errors.Is(err, ErrFencePowerStatePreserved) {
				t.Fatal("missing memory evidence", kind, err)
			}
			p.MemoryDiscarded = true
		}
	}
}

func TestPowerEvidenceRefusesUnboundOrAmbiguous(t *testing.T) {
	i := powerIntentFixture()
	for _, tc := range []struct {
		name string
		want error
		edit func(*PowerEvidence)
	}{
		{"missing binding", ErrFenceTargetUnbound, func(p *PowerEvidence) { p.Binding = PowerBinding{} }},
		{"superseded", ErrFenceTargetUnbound, func(p *PowerEvidence) { p.Binding.Current = false }},
		{"wrong node", ErrFenceTargetUnbound, func(p *PowerEvidence) { p.Binding.Source.NodeID = strings.Repeat("e", 32) }},
		{"different host", ErrFenceTargetUnbound, func(p *PowerEvidence) { p.Binding.Source.HostID = strings.Repeat("e", 64) }},
		{"wrong target", ErrFenceContradicted, func(p *PowerEvidence) { p.Target.ID = "other/domain" }},
		{"wrong kind", ErrFenceContradicted, func(p *PowerEvidence) { p.Target.Kind = "bmc" }},
		{"wrong UUID", ErrFenceContradicted, func(p *PowerEvidence) { p.Target.UUID = "01020304-0506-0708-090a-0b0c0d0e0f11" }},
		{"unknown authority", ErrFenceTargetUnbound, func(p *PowerEvidence) { p.Target.Kind = "local"; p.Binding.Target = p.Target }},
		{"control in target", ErrFenceTargetUnbound, func(p *PowerEvidence) { p.Target.ID = "domain\nother"; p.Binding.Target = p.Target }},
		{"missing UUID digest", ErrFenceTargetUnconfirmed, func(p *PowerEvidence) { p.Binding.SystemUUIDSHA256 = "" }},
		{"different reported UUID", ErrFenceTargetUnbound, func(p *PowerEvidence) { p.Binding.SystemUUIDSHA256 = i.Source.HostID }},
		{"wrong confirmer", ErrFenceTargetUnconfirmed, func(p *PowerEvidence) { p.Binding.ConfirmedBy.HostID = strings.Repeat("e", 64) }},
		{"missing binding time", ErrFenceTargetUnbound, func(p *PowerEvidence) { p.Binding.RecordedAt = time.Time{} }},
		{"no confirmation", ErrFenceTargetUnconfirmed, func(p *PowerEvidence) { p.Binding.ConfirmedAt = time.Time{} }},
		{"rebound after confirmation", ErrFenceTargetUnconfirmed, func(p *PowerEvidence) { p.Binding.RecordedAt = p.Binding.ConfirmedAt.Add(time.Second) }},
		{"binding time tie", ErrFenceTargetUnconfirmed, func(p *PowerEvidence) { p.Binding.ConfirmedAt = p.Binding.RecordedAt }},
		{"after revocation", ErrFenceTargetUnconfirmed, func(p *PowerEvidence) { p.Binding.ConfirmedAt = i.RevokedAt.Add(time.Second) }},
		{"after intent", ErrFenceTargetUnconfirmed, func(p *PowerEvidence) { p.Binding.ConfirmedAt = i.CheckedAt }},
		{"no UUID inventory", ErrFenceTargetUnbound, func(p *PowerEvidence) { p.Binding.UUIDHolders = nil }},
		{"incomplete inventory", ErrFenceTargetAmbiguous, func(p *PowerEvidence) { p.Binding.UUIDHoldersComplete = false }},
		{"partial count", ErrFenceTargetAmbiguous, func(p *PowerEvidence) { p.Binding.UUIDHolderCount = 2 }},
		{"other holder", ErrFenceTargetUnbound, func(p *PowerEvidence) { p.Binding.UUIDHolders[0].NodeID = strings.Repeat("e", 32) }},
		{"cloned UUID", ErrFenceTargetAmbiguous, func(p *PowerEvidence) {
			p.Binding.UUIDHolderCount++
			clone := i.Source
			clone.NodeID = strings.Repeat("e", 32)
			p.Binding.UUIDHolders = append(p.Binding.UUIDHolders, clone)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := validPowerEvidence(i)
			tc.edit(&p)
			if err := p.check(i); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	for _, uuid := range []string{"", "invalid", "00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff"} {
		p := validPowerEvidence(i)
		p.Target.UUID = uuid
		p.Binding.Target = p.Target
		p.Binding.SystemUUIDSHA256 = sumBytes([]byte(uuid))
		if err := p.check(i); !errors.Is(err, ErrFenceTargetUnbound) {
			t.Errorf("UUID %q: %v", uuid, err)
		}
	}
}

func TestPowerEvidenceRequiresClosedAuthorityAndIntent(t *testing.T) {
	for name, edit := range map[string]func(*FenceIntent, *PowerEvidence){
		"missing closure":       func(i *FenceIntent, _ *PowerEvidence) { i.ClosedAt = time.Time{} },
		"closure at intent":     func(i *FenceIntent, _ *PowerEvidence) { i.ClosedAt = i.IntentAt },
		"not revoked":           func(i *FenceIntent, _ *PowerEvidence) { i.RevokedAt = time.Time{} },
		"late revoke":           func(i *FenceIntent, _ *PowerEvidence) { i.RevokedAt = i.CheckedAt },
		"before closure":        func(i *FenceIntent, p *PowerEvidence) { p.AcceptedAt = i.ClosedAt.Add(-time.Minute) },
		"at intent":             func(i *FenceIntent, p *PowerEvidence) { p.AcceptedAt = i.IntentAt },
		"future acceptance":     func(i *FenceIntent, p *PowerEvidence) { p.AcceptedAt = i.CheckedAt.Add(time.Nanosecond) },
		"no provider timestamp": func(_ *FenceIntent, p *PowerEvidence) { p.ObservedAt = time.Time{} },
		"wrong checkpoint":      func(_ *FenceIntent, p *PowerEvidence) { p.CheckpointID = strings.Repeat("e", 32) },
		"unattested":            func(_ *FenceIntent, p *PowerEvidence) { p.Attested = false },
		"wrong nonce":           func(_ *FenceIntent, p *PowerEvidence) { p.Nonce = strings.Repeat("e", 32) },
		"blank nonce":           func(i *FenceIntent, p *PowerEvidence) { i.Nonce = ""; p.Nonce = "" },
		"source controlled":     func(_ *FenceIntent, p *PowerEvidence) { p.Independent = false },
		"still running":         func(_ *FenceIntent, p *PowerEvidence) { p.State = "running" },
		"mixed attestation": func(_ *FenceIntent, p *PowerEvidence) {
			p.State = "powered off"
			p.Target.Kind = "provider"
			p.Binding.Target = p.Target
		},
	} {
		t.Run(name, func(t *testing.T) {
			i := powerIntentFixture()
			p := validPowerEvidence(i)
			edit(&i, &p)
			if err := p.check(i); !errors.Is(err, ErrFenceContradicted) {
				t.Fatal("missing contradiction", err)
			}
		})
	}
}

func TestPowerEvidenceRefusesSavedOrUnknownMemory(t *testing.T) {
	i := powerIntentFixture()
	for name, edit := range map[string]func(*PowerEvidence){
		"unknown memory":        func(p *PowerEvidence) { p.MemoryDiscarded = false },
		"missing libvirt state": func(p *PowerEvidence) { p.Libvirt = nil },
		"saved":                 func(p *PowerEvidence) { p.Libvirt.Reason = "saved" },
		"unknown":               func(p *PowerEvidence) { p.Libvirt.Reason = "" },
		"managed save":          func(p *PowerEvidence) { p.Libvirt.NoManagedSave = false },
		"memory snapshot":       func(p *PowerEvidence) { p.Libvirt.NoMemorySnapshots = false },
	} {
		t.Run(name, func(t *testing.T) {
			p := validPowerEvidence(i)
			edit(&p)
			if err := p.check(i); !errors.Is(err, ErrFencePowerStatePreserved) {
				t.Fatal("missing memory refusal", err)
			}
		})
	}
}
