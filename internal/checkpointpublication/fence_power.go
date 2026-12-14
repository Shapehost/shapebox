package checkpointpublication

import (
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	ErrFenceTargetUnbound       = errors.New("fence_target_unbound")
	ErrFenceTargetUnconfirmed   = errors.New("fence_target_unconfirmed")
	ErrFenceTargetAmbiguous     = errors.New("fence_target_ambiguous")
	ErrFencePowerStatePreserved = errors.New("fence_power_state_preserved")
)

// PowerTarget identifies the administrator's target as seen from outside
// the source. ID is opaque. UUID is canonical lowercase SMBIOS UUID text.
type PowerTarget struct {
	Kind, ID, UUID string
}

func (t PowerTarget) valid() bool {
	return (t.Kind == "libvirt" || t.Kind == "bmc" || t.Kind == "provider") &&
		t.ID != "" && utf8.ValidString(t.ID) && strings.TrimSpace(t.ID) == t.ID && strings.IndexFunc(t.ID, unicode.IsControl) < 0 &&
		fenceBootID.MatchString(t.UUID) && t.UUID != "00000000-0000-0000-0000-000000000000" && t.UUID != "ffffffff-ffff-ffff-ffff-ffffffffffff"
}

// PowerBinding represents the active binding and the accepted source
// heartbeat that confirms it. UUIDHolders is the control plane's complete
// result for enrolled nodes reporting that digest, never an attester input.
type PowerBinding struct {
	Source              ClassMember
	Target              PowerTarget
	Current             bool
	RecordedAt          time.Time
	ConfirmedBy         ClassMember
	ConfirmedAt         time.Time
	SystemUUIDSHA256    string
	UUIDHoldersComplete bool
	UUIDHolderCount     int
	UUIDHolders         []ClassMember
}

// PowerEvidence is offline E1 input for §4.1–4.2. AcceptedAt is CP time.
// ObservedAt comes from the external system and cannot order CP events.
// Positive assertions distinguish absent evidence from a clean observation.
// Neither this check nor a UUID authenticates the submitter or the inventory.
type PowerEvidence struct {
	Binding                PowerBinding
	Target                 PowerTarget
	CheckpointID, Nonce    string
	Attested               bool
	AcceptedAt, ObservedAt time.Time
	Independent            bool // outermost authority outside the source's control
	State                  string
	MemoryDiscarded        bool
	Libvirt                *LibvirtPowerState
}

type LibvirtPowerState struct {
	Reason                           string
	NoManagedSave, NoMemorySnapshots bool
}

func (p PowerEvidence) check(i FenceIntent) error {
	if !i.Source.valid() || !p.Attested || !acknowledgementID.MatchString(i.CheckpointID) || i.CheckpointID != p.CheckpointID ||
		!acknowledgementID.MatchString(i.Nonce) || p.Nonce != i.Nonce ||
		i.ClosedAt.IsZero() || !i.ClosedAt.Before(i.IntentAt) || i.RevokedAt.IsZero() || i.RevokedAt.After(i.IntentAt) ||
		!i.afterIntent(p.AcceptedAt) || p.ObservedAt.IsZero() || !p.Independent {
		return ErrFenceContradicted
	}
	b := p.Binding
	if b.Source != i.Source || !b.Current || !b.Target.valid() || b.RecordedAt.IsZero() {
		return ErrFenceTargetUnbound
	}
	if p.Target != b.Target {
		return ErrFenceContradicted
	}
	if b.ConfirmedBy != i.Source || b.ConfirmedAt.IsZero() || !b.ConfirmedAt.After(b.RecordedAt) || !b.ConfirmedAt.Before(i.RevokedAt) ||
		!b.ConfirmedAt.Before(i.IntentAt) || b.SystemUUIDSHA256 == "" {
		return ErrFenceTargetUnconfirmed
	}
	if b.SystemUUIDSHA256 != sumBytes([]byte(b.Target.UUID)) || len(b.UUIDHolders) == 0 {
		return ErrFenceTargetUnbound
	}
	if !b.UUIDHoldersComplete || b.UUIDHolderCount != len(b.UUIDHolders) || len(b.UUIDHolders) != 1 {
		return ErrFenceTargetAmbiguous
	}
	if b.UUIDHolders[0] != i.Source {
		return ErrFenceTargetUnbound
	}
	if !p.MemoryDiscarded {
		return ErrFencePowerStatePreserved
	}
	if p.Target.Kind == "libvirt" {
		if p.State != "shut off" {
			return ErrFenceContradicted
		}
		l := p.Libvirt
		if l == nil || (l.Reason != "destroyed" && l.Reason != "shutdown") || !l.NoManagedSave || !l.NoMemorySnapshots {
			return ErrFencePowerStatePreserved
		}
	} else if p.State != "powered off" || p.Libvirt != nil {
		return ErrFenceContradicted
	}
	return nil
}
