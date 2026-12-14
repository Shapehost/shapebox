package checkpoint

import (
	"encoding/json"
	"errors"
	"testing"
)

// M5-06 S0. A durable envelope must never double as a local manifest.
func TestDecodeManifestRequiresLocalOnly(t *testing.T) {
	m := fixtureManifest()
	for _, durability := range []string{"local-only", "durable", "remote", ""} {
		m.Durability = durability
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeManifest(raw)
		if durability == "local-only" {
			if err != nil || got != m {
				t.Fatal("valid local manifest", err)
			}
		} else if !errors.Is(err, ErrManifest) || got != (Manifest{}) {
			t.Errorf("durability %q returned a usable manifest or wrong error: %v", durability, err)
		}
	}
}

func TestLocalClaimRefusesForeignHostAndBoot(t *testing.T) {
	s, _, m, src := storeFixture(t)
	ctx := t.Context()
	if _, err := s.Publish(ctx, m, src); err != nil {
		t.Fatal(err)
	}
	pin := m.SHA256()
	if _, err := s.RecordSourceExit(ctx, m.CheckpointID, pin, sourceProof(m)); err != nil {
		t.Fatal(err)
	}
	claim := resumeIdentity(m)
	host, boot := m.Compatibility, m.Compatibility
	host.HostID = "foreign-host"
	boot.HostBootID = "12345678-1234-1234-1234-123456789abe"
	for name, c := range map[string]Compatibility{"host": host, "boot": boot} {
		t.Run(name, func(t *testing.T) {
			if !c.Valid() || c == m.Compatibility {
				t.Fatal("invalid compatibility control")
			}
			if _, fresh, err := s.ClaimResume(ctx, m.CheckpointID, pin, claim, c); !errors.Is(err, ErrConflict) || fresh {
				t.Fatalf("foreign identity fresh=%t error=%v", fresh, err)
			}
		})
	}
	if _, fresh, err := s.ClaimResume(ctx, m.CheckpointID, pin, claim, m.Compatibility); err != nil || !fresh {
		t.Fatal("refusal consumed the local claim", err)
	}
}
