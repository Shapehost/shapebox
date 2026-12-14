package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/runtimeartifacts"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestSignUpgrade(t *testing.T) {
	raw, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSigner(raw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 13, 16, 30, 0, 123456000, time.UTC)
	h := strings.Repeat("a", 64)
	p := upgradegrant.Payload{
		Version: 1, ID: strings.Repeat("b", 32), KeyID: s.KeyID(), Class: "ii", NodeID: strings.Repeat("c", 32),
		GenerationSHA256: h, ManifestSHA256: h, PolicyID: strings.Repeat("d", 32),
		Artifacts:       runtimeartifacts.RuntimeArtifacts{Architecture: "amd64", Helper: h, Firecracker: h, Jailer: h, Kernel: h, RootFS: h, DataDisk: h},
		MaintenanceMode: "cordoned", UpgradeAllowed: true, StoppedMachines: 1000, CPSchemaVersion: 99,
		CPRelease: "v1.4.0", PreviousRelease: "v1.3.0", IssuedAt: now, ExpiresAt: now.Add(30 * time.Minute),
	}
	first := p
	first.PreviousRelease = ""
	first.StoppedMachines = 0
	first.ExpiresAt = first.IssuedAt.Add(time.Microsecond)
	for _, input := range []upgradegrant.Payload{p, first} {
		got, err := s.SignUpgrade(input)
		if err != nil || got.Payload != input {
			t.Fatal("valid authorization", err)
		}
		signature, err := base64.RawURLEncoding.DecodeString(got.Signature)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		pub := s.key.Public().(ed25519.PublicKey)
		if !ed25519.Verify(pub, append([]byte(upgradegrant.Domain), payload...), signature) || ed25519.Verify(pub, append([]byte(domain), payload...), signature) {
			t.Fatal("signature domain")
		}
	}
	refuse := func(t *testing.T, signer *Signer, input upgradegrant.Payload) {
		t.Helper()
		got, err := signer.SignUpgrade(input)
		if !errors.Is(err, ErrInvalid) || got != (upgradegrant.Envelope{}) {
			t.Fatal("expected refusal without signed bytes", err)
		}
	}
	refuse(t, nil, p)
	refuse(t, &Signer{}, p)
	for name, change := range map[string]func(*upgradegrant.Payload){
		"version":                 func(v *upgradegrant.Payload) { v.Version++ },
		"key":                     func(v *upgradegrant.Payload) { v.KeyID = h },
		"class":                   func(v *upgradegrant.Payload) { v.Class = "iii" },
		"grant":                   func(v *upgradegrant.Payload) { v.ID = "" },
		"node":                    func(v *upgradegrant.Payload) { v.NodeID = "node-a" },
		"policy":                  func(v *upgradegrant.Payload) { v.PolicyID = strings.ToUpper(v.PolicyID) },
		"generation":              func(v *upgradegrant.Payload) { v.GenerationSHA256 = "" },
		"manifest":                func(v *upgradegrant.Payload) { v.ManifestSHA256 = strings.ToUpper(h) },
		"artifacts":               func(v *upgradegrant.Payload) { v.Artifacts.Helper = "" },
		"draining":                func(v *upgradegrant.Payload) { v.MaintenanceMode = "draining" },
		"denied":                  func(v *upgradegrant.Payload) { v.UpgradeAllowed = false },
		"negative count":          func(v *upgradegrant.Payload) { v.StoppedMachines = -1 },
		"above maintenance bound": func(v *upgradegrant.Payload) { v.StoppedMachines++ },
		"zero schema":             func(v *upgradegrant.Payload) { v.CPSchemaVersion = 0 },
		"large schema":            func(v *upgradegrant.Payload) { v.CPSchemaVersion = 10000 },
		"first release":           func(v *upgradegrant.Payload) { v.CPRelease = "latest"; v.PreviousRelease = "" },
		"current release":         func(v *upgradegrant.Payload) { v.CPRelease = "latest" },
		"predecessor":             func(v *upgradegrant.Payload) { v.PreviousRelease = "previous" },
		"equal precedence":        func(v *upgradegrant.Payload) { v.PreviousRelease = v.CPRelease + "+other" },
		"reversed releases":       func(v *upgradegrant.Payload) { v.PreviousRelease = "v2.0.0" },
		"zero issue":              func(v *upgradegrant.Payload) { v.IssuedAt = time.Time{}; v.ExpiresAt = v.IssuedAt.Add(time.Minute) },
		"empty lifetime":          func(v *upgradegrant.Payload) { v.ExpiresAt = v.IssuedAt },
		"expired":                 func(v *upgradegrant.Payload) { v.ExpiresAt = v.IssuedAt.Add(-time.Microsecond) },
		"too long":                func(v *upgradegrant.Payload) { v.ExpiresAt = v.ExpiresAt.Add(time.Microsecond) },
		"issue precision":         func(v *upgradegrant.Payload) { v.IssuedAt = v.IssuedAt.Add(time.Nanosecond) },
		"expiry precision":        func(v *upgradegrant.Payload) { v.ExpiresAt = v.ExpiresAt.Add(-time.Nanosecond) },
		"issue zone":              func(v *upgradegrant.Payload) { v.IssuedAt = v.IssuedAt.In(time.FixedZone("test", 3600)) },
		"expiry zone":             func(v *upgradegrant.Payload) { v.ExpiresAt = v.ExpiresAt.In(time.FixedZone("test", 3600)) },
		"unencodable year": func(v *upgradegrant.Payload) {
			v.IssuedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
			v.ExpiresAt = v.IssuedAt.Add(time.Minute)
		},
	} {
		t.Run(name, func(t *testing.T) {
			input := p
			change(&input)
			refuse(t, s, input)
		})
	}
}
