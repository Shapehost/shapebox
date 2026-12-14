package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/machines"
)

// An unused authorization still has to describe a possible committed request.
// In particular, SignUpgrade alone cannot establish whole-second validity.
func TestUpgradeIssuerInputs(t *testing.T) {
	f := newUpgradeFixture(t)
	der, err := x509.MarshalPKCS8PrivateKey(f.key)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	node, install := f.a.NodeID, f.e.HeadReceiptSHA256
	root := initialUpgradeIssuerHead(node, install)
	initial := upgradeIssuerStatement{node, install, hash(f.e.RuntimeTrust), 0, root.SHA256}
	start := f.now.Add(123456 * time.Microsecond)
	offset := time.FixedZone("east", 3600)
	const limit = machines.MaxMaintenancePlanMachines
	for _, tc := range []struct {
		name                  string
		start, end            time.Time
		stopped               int
		signable, committable bool
	}{
		{"minimum", start, start.Add(time.Second), 0, true, true},
		{"maximum", start, start.Add(30 * time.Minute), limit, true, true},
		{"under one second", start, start.Add(500 * time.Millisecond), 0, true, false},
		{"fractional seconds", start, start.Add(1500 * time.Millisecond), 0, true, false},
		{"submicrosecond clock", start.Add(1), start.Add(time.Second + 1), 0, false, false},
		{"local issue", start.In(offset), start.Add(time.Second), 0, false, false},
		{"local expiry", start, start.Add(time.Second).In(offset), 0, false, false},
		{"over capacity", start, start.Add(time.Second), limit + 1, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.a.IssuedAt, f.a.ExpiresAt, f.a.StoppedMachines = tc.start, tc.end, tc.stopped
			auth := f.sign(t)
			signed, err := signer.SignUpgrade(f.a)
			if (err == nil) != tc.signable || err == nil && !bytes.Equal(upgradeJSON(t, signed), auth) {
				t.Fatal("unexpected signer result", err)
			}
			if _, err := verifyUpgradeAuthorization(auth, f.e.RuntimeTrust, node, tc.start); (err == nil) != tc.committable {
				t.Error("unexpected authorization result", err)
			}
			row := upgradeIssuerEntry{1, root.SHA256, strings.Repeat("c", 32), hash([]byte("request")), auth}
			raw := string(upgradeJSON(t, row))
			current := initial
			current.Count, current.Head = 1, hash([]byte(raw))
			for _, prior := range []upgradeIssuerStatement{initial, current} {
				signs := 0
				r := upgradeIssuerResponder{prior: prior, trust: string(f.e.RuntimeTrust), key: [32]byte(pub), journal: [32]byte{1}, publishers: [][32]byte{{2}},
					observe: func(context.Context) (upgradeIssuerObservation, error) {
						return upgradeIssuerObservation{current, []string{raw}, upgradeConsumption{}}, nil
					},
					sign: func(_ context.Context, msg []byte) ([]byte, error) { signs++; return ed25519.Sign(key, msg), nil },
				}
				r.checkpoint = fixtureIssuerCheckpoint(t, current)
				head, sig, err := r.reply(t.Context(), node, install, [32]byte{1})
				if tc.committable {
					if err != nil || head != (upgradeIssuerHead{1, current.Head}) || len(sig) != ed25519.SignatureSize || signs != 1 {
						t.Errorf("valid row refused at prefix %d: %v", prior.Count, err)
					}
				} else if err != ErrRecoveryRequired || head != (upgradeIssuerHead{}) || len(sig) != 0 || signs != 0 {
					t.Errorf("impossible row reached signing at prefix %d", prior.Count)
				}
			}
		})
	}
}
