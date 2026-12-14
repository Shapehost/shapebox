package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
)

func fixtureIssuerCheckpoint(t *testing.T, statement upgradeIssuerStatement) upgradeIssuerWitness {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[[32]byte]bool{}
	return upgradeIssuerWitness{Key: pub, Fetch: func(ctx context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
		if node != statement.NodeID || install != statement.Installation || nonce == [32]byte{} || seen[nonce] || upgradeReviewExpired(ctx) {
			t.Fatal("invalid checkpoint challenge")
		}
		seen[nonce] = true
		msg := append([]byte("linux_node_service_upgrade_issuer_checkpoint/v1\x00"), nonce[:]...)
		return upgradeIssuerHead{statement.Count, statement.Head}, ed25519.Sign(key, append(msg, upgradeJSON(t, statement)...)), nil
	}}
}

// A lost unused grant leaves a complete journal and a valid earlier
// prefix. Neither can establish that the issuer has supplied its latest row.
func TestUpgradeIssuerRequiresIndependentCheckpoint(t *testing.T) {
	f := newUpgradeFixture(t)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	node, install := f.a.NodeID, f.e.HeadReceiptSHA256
	root := initialUpgradeIssuerHead(node, install)
	prior := upgradeIssuerStatement{node, install, hash(f.e.RuntimeTrust), 0, root.SHA256}
	row := upgradeIssuerEntry{1, root.SHA256, strings.Repeat("c", 32), hash([]byte("request")), f.sign(t)}
	raw := string(upgradeJSON(t, row))
	latest := upgradeIssuerStatement{node, install, prior.Trust, 1, hash([]byte(raw))}
	row.RequestKeySHA256 = hash([]byte("other request"))
	fork := string(upgradeJSON(t, row))
	alternate := upgradeIssuerStatement{node, install, prior.Trust, 1, hash([]byte(fork))}
	for _, name := range []string{"missing checkpoint", "omitted unused issuance", "divergent request history"} {
		t.Run(name, func(t *testing.T) {
			observed := upgradeIssuerObservation{latest, []string{raw}, upgradeConsumption{}}
			switch name {
			case "omitted unused issuance":
				observed = upgradeIssuerObservation{prior, []string{}, upgradeConsumption{}}
			case "divergent request history":
				observed = upgradeIssuerObservation{alternate, []string{fork}, upgradeConsumption{}}
			}
			if verifyUpgradeIssuerHistory(node, install, f.e.RuntimeTrust, root, upgradeIssuerHead{observed.current.Count, observed.current.Head}, observed.rows, observed.used) != nil {
				t.Fatal("expected internally consistent source")
			}
			signs := 0
			r := upgradeIssuerResponder{prior: prior, trust: string(f.e.RuntimeTrust), key: [32]byte(pub), journal: [32]byte{1}, publishers: [][32]byte{{2}},
				observe: func(context.Context) (upgradeIssuerObservation, error) { return observed, nil },
				sign:    func(_ context.Context, b []byte) ([]byte, error) { signs++; return ed25519.Sign(key, b), nil }}
			if name != "missing checkpoint" {
				r.checkpoint = fixtureIssuerCheckpoint(t, latest)
			}
			got, sig, err := r.reply(t.Context(), node, install, [32]byte{42})
			if err != ErrRecoveryRequired || got != (upgradeIssuerHead{}) || sig != nil || signs != 0 {
				t.Fatalf("unconfirmed history reached signing %d times", signs)
			}
		})
	}
}

func TestUpgradeIssuerCheckpointRefresh(t *testing.T) {
	f := newUpgradeFixture(t)
	node, install := f.a.NodeID, f.e.HeadReceiptSHA256
	root := initialUpgradeIssuerHead(node, install)
	prior := upgradeIssuerStatement{node, install, hash(f.e.RuntimeTrust), 0, root.SHA256}
	pub, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name         string
		reads, signs int
	}{
		{"stable", 2, 1}, {"issuer key", 0, 0}, {"journal key", 0, 0}, {"release key", 0, 0}, {"execution key", 0, 0}, {"retired key", 0, 0},
		{"wrong domain", 1, 0}, {"wrong trust", 1, 0}, {"pending issuance", 1, 0}, {"advanced during signing", 2, 1},
		{"unavailable after signing", 2, 1}, {"canceled during refresh", 2, 1}, {"replayed answer", 2, 1}, {"changed checkpoint key", 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			checkpoint, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			reads, signs, challenges := 0, 0, 0
			r := upgradeIssuerResponder{prior: prior, trust: string(f.e.RuntimeTrust), key: [32]byte(pub), journal: [32]byte{3}, publishers: [][32]byte{{2}}}
			r.observe = func(context.Context) (upgradeIssuerObservation, error) {
				reads++
				return upgradeIssuerObservation{r.prior, []string{}, upgradeConsumption{}}, nil
			}
			r.sign = func(_ context.Context, b []byte) ([]byte, error) { signs++; return ed25519.Sign(signer, b), nil }
			switch tc.name {
			case "issuer key":
				checkpoint = pub
			case "journal key":
				checkpoint = r.journal[:]
			case "release key":
				checkpoint = r.publishers[0][:]
			case "execution key":
				checkpoint = f.key.Public().(ed25519.PublicKey)
			case "retired key":
				encode := base64.RawURLEncoding.EncodeToString
				r.trust = string(upgradeJSON(t, runtimeTrustDocument{NodeID: node, PublicKey: encode(f.key.Public().(ed25519.PublicKey)), RetiredPublicKeys: []string{encode(checkpoint)}}))
				r.prior.Trust = hash([]byte(r.trust))
			}
			var first [32]byte
			var signature []byte
			r.checkpoint = upgradeIssuerWitness{Key: checkpoint, Fetch: func(_ context.Context, n, i string, challenge [32]byte) (upgradeIssuerHead, []byte, error) {
				challenges++
				if n != node || i != install || challenge == [32]byte{} || challenge == first || challenges != reads || signs != reads-1 {
					t.Fatal("wrong checkpoint scope or order")
				}
				statement := r.prior
				domain := upgradeIssuerCheckpointDomain
				var failure error
				switch tc.name {
				case "wrong domain":
					domain = upgradeIssuerWitnessDomain
				case "wrong trust":
					statement.Trust = hash(nil)
				case "pending issuance":
					failure = ErrRecoveryRequired
				}
				if challenges == 2 {
					switch tc.name {
					case "advanced during signing":
						statement.Count++
						statement.Head = hash([]byte("next"))
					case "unavailable after signing":
						failure = context.Canceled
					case "canceled during refresh":
						cancel()
					case "replayed answer":
						return root, signature, nil
					case "changed checkpoint key":
						copy(checkpoint, pub)
						key = signer
					}
				}
				msg := append([]byte(domain), challenge[:]...)
				signature = ed25519.Sign(key, append(msg, upgradeJSON(t, statement)...))
				first = challenge
				return upgradeIssuerHead{statement.Count, statement.Head}, signature, failure
			}}
			got, sig, err := r.reply(ctx, node, install, [32]byte{42})
			if reads != tc.reads || signs != tc.signs || challenges != reads {
				t.Fatalf("reads=%d signs=%d challenges=%d", reads, signs, challenges)
			}
			if tc.name == "stable" {
				if err != nil || got != root || len(sig) != ed25519.SignatureSize {
					t.Fatal("stable checkpoint refused", err)
				}
			} else if err != ErrRecoveryRequired || got != (upgradeIssuerHead{}) || sig != nil {
				t.Fatal("unconfirmed issuer reply returned")
			}
		})
	}
}
