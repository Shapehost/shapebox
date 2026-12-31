//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type ins01WitnessFixture struct {
	in                installedObservationInput
	actor, key, reply string
}

// Exercise the real history verifier with small publisher-signed fixture
// archives. These are deliberately ineligible for a real installed launch.
func newINS01WitnessFixture(t *testing.T) ins01WitnessFixture {
	t.Helper()
	return ins01WitnessSourceFixture(t, ins01SourceWritesState)
}

func ins01WitnessSourceFixture(t *testing.T, writes bool) ins01WitnessFixture {
	t.Helper()
	f := newUpgradeFixture(t)
	defer clear(f.key)
	ca := []byte("fixture CA")
	f.e.Installed.NodeCA.SHA256 = hash(ca)
	f.e.Installed.Config.ResourceEnvelope = false
	f.e.Installed = sealFixture(f.e.Installed)
	f.e.Generation.ResourceEnvelope = nil
	f.b.GenerationSHA256 = f.e.Generation.SHA256()
	f.a.GenerationSHA256 = f.b.GenerationSHA256
	f.a.IssuedAt = time.Now().UTC().Truncate(time.Microsecond).Add(-time.Second)
	f.a.ExpiresAt = f.a.IssuedAt.Add(600 * time.Second)
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	_, catalog := archiveUpgradeWithKey(t, f, "new", key)
	initialUpgradeFixtureWithDeclaration(t, f, catalog, key, upgradeNodeSource(t, f.e.Installed, f.e.NodeID), writes)
	reply := f.sign(t)
	prior := initialUpgradeIssuerHead(f.a.NodeID, hash([]byte(f.initial.Completion)))
	actor, request := strings.Repeat("6", 32), hash([]byte("retained request"))
	row := upgradeJSON(t, upgradeIssuerEntry{1, prior.SHA256, actor, request, json.RawMessage(reply)})
	in := installedObservationInput{catalog: upgradeCurrentSource{NodeID: f.a.NodeID, Initial: f.initial, Releases: catalog,
		modernSources: map[string]string{f.initial.ManifestSHA256: f.e.Installed.Agent.SHA256}},
		prior: prior, rows: []string{string(row)}, ca: ca, enrolled: [32]byte{4}, protected: func(context.Context) error { return nil }}
	if !ins01WitnessInputs(in) {
		t.Fatal("invalid fixture inputs")
	}
	return ins01WitnessFixture{in, actor, request, string(reply)}
}

func (f ins01WitnessFixture) read(context.Context) ([]string, error) {
	return []string{f.in.rows[0]}, nil
}

func (f ins01WitnessFixture) start(t *testing.T, ctx context.Context, read func(context.Context) ([]string, error)) (*ins01LaunchAuthorities, installedObservationInput) {
	t.Helper()
	in := f.in.cloneTrust()
	a := &ins01LaunchAuthorities{in: in.cloneTrust(), read: read}
	if _, ok := a.prepare(ctx, f.actor, f.key, f.reply); !ok {
		_ = a.close()
		t.Fatal("signed installation or first grant refused")
	}
	t.Cleanup(func() { _ = a.close() })
	if a.fill(&in) != nil {
		t.Fatal("witness binding refused")
	}
	return a, in
}

func TestINS01WitnessSourcePolicy(t *testing.T) {
	f := ins01WitnessSourceFixture(t, !ins01SourceWritesState)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	a := &ins01LaunchAuthorities{in: f.in.cloneTrust(), read: f.read}
	defer a.close()
	if _, ok := a.prepare(ctx, f.actor, f.key, f.reply); ok {
		t.Fatal("accepted a signed source for the other launch mode")
	}
}

func TestINS01ObservationWitnessChallenges(t *testing.T) {
	f := newINS01WitnessFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if a, err := ins01LaunchWitness(ctx, f.in, f.actor, f.key, f.reply, f.read); err == nil || a != nil {
		t.Fatal("fixture accepted as eligible installed pair")
	}
	reads := 0
	a, in := f.start(t, ctx, func(c context.Context) ([]string, error) { reads++; return f.read(c) })
	peer := f.in.cloneTrust()
	if a.fill(&peer) != nil || !peer.matchesInstaller(in.witness, in.catalog, in.prior, in.rows) || bytes.Equal(in.witness.Key, in.catalog.Witness) {
		t.Fatal("consumer trust differs")
	}
	// A consumer must not own the other process's mutable public pins.
	clear(peer.witness.Key)
	clear(peer.catalog.Witness)
	clear(peer.catalog.Releases[peer.catalog.Initial.ManifestSHA256].Key)
	peer.rows[0] = ""
	count := 0
	install := hash([]byte(in.catalog.Initial.Completion))
	h, err := in.witness.verify(ctx, in.catalog, func(s upgradeSnapshot, _ verifyUpgradeRecords) (upgradeConsumption, error) {
		count++
		if s.NodeID != in.catalog.NodeID || s.HeadSHA256 != install || s.InstallReceiptSHA256 != install {
			return nil, ErrRecoveryRequired
		}
		return upgradeConsumption{}, nil
	}, in.prior, in.rows)
	if err != nil || count != 1 || h.Count != 1 || h.SHA256 != hash([]byte(in.rows[0])) {
		t.Fatal("first history did not verify")
	}
	before := reads
	got, err := a.head(ctx)
	if err != nil || got.Sequence != 1 || got.CanonicalBytes != len(in.rows[0]) || got.HeadSHA256 != h.SHA256 ||
		got.InstallSHA256 != install || got.KeyID == "" || got.PublicKey == "" || reads != before+2 {
		t.Fatal("head not tied to the live canonical row")
	}
	journal, issuer := a.inventoryKey, a.issuerKey
	if len(journal) != ed25519.PrivateKeySize || len(issuer) != ed25519.PrivateKeySize || a.close() != nil ||
		!bytes.Equal(journal, make([]byte, len(journal))) || !bytes.Equal(issuer, make([]byte, len(issuer))) {
		t.Fatal("key retirement failed")
	}
	if _, _, err := in.catalog.current(ctx); err == nil {
		t.Fatal("retired inventory replied")
	}
	if _, err := a.head(ctx); err == nil {
		t.Fatal("retired issuer replied")
	}
}

func TestINS01ObservationWitnessRefusal(t *testing.T) {
	f := newINS01WitnessFixture(t)
	for _, name := range []string{"prior", "actor", "key", "reply", "rows", "SQL before", "SQL after", "ca", "publisher", "manifest", "completion", "guard"} {
		t.Run(name, func(t *testing.T) {
			a := &ins01LaunchAuthorities{in: f.in.cloneTrust(), read: f.read}
			defer func() { _ = a.close() }()
			actor, key, reply := f.actor, f.key, f.reply
			switch name {
			case "prior":
				a.in.prior.SHA256 = hash(nil)
			case "actor":
				actor = strings.Repeat("9", 32)
			case "key":
				key = hash(nil)
			case "reply":
				reply += "\n"
			case "rows":
				a.in.rows[0] += " "
			case "SQL before", "SQL after":
				reads := 0
				a.read = func(c context.Context) ([]string, error) {
					reads++
					if name == "SQL before" || reads == 2 {
						return []string{f.in.rows[0] + " "}, nil
					}
					return f.read(c)
				}
			case "ca":
				a.in.ca[0] ^= 1
			case "publisher":
				clear(a.in.catalog.Releases[a.in.catalog.Initial.ManifestSHA256].Key)
			case "manifest":
				for digest, r := range a.in.catalog.Releases {
					if digest != a.in.catalog.Initial.ManifestSHA256 {
						r.Signature = r.Manifest
						a.in.catalog.Releases[digest] = r
					}
				}
			case "completion":
				a.in.catalog.Initial.Completion += " "
			case "guard":
				a.in.protected = func(context.Context) error { return ErrRecoveryRequired }
			}
			if _, ok := a.prepare(t.Context(), actor, key, reply); ok {
				t.Fatal("accepted changed witness inputs")
			}
		})
	}
}

func TestINS01ObservationWitnessLoss(t *testing.T) {
	base := newINS01WitnessFixture(t)
	for _, name := range []string{"reused", "cross role", "zero", "node", "install", "cancel", "guard", "row", "extra row", "post-sign", "altered fill", "preloaded key"} {
		t.Run(name, func(t *testing.T) {
			f := base
			lost := false
			f.in.protected = func(context.Context) error {
				if lost {
					return ErrRecoveryRequired
				}
				return nil
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			changed, reads := false, 0
			a, in := f.start(t, ctx, func(c context.Context) ([]string, error) {
				if changed {
					reads++
					if name == "extra row" {
						return []string{f.in.rows[0], f.in.rows[0]}, nil
					}
					if name == "row" || reads == 2 {
						return []string{f.in.rows[0] + "\n"}, nil
					}
				}
				return f.read(c)
			})
			node, install := in.catalog.NodeID, hash([]byte(in.catalog.Initial.Completion))
			n := [32]byte{9}
			if _, err := in.catalog.Fetch(ctx, node, n); err != nil {
				t.Fatal("fresh nonce refused")
			}
			var err error
			switch name {
			case "reused":
				_, err = in.catalog.Fetch(ctx, node, n)
			case "cross role":
				_, _, err = in.witness.Fetch(ctx, node, install, n)
			case "zero":
				_, err = in.catalog.Fetch(ctx, node, [32]byte{})
			case "node":
				_, err = in.catalog.Fetch(ctx, "", [32]byte{2})
			case "install":
				_, _, err = in.witness.Fetch(ctx, node, hash(nil), [32]byte{2})
			case "cancel":
				cancel()
				_, err = a.head(t.Context())
			case "guard":
				lost = true
				_, _, err = in.catalog.current(ctx)
				lost = false
			case "row", "extra row", "post-sign":
				changed = true
				_, err = a.head(ctx)
				changed = false
			case "altered fill", "preloaded key":
				next := f.in.cloneTrust()
				if name == "altered fill" {
					next.enrolled[0]++
				} else {
					next.witness.Key = in.witness.Key
				}
				err = a.fill(&next)
				if next.catalog.Fetch != nil || next.witness.Fetch != nil {
					t.Fatal("partial consumer binding")
				}
			}
			if err == nil {
				t.Fatal("loss accepted")
			}
			if _, _, err := in.catalog.current(t.Context()); err == nil {
				t.Fatal("inventory recovered after loss")
			}
			if _, err := a.head(t.Context()); err == nil || a.close() == nil {
				t.Fatal("issuer recovered after loss")
			}
		})
	}
}

func TestINS01ObservationWitnessBlockedRead(t *testing.T) {
	f := newINS01WitnessFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var armed atomic.Bool
	blocked := make(chan struct{})
	a, in := f.start(t, ctx, func(c context.Context) ([]string, error) {
		if armed.Load() {
			close(blocked)
			<-c.Done()
			return f.read(c)
		}
		return f.read(c)
	})
	armed.Store(true)
	finished := make(chan bool, 1)
	go func() {
		_, sig, err := in.witness.Fetch(ctx, in.catalog.NodeID, a.report.InstallSHA256, [32]byte{2})
		finished <- err != nil && sig == nil
	}()
	select {
	case <-blocked:
	case <-ctx.Done():
		t.Fatal("SQL did not begin")
	}
	if _, err := in.catalog.Fetch(ctx, in.catalog.NodeID, [32]byte{2}); err == nil {
		t.Fatal("in-flight issuer nonce reused")
	}
	select {
	case ok := <-finished:
		if !ok || ctx.Err() != nil {
			t.Fatal("in-flight signature survived loss")
		}
	case <-ctx.Done():
		t.Fatal("blocked reader not canceled")
	}
}
