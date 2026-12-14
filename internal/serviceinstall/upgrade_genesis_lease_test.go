package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeGenesisLease(t *testing.T) {
	f, catalog := archivedUpgradeFixture(t)
	journal, journalKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	issuer, issuerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	node, install := f.a.NodeID, f.b.FromReceiptSHA256
	head := initialUpgradeIssuerHead(node, install)
	pin := upgradeGenesisPin{node, install, base64.RawURLEncoding.EncodeToString(f.key.Public().(ed25519.PublicKey)), head}
	snapshot := upgradeSnapshot{1, node, hash(installIntentBytes(f.e.Installed)), install, install}
	reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, journalKey, snapshot)), Proofs: []string{}}
	s := fixtureUpgradeSource(journal, journalKey, node, &reply)
	s.Initial, s.Releases = f.initial, catalog
	for _, name := range []string{"protected", "missing deadline", "expired parent", "failed scan", "no release", "lost lock", "clock rollback", "observation too old", "certificate expires", "no transfer window", "deadline", "review cap", "canceled during clock"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				start := time.Now()
				duration := 10 * time.Second
				if name == "review cap" {
					duration = time.Hour
				}
				if name == "expired parent" {
					duration = 0
				}
				if name != "missing deadline" {
					ctx = delayedUpgradeTimer{ctx, start.Add(duration)}
				}
				released, reads := 0, 0
				lock := &upgradeGenesisLock{release: func() { released++ }, scan: func(_ upgradeSnapshot, _ verifyUpgradeRecords) (upgradeConsumption, error) {
					if released != 0 || reads != 1 {
						t.Fatal("unprotected scan")
					}
					if name == "failed scan" {
						return nil, ErrRecoveryRequired
					}
					return upgradeConsumption{}, nil
				}}
				if name == "no release" {
					lock.release = nil
				}
				w := upgradeIssuerWitness{Key: issuer, Fetch: func(_ context.Context, n, i string, challenge [32]byte) (upgradeIssuerHead, []byte, error) {
					if released != 0 {
						t.Fatal("unprotected witness")
					}
					reads++
					statement := upgradeIssuerStatement{n, i, hash(f.e.RuntimeTrust), head.Count, head.SHA256}
					msg := append([]byte(upgradeIssuerWitnessDomain), challenge[:]...)
					return head, ed25519.Sign(issuerKey, append(msg, upgradeJSON(t, statement)...)), nil
				}}
				now := f.e.Host.ObservedAt
				expires := f.e.CertificateExpires
				if name == "certificate expires" {
					expires = now.Add(30*time.Minute + time.Second)
				}
				if name == "no transfer window" {
					expires = now.Add(30 * time.Minute)
				}
				cancelOnRead := false
				probe := upgradeGenesisProbe{
					Clock: func() time.Time {
						if cancelOnRead {
							cancel()
						}
						return now
					},
					Observe: func(context.Context) (upgradeGenesisObservation, error) {
						if released != 0 {
							t.Fatal("unprotected probe")
						}
						now = now.Add(time.Millisecond)
						if name == "no transfer window" {
							now = f.e.Host.ObservedAt
						}
						return upgradeGenesisObservation{NodeID: node, RuntimeTrustSHA256: hash(f.e.RuntimeTrust), CertificateExpires: expires, Host: f.e.Host,
							Helper: hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: f.e.Generation, SHA256: f.e.Generation.SHA256()}}, nil
					},
				}
				acquire := func() (upgradegrant.GenesisLease, error) { return w.leaseGenesis(ctx, lock, s, pin, []string{}, probe) }
				lease, err := acquire()
				switch name {
				case "missing deadline", "expired parent", "failed scan", "no transfer window", "no release":
					want := 1
					if name == "no release" {
						want = 0
					}
					if err != ErrRecoveryRequired || lease != nil || released != want {
						t.Fatal("invalid transfer", err, released)
					}
					return
				}
				if err != nil || lease == nil || reads != 2 || released != 0 {
					t.Fatal("lease refused", err, reads, released)
				}
				if second, err := acquire(); err == nil || second != nil || released != 0 {
					t.Fatal("lock reused")
				}
				want := upgradegrant.GenesisEvidence{NodeID: node, InstallReceiptSHA256: install, ExecutionPublicKey: pin.ExecutionPublicKey, KeyID: f.a.KeyID, GenerationSHA256: f.e.Generation.SHA256(), HeadSHA256: head.SHA256, ObservedAt: f.e.Host.ObservedAt, CheckedAt: now, CertificateExpires: expires}
				// The consumer sees only the shared interface and scalar copies.
				consume := func(l upgradegrant.GenesisLease) {
					defer l.Close()
					end, ok := l.Context().Deadline()
					if !ok || end.Sub(start) > min(duration, 30*time.Second, expires.Sub(now)-30*time.Minute) {
						t.Fatal("invalid lease deadline")
					}
					got, ok := l.Evidence()
					if !ok || got != want || released != 0 {
						t.Fatalf("incorrect transfer: %+v", got)
					}
					got.HeadSHA256 = hash(nil)
					if again, ok := l.Evidence(); !ok || again != want {
						t.Fatal("mutable proof")
					}
					switch name {
					case "protected":
						return
					case "lost lock":
						cancel()
					case "clock rollback":
						now = now.Add(-time.Nanosecond)
					case "observation too old":
						now = f.e.Host.ObservedAt.Add(30 * time.Second)
					case "certificate expires":
						now = expires.Add(-30 * time.Minute)
					case "deadline", "review cap":
						time.Sleep(end.Sub(start))
					case "canceled during clock":
						cancelOnRead = true
					}
					if bad, ok := l.Evidence(); ok || bad != (upgradegrant.GenesisEvidence{}) || l.Context().Err() == nil || released != 0 {
						t.Fatal("stale evidence or premature unlock")
					}
				}
				consume(lease)
				lease.Close()
				if bad, ok := lease.Evidence(); ok || bad != (upgradegrant.GenesisEvidence{}) || lease.Context().Err() == nil || released != 1 {
					t.Fatal("lease survived close", released)
				}
			})
		})
	}
}
