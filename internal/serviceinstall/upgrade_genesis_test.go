package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestUpgradeGenesis(t *testing.T) {
	f, catalog := archivedUpgradeFixture(t)
	inventory, inventoryKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	issuer, issuerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	node, install := f.a.NodeID, f.b.FromReceiptSHA256
	key := base64.RawURLEncoding.EncodeToString(f.key.Public().(ed25519.PublicKey))
	start := initialUpgradeIssuerHead(node, install)
	for _, name := range []string{
		"fresh", "no pin", "wrong node", "wrong receipt", "changed complete.json",
		"wrong head", "later checkpoint", "missing key", "retired key", "missing archive",
		"missing rows", "issued grant", "issuer advanced", "missing proofs", "nonempty proofs",
		"later receipt", "no scanner", "pending", "attempt", "missing consumption", "consumed", "canceled",
		"missing clock", "missing probe", "probe failure", "probe canceled", "wrong enrolled node", "changed runtime trust",
		"stale host", "future host", "different machine", "different DATA", "boot mismatch", "artifact drift", "wrong helper",
		"missing cgroup", "resource drift", "host and helper memory drift", "wrong generation digest", "wrong scope", "expired certificate", "late challenge",
		"clock rollback", "certificate dips below minimum", "advancing clock",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			pin := upgradeGenesisPin{node, install, key, start}
			rows := []string{}
			snapshot := upgradeSnapshot{1, node, hash(installIntentBytes(f.e.Installed)), install, install}
			reply := upgradeCurrentReply{Proofs: []string{}}
			s := fixtureUpgradeSource(inventory, inventoryKey, node, &reply)
			s.Initial, s.Releases = f.initial, catalog
			calls, scans := 0, 0
			w := upgradeIssuerWitness{Key: issuer}
			w.Fetch = func(_ context.Context, n, i string, challenge [32]byte) (upgradeIssuerHead, []byte, error) {
				calls++
				head := start
				if name == "issuer advanced" && calls == 2 {
					head = upgradeIssuerHead{1, hash(nil)}
				}
				statement := upgradeIssuerStatement{n, i, hash([]byte(s.Initial.RuntimeTrust)), head.Count, head.SHA256}
				msg := append([]byte(upgradeIssuerWitnessDomain), challenge[:]...)
				return head, ed25519.Sign(issuerKey, append(msg, upgradeJSON(t, statement)...)), nil
			}
			scan := func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
				scans++
				switch name {
				case "pending":
					return upgradeConsumption{}, ErrRecoveryRequired
				case "attempt":
					// Even a scanner swallowing the refusal cannot establish genesis.
					_, _ = verify(map[string]string{"plan.json": "{}"})
				case "missing consumption":
					return nil, nil
				case "consumed":
					return upgradeConsumption{hash(nil): f.a.ID}, nil
				}
				return upgradeConsumption{}, nil
			}
			switch name {
			case "no pin":
				pin = upgradeGenesisPin{}
			case "wrong node":
				pin.NodeID = strings.Repeat("f", 32)
				pin.Head = initialUpgradeIssuerHead(pin.NodeID, install)
			case "wrong receipt":
				pin.InstallReceiptSHA256 = hash(nil)
				pin.Head = initialUpgradeIssuerHead(node, pin.InstallReceiptSHA256)
			case "changed complete.json":
				s.Initial.Completion += "\n"
			case "wrong head":
				pin.Head.SHA256 = hash(nil)
			case "later checkpoint":
				pin.Head.Count++
			case "missing key":
				pin.ExecutionPublicKey = ""
			case "retired key":
				pin.ExecutionPublicKey = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
				s.Initial.RuntimeTrust = string(upgradeJSON(t, runtimeTrustDocument{node, key, []string{pin.ExecutionPublicKey}}))
			case "missing archive":
				s.Releases = nil
			case "missing rows":
				rows = nil
			case "issued grant":
				rows = []string{"{}"}
			case "missing proofs":
				reply.Proofs = nil
			case "nonempty proofs":
				reply.Proofs = []string{"{}"}
			case "later receipt":
				snapshot.HeadSHA256 = hash(nil)
			case "no scanner":
				scan = nil
			case "canceled":
				cancel()
			}
			reply.Envelope = string(signUpgradeSnapshot(t, inventoryKey, snapshot))
			probes, clocks := 0, 0
			probe := upgradeGenesisProbe{Clock: func() time.Time {
				clocks++
				switch name {
				case "clock rollback", "certificate dips below minimum":
					if clocks == 2 {
						return f.now.Add(2 * time.Second)
					}
					if clocks == 3 {
						return f.now.Add(500 * time.Millisecond)
					}
				case "advancing clock":
					return f.now.Add(time.Duration(clocks-1) * time.Second)
				}
				if name == "late challenge" && calls == 2 {
					return f.now.Add(31 * time.Minute)
				}
				return f.now
			}}
			probe.Observe = func(context.Context) (upgradeGenesisObservation, error) {
				probes++
				if calls != 1 || scans != 1 {
					t.Fatal("host observation outside the witnessed scan")
				}
				o := upgradeGenesisObservation{NodeID: node, RuntimeTrustSHA256: hash(f.e.RuntimeTrust), CertificateExpires: f.e.CertificateExpires, Host: f.e.Host}
				g := f.e.Generation
				switch name {
				case "probe failure":
					return upgradeGenesisObservation{}, ErrRecoveryRequired
				case "probe canceled":
					cancel()
				case "wrong enrolled node":
					o.NodeID = strings.Repeat("c", 32)
				case "changed runtime trust":
					o.RuntimeTrustSHA256 = hash(nil)
				case "stale host":
					o.Host.ObservedAt = f.now.Add(-time.Nanosecond)
				case "future host":
					o.Host.ObservedAt = f.now.Add(time.Nanosecond)
				case "different machine":
					o.Host.MachineIDHash, g.MachineIDHash = hash(nil), hash(nil)
				case "different DATA":
					o.Host.DataInode++
				case "boot mismatch":
					g.BootID = hiBootB
				case "artifact drift":
					o.Host.Artifacts = nil
				case "wrong helper":
					a, env := *g.Artifacts, *g.ResourceEnvelope
					g.HelperSHA256, a.Helper, env.NodeExecutableSHA256 = hash(nil), hash(nil), hash(nil)
					g.Artifacts, g.ResourceEnvelope = &a, &env
				case "missing cgroup":
					g.CgroupDevice, g.CgroupInode = 0, 0
				case "host and helper memory drift":
					env := *g.ResourceEnvelope
					o.Host.MemoryTotalBytes += 1 << 30
					env.HostTotalBytes = o.Host.MemoryTotalBytes
					g.ResourceEnvelope = &env
				case "resource drift":
					o.Host.MemoryTotalBytes++
				case "certificate dips below minimum":
					o.CertificateExpires = f.now.Add(30*time.Minute + time.Second)
				case "expired certificate":
					o.CertificateExpires = f.now.Add(30*time.Minute - time.Nanosecond)
				}
				o.Helper = hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}
				if name == "wrong generation digest" {
					o.Helper.SHA256 = hash(nil)
				}
				if name == "wrong scope" {
					o.Helper.Scope = "linux_smoke_only"
				}
				return o, nil
			}
			if name == "missing clock" {
				probe.Clock = nil
			}
			if name == "missing probe" {
				probe.Observe = nil
			}
			got, err := w.verifyGenesis(ctx, s, scan, pin, rows, probe)
			if name == "fresh" || name == "advancing clock" {
				checked := f.now.UTC()
				if name == "advancing clock" {
					checked = checked.Add(2 * time.Second)
				}
				if err != nil || got != (upgradeGenesisEligibility{pin, f.a.KeyID, f.e.Generation.SHA256(), f.e.Host.ObservedAt.UTC(), checked, f.e.CertificateExpires.UTC()}) || calls != 2 || scans != 1 || probes != 1 {
					t.Fatalf("got %+v, %v, challenges=%d scans=%d", got, err, calls, scans)
				}
			} else if !errors.Is(err, ErrRecoveryRequired) || got != (upgradeGenesisEligibility{}) {
				t.Fatalf("unsafe eligibility %+v, %v", got, err)
			}
			if name == "certificate dips below minimum" && (clocks != 2 || calls != 1) {
				t.Fatal("late certificate must fail before refreshing the witness")
			}
			if name == "retired key" && calls != 0 {
				t.Fatal("sent a challenge for an inactive execution key")
			}
		})
	}
}
