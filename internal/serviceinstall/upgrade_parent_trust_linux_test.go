package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestInstalledParentTrust(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("requires root supervisor credentials")
	}
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	journalOK(t, err)
	for _, name := range []string{"mutate", "history", "ca", "node", "listener", "observation", "owner_refused", "before_reserve", "after_reserve", "failed_exec"} {
		t.Run(name, func(t *testing.T) {
			socket, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			journalOK(t, err)
			defer socket.Close()
			client, server := custodyTLSFixture(t)
			listener := UpgradeListener{
				Listener: socket, Identity: server.Certificates[0], Roots: server.ClientCAs,
				Peer: sha256.Sum256(client.Certificates[0].Certificate[0]),
			}
			roots := listener.Roots.Clone()
			identity := sha256.Sum256(listener.Identity.Certificate[0])
			leaf, err := x509.ParseCertificate(client.Certificates[0].Certificate[0])
			journalOK(t, err)
			key := func(v byte) ed25519.PublicKey { return bytes.Repeat([]byte{v}, ed25519.PublicKeySize) }
			manifest := hash([]byte("manifest"))
			input := installedObservationInput{
				witness: upgradeIssuerWitness{Key: key(1), Fetch: func(context.Context, string, string, [32]byte) (upgradeIssuerHead, []byte, error) {
					t.Fatal("unexpected issuer fetch")
					return upgradeIssuerHead{}, nil, ErrRecoveryRequired
				}},
				catalog: upgradeCurrentSource{
					NodeID: strings.Repeat("a", 32), Witness: key(2),
					Releases:      map[string]upgradeReleaseArchive{manifest: {Key: key(3)}},
					modernSources: map[string]string{manifest: hash([]byte("agent"))},
					Fetch: func(context.Context, string, [32]byte) (upgradeCurrentReply, error) {
						t.Fatal("unexpected catalog fetch")
						return upgradeCurrentReply{}, ErrRecoveryRequired
					},
				},
				prior: upgradeIssuerHead{Count: 1, SHA256: hash([]byte("first"))},
				rows:  []string{"first"}, ca: []byte("node-ca"), enrolled: sha256.Sum256([]byte("node")),
				protected: func(context.Context) error { t.Fatal("unexpected service check"); return ErrRecoveryRequired },
			}
			switch name {
			case "before_reserve", "after_reserve", "failed_exec":
				testParentReservation(t, name, boot, input, listener)
				return
			}
			ca := hash(input.ca)
			want := input.trustDigest(ca)
			if want == "" {
				t.Fatal("invalid fixture")
			}
			var evidence upgradePlanEvidence
			evidence.Installed.NodeCA.SHA256 = ca
			observation := string(upgradeJSON(t, evidence))
			forward := time.Now().Add(time.Minute)
			scope := upgradeLaunchScope{
				boot: boot, node: input.catalog.NodeID, observation: hash([]byte(observation)),
				reviewed: hash(nil), forward: forward, until: forward.Add(upgradeCleanupGrace),
			}
			owner, cancel := context.WithDeadline(t.Context(), scope.until.Add(time.Minute))
			defer cancel()
			checks := 0
			grant := newUpgradeLaunchGrant(scope, make(chan struct{}), func(step context.Context) error {
				checks++
				if name == "owner_refused" {
					return ErrRecoveryRequired
				}
				input.witness.Key[0]++
				input.catalog.Witness[0]++
				input.catalog.Releases[manifest].Key[0]++
				delete(input.catalog.Releases, manifest)
				delete(input.catalog.modernSources, manifest)
				input.rows[0] = "changed"
				input.ca[0]++
				listener.Identity.Certificate[0][0] ^= 1
				listener.Roots.AddCert(leaf)
				return step.Err()
			})
			switch name {
			case "history":
				input.rows = nil
			case "ca":
				input.ca[0]++
			case "node":
				input.catalog.NodeID = strings.Repeat("b", 32)
			case "listener":
				listener.Peer = input.enrolled
			case "observation":
				observation += " "
			}
			parent, err := newInstalledParent(owner, scope, grant, observation, input, listener)
			// An early refusal must leave the grant available. An owner
			// refusal consumes it just like a successful launch.
			lost, check, _ := grant.claim(scope)
			if name != "mutate" {
				wantChecks := 0
				if name == "owner_refused" {
					wantChecks = 1
				}
				if err != ErrRecoveryRequired || parent != nil || checks != wantChecks ||
					(lost == nil) != (wantChecks == 1) || (check == nil) != (wantChecks == 1) {
					t.Fatal("unexpected grant use on refusal", checks, err)
				}
				return
			}
			journalOK(t, err)
			defer parent.life.Close()
			if checks != 1 || lost != nil || check != nil || parent.trust != want || parent.input.trustDigest(ca) != want || parent.listener.Listener != socket ||
				!parent.listener.Roots.Equal(roots) || sha256.Sum256(parent.listener.Identity.Certificate[0]) != identity {
				t.Fatal("owner check redirected parent trust")
			}
			_, err = pinObservationListener(owner, parent.listener, parent.input.enrolled)
			journalOK(t, err)
		})
	}
}
