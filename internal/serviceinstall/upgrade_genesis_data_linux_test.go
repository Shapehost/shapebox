package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func TestUpgradeGenesisLockedData(t *testing.T) {
	for _, name := range []string{"stable", "pending before", "pending during probe", "inventory refresh", "issuer refresh", "last clock", "new journal", "replaced DATA", "wrong DATA", "unprotected DATA", "competing owner", "unlocked", "shared", "lost during refresh", "canceled"} {
		t.Run(name, func(t *testing.T) {
			j := newUpgradeJournal(t, 0)
			root := j.data.Name()
			journalOK(t, os.Chmod(root, 0700))
			var st unix.Stat_t
			journalOK(t, unix.Fstat(int(j.data.Fd()), &st))
			f := newUpgradeFixture(t)
			p := &f.e.Installed
			p.Config.Installer.DataDir, p.Snapshot.DataDir = root, root
			p.Snapshot.DataDevice, p.Snapshot.DataInode = uint64(st.Dev), st.Ino
			if name == "wrong DATA" {
				// Consistent with the archived plan, different from the lock.
				p.Snapshot.DataInode++
			}
			p.NodeConfig.SHA256 = hash(upgradeNodeSource(t, *p, f.a.NodeID))
			p.HelperPreflight.SHA256 = hash(upgradeJSON(t, p.Config.Installer))
			*p = sealFixture(*p)
			f.e.Host = p.Snapshot
			f.e.Host.ObservedAt = f.now
			catalog := make(map[string]upgradeReleaseArchive)
			initialUpgradeFixture(t, f, catalog)
			intent := installIntentBytes(*p)
			complete := root + "/service-install/complete.json"
			journalOK(t, os.WriteFile(root+"/service-install/intent.json", intent, 0600))
			journalOK(t, os.WriteFile(complete, []byte(f.initial.Completion), 0600))
			node, install := f.a.NodeID, f.b.FromReceiptSHA256
			head := initialUpgradeIssuerHead(node, install)
			pin := upgradeGenesisPin{node, install, base64.RawURLEncoding.EncodeToString(f.key.Public().(ed25519.PublicKey)), head}
			inventory, inventoryKey, err := ed25519.GenerateKey(nil)
			journalOK(t, err)
			issuer, issuerKey, err := ed25519.GenerateKey(nil)
			journalOK(t, err)
			snapshot := upgradeSnapshot{1, node, hash(intent), install, install}
			reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, inventoryKey, snapshot)), Proofs: []string{}}
			s := fixtureUpgradeSource(inventory, inventoryKey, node, &reply)
			s.Initial, s.Releases = f.initial, catalog
			pending := func() { journalOK(t, os.WriteFile(j.pending, nil, 0600)) }
			replaced := false
			replace := func() {
				// Only the installation directory and file stamps change.
				journalOK(t, os.WriteFile(complete+".new", []byte(f.initial.Completion), 0600))
				journalOK(t, os.Rename(complete+".new", complete))
				replaced = true
			}
			readInventory := s.Fetch
			reads, challenges, clocks := 0, 0, 0
			s.Fetch = func(ctx context.Context, id string, nonce [32]byte) (upgradeCurrentReply, error) {
				reads++
				if name == "inventory refresh" && reads == 2 {
					replace()
				}
				return readInventory(ctx, id, nonce)
			}
			w := upgradeIssuerWitness{Key: issuer, Fetch: func(_ context.Context, n, i string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
				challenges++
				if challenges == 2 {
					switch name {
					case "lost during refresh":
						journalOK(t, unix.Flock(int(j.data.Fd()), unix.LOCK_UN))
					case "issuer refresh":
						replace()
					case "new journal":
						journalOK(t, os.Mkdir(root+"/service-upgrade", 0700))
					case "replaced DATA":
						journalOK(t, os.Rename(root, root+".moved"))
						journalOK(t, os.Mkdir(root, 0700))
						t.Cleanup(func() {
							journalOK(t, os.Remove(root))
							journalOK(t, os.Rename(root+".moved", root))
						})
					}
				}
				stmt := upgradeIssuerStatement{n, i, hash(f.e.RuntimeTrust), 0, head.SHA256}
				msg := append([]byte(upgradeIssuerWitnessDomain), nonce[:]...)
				return head, ed25519.Sign(issuerKey, append(msg, upgradeJSON(t, stmt)...)), nil
			}}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			held := func() {
				if other, err := lockData(root); err == nil {
					other.Close()
					t.Fatal("installation lock lost")
				}
			}
			probe := upgradeGenesisProbe{
				Clock: func() time.Time {
					if challenges == 2 {
						clocks++
						if name == "last clock" && clocks == 2 {
							replace()
						}
					}
					return f.now
				},
				Observe: func(context.Context) (upgradeGenesisObservation, error) {
					held()
					if name == "pending during probe" {
						pending()
					}
					return upgradeGenesisObservation{NodeID: node, RuntimeTrustSHA256: hash(f.e.RuntimeTrust), CertificateExpires: f.e.CertificateExpires, Host: f.e.Host,
						Helper: hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: f.e.Generation, SHA256: f.e.Generation.SHA256()}}, nil
				},
			}
			owner := &upgradeGenesisDataLock{data: j.data}
			switch name {
			case "pending before":
				pending()
			case "unprotected DATA":
				journalOK(t, os.Chmod(root, 0755))
			case "unlocked":
				journalOK(t, unix.Flock(int(j.data.Fd()), unix.LOCK_UN))
			case "shared":
				journalOK(t, unix.Flock(int(j.data.Fd()), unix.LOCK_SH))
			case "competing owner":
				owner.data, err = os.Open(root)
				journalOK(t, err)
			case "canceled":
				cancel()
			}
			acquire := func() (upgradegrant.GenesisLease, error) {
				return w.leaseLockedGenesis(ctx, owner, s, pin, []string{}, probe)
			}
			lease, err := acquire()
			if name == "stable" {
				if err != nil || lease == nil {
					t.Fatal("valid lease refused", err, reads, challenges)
				}
				held()
				if other, err := acquire(); err == nil || other != nil {
					t.Fatal("reused installer descriptor")
				}
				held()
				if proof, ok := lease.Evidence(); !ok || proof.GenerationSHA256 != f.e.Generation.SHA256() {
					t.Fatal("lost proof")
				}
				lease.Close()
				lease.Close()
			} else if err != ErrRecoveryRequired || lease != nil {
				t.Fatal("unsafe lease returned", err)
			}
			if (name == "inventory refresh" || name == "issuer refresh" || name == "last clock") && !replaced {
				t.Fatal("replacement never exercised")
			}
			if _, err := owner.data.Stat(); err == nil {
				t.Fatal("transferred descriptor leaked")
			}
			if name == "competing owner" {
				held()
				return
			}
			next, err := lockData(root)
			journalOK(t, err)
			journalOK(t, next.Close())
		})
	}
}
