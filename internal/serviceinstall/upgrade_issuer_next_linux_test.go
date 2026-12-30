package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
)

func upgradeFixtureReleaseDir(t *testing.T, dir string) {
	t.Helper()
	journalOK(t, mkdirOwned(dir, 0755))
	journalOK(t, os.Chown(dir, 0, 0))
}

func upgradeFixtureOpt(t *testing.T) *os.File {
	t.Helper()
	root := t.TempDir()
	journalOK(t, os.Chown(root, 0, 0))
	journalOK(t, os.Chmod(root, 0700))
	service := filepath.Join(root, filepath.Base(releaseRoot))
	for _, dir := range []string{service, filepath.Join(service, "releases")} {
		upgradeFixtureReleaseDir(t, dir)
	}
	opt, err := os.Open(root)
	journalOK(t, err)
	t.Cleanup(func() { opt.Close() })
	return opt
}

// Only the target agent digest must be absent. Match Apply's installed
// hierarchy, including the 0555 executable and the archived "old" bytes
// used by initialUpgradeFixture. No executable is started.
func fixtureInstalledAgent(t *testing.T, opt *os.File, f *upgradeFixture) string {
	t.Helper()
	releases := filepath.Join(opt.Name(), filepath.Base(releaseRoot), "releases")
	if hash([]byte("old")) != f.e.Installed.Agent.SHA256 {
		t.Fatal("installed agent fixture changed")
	}
	dir := filepath.Join(releases, f.e.Installed.Agent.SHA256)
	upgradeFixtureReleaseDir(t, dir)
	path := filepath.Join(dir, "node-agent")
	journalOK(t, exclusive(path, []byte("old"), 0555))
	journalOK(t, os.Chown(path, 0, 0))
	return path
}

func fixtureRetainedReleases(t *testing.T, opt *os.File, f *upgradeFixture) {
	t.Helper()
	installed := fixtureInstalledAgent(t, opt, f)
	releases := filepath.Dir(filepath.Dir(installed))
	retained := filepath.Join(releases, hash([]byte("retained")))
	upgradeFixtureReleaseDir(t, retained)
	agent := filepath.Join(retained, "node-agent")
	journalOK(t, exclusive(agent, []byte("retained"), 0555))
	journalOK(t, os.Chown(agent, 0, 0))
	for _, path := range []string{installed, agent} {
		digest := filepath.Base(filepath.Dir(path))
		if digest == f.b.TargetAgentSHA256 {
			t.Fatal("expected a fresh target release")
		}
		var before unix.Stat_t
		journalOK(t, unix.Lstat(path, &before))
		t.Cleanup(func() {
			var after unix.Stat_t
			journalOK(t, unix.Lstat(path, &after))
			if after.Dev != before.Dev || after.Ino != before.Ino || after.Ctim != before.Ctim ||
				after.Mode != unix.S_IFREG|0555 || after.Uid != 0 || after.Gid != 0 {
				t.Fatal("review changed retained agent", digest)
			}
			raw, err := os.ReadFile(path)
			journalOK(t, err)
			if hash(raw) != digest {
				t.Fatal("retained agent digest changed")
			}
		})
	}
	t.Cleanup(func() {
		entries, err := os.ReadDir(releases)
		journalOK(t, err)
		if len(entries) != 2 {
			t.Fatal("review changed release directory contents")
		}
	})
}

func TestUpgradeIssuerLockedNext(t *testing.T) {
	for _, name := range []string{"stable", "installed and retained", "missing installed agent", "wrong installed bytes", "wrong installed size", "installed agent replaced", "missing runtime", "stable policy only", "policy only memory drift", "wrong DATA", "competing owner", "pending", "first refresh", "last refresh", "last clock", "late staging", "short grant", "short certificate", "unreviewed", "stale", "future", "different trust", "different helper", "certificate changed", "different node", "different boot", "probe failure", "probe mutation", "probe rollback", "missing probe"} {
		t.Run(name, func(t *testing.T) {
			j := newUpgradeJournal(t, 0)
			root := j.data.Name()
			opt := upgradeFixtureOpt(t)
			journalOK(t, os.Chmod(root, 0700))
			var st unix.Stat_t
			journalOK(t, unix.Fstat(int(j.data.Fd()), &st))
			journalOK(t, j.data.Close())
			f := newUpgradeFixture(t)
			p := &f.e.Installed
			if name == "stable policy only" || name == "policy only memory drift" {
				// Bind the grant to a valid generation without a memory
				// envelope. MemTotal then appears only in the host evidence.
				p.Config.ResourceEnvelope = false
				f.e.Generation.ResourceEnvelope = nil
				f.b.GenerationSHA256 = f.e.Generation.SHA256()
				f.a.GenerationSHA256 = f.b.GenerationSHA256
			}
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
			f.b.FromPlanSHA256 = p.Digest
			f, catalog := archiveUpgrade(t, f, "new")
			initialUpgradeFixture(t, f, catalog)
			var installed string
			if name == "installed and retained" {
				fixtureRetainedReleases(t, opt, f)
			} else {
				installed = fixtureInstalledAgent(t, opt, f)
			}
			switch name {
			case "missing installed agent":
				journalOK(t, os.Remove(installed))
			case "wrong installed bytes":
				// Keep the signed size and file permissions unchanged.
				journalOK(t, os.Remove(installed))
				journalOK(t, exclusive(installed, []byte("bad"), 0555))
				journalOK(t, os.Chown(installed, 0, 0))
			}
			intent := installIntentBytes(*p)
			complete := root + "/service-install/complete.json"
			journalOK(t, os.WriteFile(root+"/service-install/intent.json", intent, 0600))
			journalOK(t, os.WriteFile(complete, []byte(f.initial.Completion), 0600))
			node, install := f.a.NodeID, f.b.FromReceiptSHA256
			head := initialUpgradeIssuerHead(node, install)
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

			if name == "short grant" {
				f.a.ExpiresAt = f.now.Add(time.Second)
			}
			if name == "short certificate" {
				f.e.CertificateExpires = f.now.Add(30 * time.Minute)
			}
			next := nextUpgradeFixture(t, f)
			reviewed := hash([]byte(next.Plan))
			row := upgradeIssuerEntry{1, head.SHA256, strings.Repeat("c", 32), hash([]byte("request")), f.sign(t)}
			raw := string(upgradeJSON(t, row))
			tip := upgradeIssuerHead{1, hash([]byte(raw))}
			calls := 0
			w := upgradeIssuerWitness{Key: issuer, Fetch: func(_ context.Context, n, i string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
				calls++
				if other, err := lockData(root); err == nil {
					other.Close()
					t.Fatal("lock lost")
				}
				if calls == 1 && name == "first refresh" || calls == 2 && name == "last refresh" {
					replace()
				}
				if calls == 2 && name == "installed agent replaced" {
					// Rename a distinct inode over the original without changing
					// its bytes, mode, owner or the releases directory itself.
					journalOK(t, exclusive(installed+".new", []byte("old"), 0555))
					journalOK(t, os.Chown(installed+".new", 0, 0))
					journalOK(t, os.Rename(installed+".new", installed))
					replaced = true
				}
				if calls == 2 && name == "late staging" {
					journalOK(t, os.Mkdir(filepath.Join(opt.Name(), filepath.Base(releaseRoot), "releases", f.b.TargetAgentSHA256), 0755))
				}
				if calls == 2 && name == "pending" {
					pending()
				}
				stmt := upgradeIssuerStatement{n, i, hash(f.e.RuntimeTrust), 1, tip.SHA256}
				msg := append([]byte(upgradeIssuerWitnessDomain), nonce[:]...)
				return tip, ed25519.Sign(issuerKey, append(msg, upgradeJSON(t, stmt)...)), nil
			}}
			switch name {
			case "wrong installed size":
				var mismatched upgradePlanEvidence
				journalOK(t, decode([]byte(next.Observation), &mismatched))
				mismatched.Installed.Snapshot.Artifacts[0].SizeBytes++
				next.Observation = string(upgradeJSON(t, mismatched))
			case "missing runtime":
				// Leave the helper observation, signed plan and archived
				// installation intact. Only the proposed evidence is incomplete.
				incomplete := f.e
				incomplete.Installed.Config.Runtime = nil
				next.Observation = string(upgradeJSON(t, incomplete))
			case "short grant":
				// Leave one nanosecond for the final walk on a valid one-second grant.
				next.Clock = func() time.Time {
					if calls == 2 {
						return f.a.ExpiresAt.Add(-time.Nanosecond)
					}
					return f.now
				}
			case "last clock":
				next.Clock = func() time.Time {
					if calls == 2 {
						replace()
					}
					return f.now
				}
			case "competing owner":
				owner, err := lockData(root)
				journalOK(t, err)
				defer owner.Close()
			case "unreviewed":
				reviewed = hash(nil)
			}
			probes := 0
			observe := func(ctx context.Context) (upgradeGenesisObservation, error) {
				probes++
				if calls != 1 || ctx.Err() != nil {
					t.Fatal("outside review")
				}
				if other, err := lockData(root); err == nil {
					other.Close()
					t.Fatal("probe lost lock")
				}
				o := upgradeGenesisObservation{NodeID: node, RuntimeTrustSHA256: hash(f.e.RuntimeTrust), CertificateExpires: f.e.CertificateExpires, Host: f.e.Host, Helper: hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: f.e.Generation, SHA256: f.e.Generation.SHA256()}}
				switch name {
				case "policy only memory drift":
					// Only the second, under-lock observation changes.
					o.Host.MemoryTotalBytes += 1 << 30
				case "stale":
					o.Host.ObservedAt = f.now.Add(-time.Nanosecond)
				case "future":
					o.Host.ObservedAt = f.now.Add(time.Nanosecond)
				case "different trust":
					o.RuntimeTrustSHA256 = hash(nil)
				case "different helper":
					o.Helper.Generation.CgroupInode++
					o.Helper.SHA256 = o.Helper.Generation.SHA256()
				case "certificate changed":
					o.CertificateExpires = o.CertificateExpires.Add(time.Hour)
				case "different node":
					o.NodeID = ""
				case "different boot":
					o.Host.BootID = hiBootB
				case "probe failure":
					return o, ErrRecoveryRequired
				case "probe mutation":
					replace()
				case "probe rollback":
					f.now = f.now.Add(-time.Nanosecond)
				}
				return o, nil
			}
			if name == "missing probe" {
				observe = nil
			}
			err = w.checkLockedNext(t.Context(), root, opt, s, head, []string{raw}, next, reviewed, observe)
			if name == "missing installed agent" || name == "wrong installed bytes" || name == "wrong installed size" || name == "missing runtime" {
				if calls != 0 || probes != 0 {
					t.Fatal("invalid installation reached the issuer or live probe", calls, probes)
				}
			} else if name == "first refresh" {
				// The pinned receipt changed before replay. Do not query
				// the host or request the second issuer challenge.
				if calls != 1 || probes != 0 {
					t.Fatal("receipt replacement reached live review", calls, probes)
				}
			} else if name != "unreviewed" && name != "wrong DATA" && name != "missing probe" && name != "competing owner" && probes != 1 {
				t.Fatal("missing probe", probes)
			}
			if name == "policy only memory drift" && calls != 1 {
				t.Fatal("invalid host evidence must stop review before the issuer refresh", calls)
			}
			if name == "stable" || name == "stable policy only" || name == "installed and retained" {
				journalOK(t, err)
				if calls != 2 {
					t.Fatal("missing refresh")
				}
			} else if err != ErrRecoveryRequired {
				t.Fatal("accepted", err)
			}
			if (name == "first refresh" || name == "last refresh" || name == "last clock" || name == "installed agent replaced") && !replaced {
				t.Fatal("mutation not reached")
			}
			if (name == "pending" || name == "late staging" || name == "short grant" || name == "short certificate") && calls != 2 {
				t.Fatal("missing refresh", calls)
			}
			if name != "competing owner" {
				other, err := lockData(root)
				journalOK(t, err)
				other.Close()
			}
		})
	}
}
