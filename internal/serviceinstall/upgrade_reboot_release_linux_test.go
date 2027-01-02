package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
)

func TestRebootReleasePairPaths(t *testing.T) {
	dir, previous, current := "/root/approved", "v2.0.0-rc.2", "v2.0.0"
	pair, ok := recoveryReleasePair(dir, previous, current)
	if !ok || pair.publisher != dir+"/publisher.pem" || pair.source.Archive != dir+"/shapebox-v2.0.0-rc.2-linux-amd64.tar.gz" ||
		pair.target.Manifest != dir+"/shapebox-v2.0.0-linux-amd64.manifest.json" || pair.target.Signature != dir+"/shapebox-v2.0.0-linux-amd64.manifest.sig" {
		t.Fatal("incorrect release names")
	}
	for _, path := range []string{"", "/", "relative", dir + "/", dir + "/../other", dir + "\x00"} {
		if _, ok := recoveryReleasePair(path, previous, current); ok {
			t.Fatal("accepted unsafe directory")
		}
	}
	for _, versions := range [][2]string{{"", current}, {previous, previous}, {current, previous}, {"../x", current}, {previous, current + "/file"}} {
		if _, ok := recoveryReleasePair(dir, versions[0], versions[1]); ok {
			t.Fatal("accepted unsafe upgrade window")
		}
	}
}

type recoveryReleaseFixture struct {
	c                              rebootCheckpoint
	p                              upgradeHistoricalProof
	plan                           upgradeJournalPlan
	dir, publisher, sourceManifest string
	pair                           rebootReleasePair
}

func (v recoveryReleaseFixture) verify(ctx context.Context) bool {
	return v.c.verifyRecoveryReleases(ctx, v.p, v.plan, v.dir, v.publisher, v.sourceManifest)
}

// Use two independently signed small archives, including their compatibility
// records and SBOMs. Re-sign changes to exercise policy after authentication.
func newRecoveryReleaseFixture(t *testing.T, variant string) recoveryReleaseFixture {
	t.Helper()
	root := rootFixture(t)
	pub, key, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	f, old := newUpgradeFixture(t), newUpgradeFixture(t)
	pair, ok := recoveryReleasePair(root, f.a.PreviousRelease, f.a.CPRelease)
	if !ok {
		t.Fatal("fixture paths")
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	journalOK(t, err)
	journalOK(t, os.WriteFile(pair.publisher, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600))
	old.e.Manifest.Version = f.a.PreviousRelease
	old.e.Manifest.SourceCommit = strings.Repeat("a", 40)
	old.e.Compat.Record.Release, old.e.Compat.Record.SourceCommit = old.e.Manifest.Version, old.e.Manifest.SourceCommit
	old.e.Compat.Record.NodeRollbackFloor = f.e.DataFloor
	old.e.Compat.Record.HelperStartWritesState = true
	old.b.TargetAgentSHA256 = f.e.Installed.Agent.SHA256
	switch variant {
	case "source-schema":
		old.e.Compat.Record.CPMinSchemaVersion = f.a.CPSchemaVersion + 1
	case "source-epoch":
		*old.e.Compat.Record.SecurityEpoch--
	case "source-policy":
		old.e.Compat.Record.PreflightDigestVersion = 1
	case "source-data-floor":
		old.e.Compat.Record.NodeRollbackFloor = old.e.Manifest.Version
	case "target-schema":
		f.e.Compat.Record.CPMinSchemaVersion = f.a.CPSchemaVersion + 1
	case "target-epoch":
		*f.e.Compat.Record.SecurityEpoch--
	case "target-writer":
		f.e.Compat.Record.HelperStartWritesState = true
	case "target-floor":
		f.e.Compat.Record.NodeRollbackFloor = f.a.CPRelease
	}
	stage := func(src *upgradeFixture, dst upgradeReleaseArchive, agent string) {
		src.e.Manifest.Archive.Name = filepath.Base(dst.Archive)
		_, catalog := archiveUpgradeWithKey(t, src, agent, key)
		archive := catalog[src.b.ManifestSHA256]
		for from, to := range map[string]string{archive.Manifest: dst.Manifest, archive.Signature: dst.Signature, archive.Archive: dst.Archive} {
			raw, err := os.ReadFile(from)
			journalOK(t, err)
			journalOK(t, os.WriteFile(to, raw, 0600))
		}
	}
	stage(old, pair.source, "old")
	stage(f, pair.target, "new")
	var auth upgradeAuthorization
	if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
		t.Fatal("fixture grant")
	}
	var c rebootCheckpoint
	c.Files.Source[1].Size, c.Files.Target[1].Size = 3, 3
	return recoveryReleaseFixture{c, upgradeHistoricalProof{f.e, f.now}, upgradeJournalPlan{1, f.b, auth}, root, release.KeyID(pub), old.b.ManifestSHA256, pair}
}

func TestVerifyRecoveryReleases(t *testing.T) {
	v := newRecoveryReleaseFixture(t, "")
	if !v.verify(t.Context()) {
		t.Fatal("verified pair rejected")
	}
	journalOK(t, os.WriteFile(filepath.Join(v.dir, "review.json"), []byte("ignored lab document"), 0600))
	if !v.verify(t.Context()) {
		t.Fatal("consulted lab review")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if v.verify(ctx) {
		t.Fatal("accepted canceled review")
	}
	key, err := release.ReadTrustedKey(v.pair.publisher)
	journalOK(t, err)
	conflict := upgradeJSON(t, runtimeTrustDocument{NodeID: v.p.NodeID, PublicKey: base64.RawURLEncoding.EncodeToString(key)})
	for name, mutate := range map[string]func(*recoveryReleaseFixture){
		"publisher":       func(x *recoveryReleaseFixture) { x.publisher = hash([]byte("other")) },
		"publisher-case":  func(x *recoveryReleaseFixture) { x.publisher = strings.ToUpper(x.publisher) },
		"source-manifest": func(x *recoveryReleaseFixture) { x.sourceManifest = hash([]byte("other")) },
		"source-plan":     func(x *recoveryReleaseFixture) { x.plan.Binding.FromPlanSHA256 = hash([]byte("other")) },
		"source-receipt":  func(x *recoveryReleaseFixture) { x.plan.Binding.FromReceiptSHA256 = hash([]byte("other")) },
		"source-agent":    func(x *recoveryReleaseFixture) { x.p.Installed.Agent.SHA256 = hash([]byte("other")) },
		"source-size":     func(x *recoveryReleaseFixture) { x.c.Files.Source[1].Size++ },
		"target-manifest": func(x *recoveryReleaseFixture) { x.plan.Authorization.Payload.ManifestSHA256 = hash([]byte("other")) },
		"target-agent":    func(x *recoveryReleaseFixture) { x.plan.Authorization.Payload.Artifacts.Helper = hash([]byte("other")) },
		"target-size":     func(x *recoveryReleaseFixture) { x.c.Files.Target[1].Size++ },
		"target-compat": func(x *recoveryReleaseFixture) {
			other := *x.p.Compat
			other.Record.SnapshotFormat = "changed"
			x.p.Compat = &other
		},
		"issuer-is-publisher":    func(x *recoveryReleaseFixture) { x.p.RuntimeTrust = conflict },
		"missing-security-floor": func(x *recoveryReleaseFixture) { x.p.SecurityFloor = nil },
	} {
		t.Run(name, func(t *testing.T) {
			x := v
			mutate(&x)
			if x.verify(t.Context()) {
				t.Fatal("substituted release pins accepted")
			}
		})
	}
}

func TestRecoveryReleaseCompatibility(t *testing.T) {
	for _, name := range []string{"source-epoch", "source-schema", "source-policy", "source-data-floor", "target-epoch", "target-schema", "target-writer", "target-floor"} {
		t.Run(name, func(t *testing.T) {
			v := newRecoveryReleaseFixture(t, name)
			if v.verify(t.Context()) {
				t.Fatal("incompatible signed pair accepted")
			}
		})
	}
}

func TestRecoveryReleaseCustody(t *testing.T) {
	for _, name := range []string{"extra", "symlink", "hard-link", "permissions", "corrupt-source", "corrupt-target", "replace"} {
		t.Run(name, func(t *testing.T) {
			v := newRecoveryReleaseFixture(t, "")
			switch name {
			case "extra":
				journalOK(t, os.WriteFile(filepath.Join(v.dir, "other"), []byte("extra"), 0600))
			case "symlink":
				path := v.pair.target.Signature
				move := filepath.Join(rootFixture(t), "signature")
				journalOK(t, os.Rename(path, move))
				journalOK(t, os.Symlink(move, path))
			case "hard-link":
				journalOK(t, os.Link(v.pair.source.Manifest, filepath.Join(rootFixture(t), "copy")))
			case "permissions":
				journalOK(t, os.Chmod(v.pair.publisher, 0666))
			case "corrupt-source":
				journalOK(t, os.WriteFile(v.pair.source.Archive, []byte("changed"), 0600))
			case "corrupt-target":
				journalOK(t, os.WriteFile(v.pair.target.Signature, make([]byte, ed25519.SignatureSize), 0600))
			case "replace":
				root, err := openVerificationDirectory(v.dir)
				journalOK(t, err)
				defer root.Close()
				before, ok := v.pair.stamps(t.Context(), root)
				if !ok {
					t.Fatal("initial capture")
				}
				raw, err := os.ReadFile(v.pair.source.Archive)
				journalOK(t, err)
				newFile := filepath.Join(rootFixture(t), "replacement")
				journalOK(t, os.WriteFile(newFile, raw, 0600))
				journalOK(t, os.Rename(newFile, v.pair.source.Archive))
				after, ok := v.pair.stamps(t.Context(), root)
				if !ok || before == after {
					t.Fatal("missed identical-byte replacement")
				}
				return
			}
			if v.verify(t.Context()) {
				t.Fatal("wrong release inputs accepted")
			}
		})
	}
}
