package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/hostpath"
	"github.com/shapehost/shapebox/internal/release"
	"golang.org/x/sys/unix"
)

type rebootReleasePair struct {
	publisher      string
	source, target upgradeReleaseArchive
}

// Only the two versions selected by the authenticated grant name releases.
// The caller chooses the protected directory independently of the checkpoint.
func recoveryReleasePair(dir, previous, current string) (rebootReleasePair, bool) {
	var zero rebootReleasePair
	if len(dir) > 4095 || !safePathText(dir) || hostpath.Component(previous) != nil || hostpath.Component(current) != nil || !release.ValidUpgradeWindow(current, previous) {
		return zero, false
	}
	key, err := hostpath.Join(dir, "publisher.pem")
	if err != nil {
		return zero, false
	}
	pair := rebootReleasePair{publisher: key}
	archives := [...]*upgradeReleaseArchive{&pair.source, &pair.target}
	for i, version := range [...]string{previous, current} {
		base, err := hostpath.Join(dir, "shapebox-"+version+"-linux-amd64")
		if err != nil {
			return zero, false
		}
		archives[i].Manifest = base + ".manifest.json"
		archives[i].Signature = base + ".manifest.sig"
		archives[i].Archive = base + ".tar.gz"
	}
	return pair, true
}

// Keep the directory open and compare every identity around the path-based
// verifier. The optional lab review is never read or treated as authority.
func (pair rebootReleasePair) stamps(ctx context.Context, root *os.File) ([8]upgradeJournalStamp, bool) {
	var pins, zero [8]upgradeJournalStamp
	before, ok := ownerDirectoryStamp(root)
	if !ok || upgradeReviewExpired(ctx) {
		return zero, false
	}
	fd, err := openOwnerFile(root, ".", unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return zero, false
	}
	inventory := os.NewFile(uintptr(fd), root.Name())
	names, err := journalNames(inventory, 8)
	if inventory.Close() != nil || err != nil || len(names) != 7 && (len(names) != 8 || !slices.Contains(names, "review.json")) {
		return zero, false
	}
	pins[0] = before
	files := [...]struct {
		path string
		max  int64
	}{
		{pair.publisher, 16 << 10},
		{pair.source.Manifest, release.MaxManifestBytes}, {pair.source.Signature, ed25519.SignatureSize}, {pair.source.Archive, release.MaxArchiveBytes},
		{pair.target.Manifest, release.MaxManifestBytes}, {pair.target.Signature, ed25519.SignatureSize}, {pair.target.Archive, release.MaxArchiveBytes},
	}
	for i, file := range files {
		name := filepath.Base(file.path)
		if upgradeReviewExpired(ctx) || filepath.Dir(file.path) != root.Name() || !slices.Contains(names, name) {
			return zero, false
		}
		fd, err := openOwnerFile(root, name, unix.O_PATH)
		if err != nil {
			return zero, false
		}
		var st unix.Stat_t
		err = unix.Fstat(fd, &st)
		if unix.Close(fd) != nil || err != nil || st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Gid != 0 ||
			st.Nlink != 1 || uint64(st.Dev) != before.Dev || st.Ino == 0 || st.Size <= 0 || st.Size > file.max {
			return zero, false
		}
		pins[i+1] = interruptedStamp(st)
	}
	after, ok := ownerDirectoryStamp(root)
	return pins, ok && before == after && !upgradeReviewExpired(ctx)
}

// The caller authenticates the grant at the original intent and supplies
// independent publisher and source manifest commitments. The initial plan
// and installation receipt alone cannot establish release provenance.
func (c rebootCheckpoint) verifyRecoveryReleases(ctx context.Context, p upgradeHistoricalProof, plan upgradeJournalPlan, dir, publisher, sourceManifest string) bool {
	g, b := plan.Authorization.Payload, plan.Binding
	if upgradeReviewExpired(ctx) || len(publisher) != 64 || !validHash(publisher) || len(sourceManifest) != 64 || !validHash(sourceManifest) ||
		plan.Version != 1 || g.Class != "ii" || p.Installed.Snapshot.Architecture != "amd64" || p.SecurityFloor == nil || p.Compat == nil ||
		p.InstalledRelease != g.PreviousRelease || p.Manifest.Version != g.CPRelease || p.Manifest.KeyID != publisher ||
		b.FromPlanSHA256 != p.Installed.Digest || b.FromReceiptSHA256 != p.HeadReceiptSHA256 ||
		b.ManifestSHA256 != g.ManifestSHA256 || b.TargetAgentSHA256 != g.Artifacts.Helper || b.TargetAgentSHA256 == p.Installed.Agent.SHA256 ||
		b.TargetAgentSize != c.Files.Target[1].Size || installedUpgradeAgentSize(p.Installed) != c.Files.Source[1].Size ||
		checkUpgradeRelease(b, g, p.upgradePlanEvidence) != nil || p.Compat.Record.Version != 2 {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !safePathText(dir) || len(dir) > 4095 {
		return false
	}
	root, err := openVerificationDirectory(dir)
	if err != nil {
		return false
	}
	defer root.Close()
	pair, ok := recoveryReleasePair(root.Name(), g.PreviousRelease, g.CPRelease)
	if !ok {
		return false
	}
	before, ok := pair.stamps(ctx, root)
	if !ok {
		return false
	}
	pub, err := release.ReadTrustedKey(pair.publisher)
	var trust runtimeTrustDocument
	if err != nil || release.KeyID(pub) != publisher || len(p.RuntimeTrust) > maxJSON || validateRuntimeTrust(p.RuntimeTrust) != nil ||
		decode(p.RuntimeTrust, &trust) != nil || trust.NodeID != p.NodeID || upgradeReviewExpired(ctx) {
		return false
	}
	key := base64.RawURLEncoding.EncodeToString(pub)
	if trust.PublicKey == key || slices.Contains(trust.RetiredPublicKeys, key) {
		return false
	}
	s := pair.source
	m, compat, err := release.VerifyWithCompat(ctx, s.Manifest, s.Signature, s.Archive, pub, release.Expectation{
		Version: g.PreviousRelease, OS: "linux", Arch: "amd64", MinSecurityEpoch: *p.SecurityFloor,
	})
	if err != nil || compat == nil || compat.Record.Version != 2 || compat.Record.NodeRollbackFloor != p.DataFloor || upgradeReviewExpired(ctx) {
		return false
	}
	raw, err := release.Canonical(m)
	agent, ok := release.UpgradeNodeAgent(m, compat, g.CPSchemaVersion)
	if err != nil || !ok || agent.Size != c.Files.Source[1].Size || agent.SHA256 != p.Installed.Agent.SHA256 {
		return false
	}
	pins := upgradeHistoryPins{manifestSHA256: hash(raw), plan: b.FromPlanSHA256, release: m.Version, dataFloor: compat.Record.NodeRollbackFloor, securityFloor: compat.Epoch()}
	source := modernNodeSource{manifest: sourceManifest, agent: agent.SHA256}
	if !source.eligible(pins, p.upgradePlanEvidence, plan) || upgradeReviewExpired(ctx) {
		return false
	}
	t := pair.target
	m, compat, err = release.VerifyWithCompat(ctx, t.Manifest, t.Signature, t.Archive, pub, release.Expectation{
		Version: g.CPRelease, OS: "linux", Arch: "amd64", MinSecurityEpoch: *p.SecurityFloor,
		ExpectedSourceCommit: p.Manifest.SourceCommit, ExpectedArchiveSHA256: p.Manifest.Archive.SHA256,
	})
	if err != nil || !reflect.DeepEqual(m, p.Manifest) || !reflect.DeepEqual(compat, p.Compat) {
		return false
	}
	agent, ok = release.UpgradeNodeAgent(m, compat, g.CPSchemaVersion)
	if !ok || agent.Size != b.TargetAgentSize || agent.SHA256 != b.TargetAgentSHA256 {
		return false
	}
	after, ok := pair.stamps(ctx, root)
	return ok && before == after && !upgradeReviewExpired(ctx)
}
