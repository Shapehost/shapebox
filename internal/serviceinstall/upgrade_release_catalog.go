package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/hostpath"
	"github.com/shapehost/shapebox/internal/release"
)

// Private offline index. Retain its exact hash and the two protected roots
// outside DATA, the release bundle and both witness responses. No entry
// supplies a path or a key. Entries are strictly ordered by manifest digest.
type upgradeReleaseIndex struct {
	Version int                 `json:"version"`
	Entries []upgradeReleasePin `json:"entries"`
}

type upgradeReleasePin struct {
	ManifestSHA256 string `json:"manifest_sha256"`
	Version        string `json:"version"`
	PublisherID    string `json:"publisher_id"`
}

const (
	maxUpgradeCatalogBytes = 512 << 10
	// Original installation, up to 1024 historical targets and one proposal.
	maxUpgradeCatalogEntries = 1026
)

// The caller keeps the catalog reader and roots protected and immutable
// throughout review. The existing journal verifier authenticates each used
// archive again under its applicable historical security floor. This loader
// establishes provenance only, never eligibility for a new installation.
//
// The independent owner supplies previously approved controlled-rollback
// sources separately from the index. Never infer approval from compat.json
// or combine different sources of approvals.
func (s upgradeCurrentSource) withReleaseCatalog(ctx context.Context, index io.ReaderAt, indexSHA256, archives, publishers string, issuer ed25519.PublicKey, approved ...modernNodeSource) (upgradeCurrentSource, error) {
	var zero upgradeCurrentSource
	if upgradeReviewExpired(ctx) || index == nil || len(indexSHA256) != 64 || !validHash(indexSHA256) ||
		len(archives) > 4096 || len(publishers) > 4096 || !safePathText(archives) || !safePathText(publishers) || archives == publishers ||
		s.Releases != nil || !upgradeID.MatchString(s.NodeID) || len(s.Initial.ManifestSHA256) != 64 || !validHash(s.Initial.ManifestSHA256) ||
		len(s.Witness) != ed25519.PublicKeySize || len(issuer) != ed25519.PublicKeySize || len(s.Initial.RuntimeTrust) > maxJSON {
		return zero, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if len(approved) > maxUpgradeCatalogEntries || len(approved) != 0 && s.modernSources != nil {
		return zero, ErrRecoveryRequired
	}
	// Own every pair before the first reader callback. Even an identical
	// duplicate is ambiguous input to this comparison.
	if len(approved) != 0 {
		s.modernSources = make(map[string]string, len(approved))
		for _, pair := range approved {
			if len(pair.manifest) != 64 || len(pair.agent) != 64 {
				return zero, ErrRecoveryRequired
			}
			if _, duplicate := s.modernSources[pair.manifest]; duplicate {
				return zero, ErrRecoveryRequired
			}
			s.modernSources[pair.manifest] = pair.agent
		}
	}
	if !s.boundedPins() {
		return zero, ErrRecoveryRequired
	}
	s = s.clonePins()
	// Reuse the responder's separation check for the entire catalog,
	// including historical publishers and retired execution keys.
	roles := upgradeIssuerResponder{
		prior: upgradeIssuerStatement{NodeID: s.NodeID, Trust: hash([]byte(s.Initial.RuntimeTrust))},
		trust: s.Initial.RuntimeTrust, key: [32]byte(issuer), journal: [32]byte(s.Witness),
	}
	buf := make([]byte, maxUpgradeCatalogBytes+1)
	n, err := index.ReadAt(buf, 0)
	if err != io.EOF || n < 1 || n > maxUpgradeCatalogBytes || upgradeReviewExpired(ctx) || hash(buf[:n]) != indexSHA256 {
		return zero, ErrRecoveryRequired
	}
	var catalog upgradeReleaseIndex
	if decode(buf[:n], &catalog) != nil || catalog.Version != 1 || len(catalog.Entries) == 0 || len(catalog.Entries) > maxUpgradeCatalogEntries {
		return zero, ErrRecoveryRequired
	}
	canonical, err := json.Marshal(catalog)
	if err != nil || !bytes.Equal(canonical, buf[:n]) {
		return zero, ErrRecoveryRequired
	}
	previous := ""
	s.Releases = make(map[string]upgradeReleaseArchive, len(catalog.Entries))
	for _, entry := range catalog.Entries {
		if upgradeReviewExpired(ctx) || entry.ManifestSHA256 <= previous || !validHash(entry.ManifestSHA256) || !validHash(entry.PublisherID) {
			return zero, ErrRecoveryRequired
		}
		if _, err := release.CompareVersions(entry.Version, entry.Version); err != nil {
			return zero, ErrRecoveryRequired
		}
		previous = entry.ManifestSHA256
		if hostpath.Component(entry.PublisherID) != nil || hostpath.Component(entry.Version) != nil {
			return zero, ErrRecoveryRequired
		}
		keyPath, err := hostpath.Join(publishers, entry.PublisherID+".pem")
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		key, err := release.ReadTrustedKey(keyPath)
		if err != nil || release.KeyID(key) != entry.PublisherID {
			return zero, ErrRecoveryRequired
		}
		roles.publishers = append(roles.publishers, [32]byte(key))
		base, err := hostpath.Join(archives, entry.ManifestSHA256, "shapebox-"+entry.Version+"-linux-amd64")
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		s.Releases[entry.ManifestSHA256] = upgradeReleaseArchive{Manifest: base + ".manifest.json", Signature: base + ".manifest.sig", Archive: base + ".tar.gz", Key: key}
	}
	if _, ok := s.Releases[s.Initial.ManifestSHA256]; !ok || !roles.independent(ctx) {
		return zero, ErrRecoveryRequired
	}
	matched := 0
	for _, entry := range catalog.Entries {
		if upgradeReviewExpired(ctx) || entry.ManifestSHA256 == s.Initial.ManifestSHA256 && entry.Version != s.Initial.Version {
			return zero, ErrRecoveryRequired
		}
		a := s.Releases[entry.ManifestSHA256]
		m, compat, err := release.VerifyWithCompat(ctx, a.Manifest, a.Signature, a.Archive, a.Key, release.Expectation{Version: entry.Version, OS: "linux", Arch: "amd64"})
		// Only the independently pinned initial archive may omit the
		// declaration. A present record must always specify digest v2.
		if err != nil || (compat == nil && entry.ManifestSHA256 != s.Initial.ManifestSHA256) || (compat != nil && compat.Record.PreflightDigestVersion != 2) {
			return zero, ErrRecoveryRequired
		}
		raw, err := release.Canonical(m)
		if err != nil || hash(raw) != entry.ManifestSHA256 || upgradeReviewExpired(ctx) {
			return zero, ErrRecoveryRequired
		}
		if agent, ok := s.modernSources[entry.ManifestSHA256]; ok {
			if compat == nil || !slices.ContainsFunc(m.Files, func(file release.Entry) bool {
				return file.Path == "bin/node-agent" && file.Mode == 0755 && file.Size > 0 && file.SHA256 == agent
			}) {
				return zero, ErrRecoveryRequired
			}
			matched++
		}
	}
	// Catalog entries are unique. No pin may name a missing release.
	if matched != len(s.modernSources) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return s, nil
}
