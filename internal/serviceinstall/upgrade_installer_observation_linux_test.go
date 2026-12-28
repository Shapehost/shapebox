package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
)

func TestInstallerObservationPins(t *testing.T) {
	legacy, modern, other := hash([]byte("legacy")), hash([]byte("modern")), hash([]byte("other"))
	key := func(b byte) ed25519.PublicKey { return bytes.Repeat([]byte{b}, ed25519.PublicKeySize) }
	// Distinct directories, callbacks, maps and slices can carry the same pins.
	provision := func(dir string) installedObservationInput {
		return installedObservationInput{
			witness: upgradeIssuerWitness{Key: key(1), Fetch: func(context.Context, string, string, [32]byte) (upgradeIssuerHead, []byte, error) {
				t.Fatalf("unexpected issuer fetch in %s", dir)
				return upgradeIssuerHead{}, nil, ErrRecoveryRequired
			}},
			catalog: upgradeCurrentSource{
				NodeID: strings.Repeat("a", 32), Witness: key(2),
				Fetch: func(context.Context, string, [32]byte) (upgradeCurrentReply, error) {
					t.Fatalf("unexpected catalog fetch in %s", dir)
					return upgradeCurrentReply{}, ErrRecoveryRequired
				},
				Initial:        upgradeInitialInstall{Plan: "plan", Completion: "receipt", RuntimeTrust: "trust", NodeConfig: "config", HelperPreflight: "helper", Version: "v1.0.0", ManifestSHA256: legacy},
				rollbackSource: legacyNodeSource{manifest: legacy, agent: hash([]byte("old-agent"))},
				modernSources:  map[string]string{modern: hash([]byte("new-agent"))},
				Releases: map[string]upgradeReleaseArchive{
					legacy: {Manifest: dir + "/old", Signature: dir + "/old.sig", Archive: dir + "/old.tar", Key: key(3)},
					modern: {Manifest: dir + "/new", Signature: dir + "/new.sig", Archive: dir + "/new.tar", Key: key(4)},
				},
			},
			prior: upgradeIssuerHead{Count: 1, SHA256: hash([]byte("first"))},
			rows:  []string{"first", "second"},
		}
	}
	t.Run("trust_digest", func(t *testing.T) {
		in := provision("/independent")
		in.ca = []byte("node-ca")
		in.enrolled = [32]byte{1}
		digest := hash(in.ca)
		want := in.trustDigest(digest)
		if !validHash(want) {
			t.Fatal("missing trust")
		}
		in.ca[0] ^= 1
		if in.trustDigest(digest) != "" {
			t.Fatal("accepted changed CA")
		}
		in.ca[0] ^= 1
		in.enrolled[0]++
		if got := in.trustDigest(digest); !validHash(got) || got == want {
			t.Fatal("ignored enrollment")
		}
		in.enrolled[0]--
		in.rows[0] += " "
		if got := in.trustDigest(digest); !validHash(got) || got == want {
			t.Fatal("ignored issuer history")
		}
	})
	for _, name := range []string{
		"equal", "row_limit", "bad_text", "partial_legacy", "oversize_legacy", "stages", "node", "bad_node", "issuer_fetch", "catalog_fetch", "observer_issuer_fetch", "observer_catalog_fetch",
		"report", "observer_report", "issuer", "catalog", "shared_key", "short_issuer", "short_catalog",
		"plan", "receipt", "trust", "config", "preflight", "version", "manifest", "prior_count", "prior_digest",
		"empty_rows", "excess_rows", "row_count", "row_order", "row_value", "legacy_manifest", "legacy_agent",
		"modern_manifest", "modern_agent", "modern_missing", "modern_extra", "legacy_overlap",
		"release_manifest", "release_key", "release_missing", "release_extra", "short_release_key",
	} {
		t.Run(name, func(t *testing.T) {
			in, writer := provision("/observer"), provision("/writer")
			s := &writer.catalog
			switch name {
			case "row_limit", "excess_rows":
				n := 1024
				if name == "excess_rows" {
					n++
				}
				for len(in.rows) < n {
					in.rows = append(in.rows, "row")
					writer.rows = append(writer.rows, "row")
				}
			case "bad_text":
				in.catalog.Initial.Plan = "\xff"
				s.Initial.Plan = "\xfe"
			case "partial_legacy":
				in.catalog.rollbackSource.agent = ""
				s.rollbackSource.agent = ""
			case "oversize_legacy":
				in.catalog.rollbackSource.agent = strings.Repeat("a", 65)
				s.rollbackSource.agent = in.catalog.rollbackSource.agent
			case "stages":
				in.stages = &stageObserver{}
			case "node":
				s.NodeID = strings.Repeat("b", 32)
			case "bad_node":
				in.catalog.NodeID, s.NodeID = "bad", "bad"
			case "issuer_fetch":
				writer.witness.Fetch = nil
			case "catalog_fetch":
				s.Fetch = nil
			case "observer_issuer_fetch":
				in.witness.Fetch = nil
			case "observer_catalog_fetch":
				in.catalog.Fetch = nil
			case "report":
				s.firstReportSHA256 = other
			case "observer_report":
				in.catalog.firstReportSHA256 = other
			case "issuer":
				writer.witness.Key[0]++
			case "catalog":
				s.Witness[0]++
			case "shared_key":
				writer.witness.Key, in.witness.Key = key(2), key(2)
			case "short_issuer":
				writer.witness.Key, in.witness.Key = key(1)[:31], key(1)[:31]
			case "short_catalog":
				s.Witness, in.catalog.Witness = key(2)[:31], key(2)[:31]
			case "plan":
				s.Initial.Plan += " "
			case "receipt":
				s.Initial.Completion += " "
			case "trust":
				s.Initial.RuntimeTrust += " "
			case "config":
				s.Initial.NodeConfig += " "
			case "preflight":
				s.Initial.HelperPreflight += " "
			case "version":
				s.Initial.Version = "v1.1.0"
			case "manifest":
				s.Initial.ManifestSHA256 = other
			case "prior_count":
				writer.prior.Count++
			case "prior_digest":
				writer.prior.SHA256 = other
			case "empty_rows":
				in.rows, writer.rows = nil, nil
			case "row_count":
				writer.rows = writer.rows[:1]
			case "row_order":
				writer.rows[0], writer.rows[1] = writer.rows[1], writer.rows[0]
			case "row_value":
				writer.rows[1] += " "
			case "legacy_manifest":
				s.rollbackSource.manifest = other
			case "legacy_agent":
				s.rollbackSource.agent = other
			case "modern_manifest":
				s.modernSources[other] = s.modernSources[modern]
				delete(s.modernSources, modern)
			case "modern_agent":
				s.modernSources[modern] = other
			case "modern_missing":
				delete(s.modernSources, modern)
			case "modern_extra":
				s.modernSources[other] = s.modernSources[modern]
			case "legacy_overlap":
				s.modernSources[legacy], in.catalog.modernSources[legacy] = other, other
			case "release_manifest":
				s.Releases[other] = s.Releases[modern]
				delete(s.Releases, modern)
			case "release_key":
				s.Releases[modern].Key[0]++
			case "release_missing":
				delete(s.Releases, legacy)
			case "release_extra":
				s.Releases[other] = s.Releases[modern]
			case "short_release_key":
				s.Releases[modern], in.catalog.Releases[modern] = upgradeReleaseArchive{Key: key(4)[:31]}, upgradeReleaseArchive{Key: key(4)[:31]}
			}
			if in.matchesInstaller(writer.witness, *s, writer.prior, writer.rows) != (name == "equal" || name == "row_limit") {
				t.Fatal("unexpected observation pin decision")
			}
		})
	}
}
