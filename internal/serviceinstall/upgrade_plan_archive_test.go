package serviceinstall

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/release"
)

// Build a small signed release with its own signing key, separate from both
// the control plane and the witness. Paths must have no symlink ancestors.
func archivedUpgradeFixture(t *testing.T) (*upgradeFixture, map[string]upgradeReleaseArchive) {
	t.Helper()
	f, catalog := archiveUpgrade(t, newUpgradeFixture(t), "new")
	initialUpgradeFixture(t, f, catalog)
	return f, catalog
}

func archiveUpgrade(t *testing.T, f *upgradeFixture, agent string) (*upgradeFixture, map[string]upgradeReleaseArchive) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return archiveUpgradeWithKey(t, f, agent, key)
}

func archiveUpgradeWithKey(t *testing.T, f *upgradeFixture, agent string, key ed25519.PrivateKey) (*upgradeFixture, map[string]upgradeReleaseArchive) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pub := key.Public().(ed25519.PublicKey)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	check(err)
	m := &f.e.Manifest
	m.KeyID = release.KeyID(pub)
	compat, err := release.CanonicalCompat(f.e.Compat.Record)
	check(err)
	f.e.Compat.SHA256 = hash(compat)
	sbom := fmt.Sprintf(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"name":"bin/node-agent","SPDXID":"SPDXRef-agent","versionInfo":%q,"checksums":[{"algorithm":"SHA256","checksumValue":%q}]}],"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-agent"}]}`, m.Version, f.b.TargetAgentSHA256)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for i := range m.Files {
		entry := &m.Files[i]
		data := []byte("fixture")
		switch entry.Path {
		case "bin/node-agent":
			data = []byte(agent)
		case "sbom/node-agent.spdx.json":
			data = []byte(sbom)
		case release.CompatPath:
			data = compat
		}
		entry.Size, entry.SHA256 = int64(len(data)), hash(data)
		check(tw.WriteHeader(&tar.Header{Name: entry.Path, Size: entry.Size, Mode: int64(entry.Mode), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0), Format: tar.FormatUSTAR}))
		_, err := tw.Write(data)
		check(err)
	}
	check(tw.Close())
	check(gz.Close())
	m.Archive.Size, m.Archive.SHA256 = int64(buf.Len()), hash(buf.Bytes())
	raw, sig, err := release.Sign(*m, key)
	check(err)
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		check(os.WriteFile(path, data, 0600))
		return path
	}
	a := upgradeReleaseArchive{Manifest: write("manifest.json", raw), Signature: write("manifest.sig", sig), Archive: write(m.Archive.Name, buf.Bytes()), Key: pub}
	f.b.ManifestSHA256, f.a.ManifestSHA256 = hash(raw), hash(raw)
	return f, map[string]upgradeReleaseArchive{hash(raw): a}
}

func TestUpgradePlanIndependentReleaseArchive(t *testing.T) {
	f, catalog := archivedUpgradeFixture(t)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	records := upgradeRecords(t, f, upgradeReplayFixture().Attempts[1])
	snapshot := upgradeSnapshot{1, f.a.NodeID, hash(installIntentBytes(f.e.Installed)), f.b.FromReceiptSHA256, hash([]byte(records["receipt.json"]))}
	proof := upgradeHistoricalProof{f.e, f.now}
	reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, snapshot)), Proofs: []string{string(upgradeJSON(t, proof))}}
	scan := func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		a, err := verify(records)
		if err != nil {
			return nil, err
		}
		return upgradeConsumption{a.Intent.AuthorizationSHA256: a.AuthorizationID}, nil
	}
	for _, name := range []string{"valid", "missing", "wrong key", "bad signature", "bad archive", "other signed release", "canceled", "canceled after scan", "key replaced by fetcher"} {
		t.Run(name, func(t *testing.T) {
			s := fixtureUpgradeSource(pub, key, f.a.NodeID, &reply)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			digest := f.a.ManifestSHA256
			a := catalog[digest]
			switch name {
			case "wrong key":
				a.Key = pub
			case "bad signature":
				a.Signature = a.Manifest
			case "bad archive":
				dir, err := filepath.EvalSymlinks(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				a.Archive = filepath.Join(dir, filepath.Base(a.Archive))
				if err := os.WriteFile(a.Archive, []byte("corrupt"), 0600); err != nil {
					t.Fatal(err)
				}
			case "other signed release":
				other, releases := archivedUpgradeFixture(t)
				a = releases[other.b.ManifestSHA256]
			case "canceled":
				cancel()
			case "canceled after scan":
				fetch := s.Fetch
				calls := 0
				s.Fetch = func(ctx context.Context, node string, challenge [32]byte) (upgradeCurrentReply, error) {
					calls++
					if calls == 2 {
						cancel()
					}
					return fetch(ctx, node, challenge)
				}
			case "key replaced by fetcher":
				// Start with an untrusted release. Even a witness that can
				// overwrite the caller's key slice cannot change the pins.
				a.Key = bytes.Clone(pub)
				fetch := s.Fetch
				s.Fetch = func(ctx context.Context, node string, challenge [32]byte) (upgradeCurrentReply, error) {
					copy(a.Key, catalog[digest].Key)
					return fetch(ctx, node, challenge)
				}
			}
			s.Initial = f.initial
			s.Releases = map[string]upgradeReleaseArchive{f.initial.ManifestSHA256: catalog[f.initial.ManifestSHA256]}
			if name != "missing" {
				s.Releases[digest] = a
			}
			used, err := s.verifyScan(ctx, scan)
			if name == "valid" {
				if _, ok := used[f.b.AuthorizationSHA256]; !ok || err != nil {
					t.Fatal(used, err)
				}
			} else if used != nil || !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("returned partial or unverified history", used, err)
			}
		})
	}
}

// Each challenged history below has valid archive signatures, CP grants,
// ordered consumed sets, plan links and a fresh witness signature. Refusal
// must come from the relationship between attempts or rollback policy.
func TestUpgradePlanHistoricalTransitions(t *testing.T) {
	for _, name := range []string{
		"rollback with helper bound policy", "retry staged release", "rollback before swap", "rollback after helper start", "interrupted helper start", "rollback with state writes", "rollback below data floor",
		"compatible rollback at swap", "lost floor at swap",
		"rollback intent at swap", "rollback intent with state writes", "rollback intent below floor", "retry rollback intent target",
		"state writes before quiescence", "state writes after quiescence", "state writes after recorded stop",
		"lost helper floor", "lower security floor", "lower data floor", "changed installed release", "stale source after completion",
		"reissued consumed ID", "changed CP trust", "completed successor", "return to original", "lost completed epoch", "stale agent",
		"changed CA after rollback", "changed smoke after completion", "changed size after completion",
		"changed preflight after rollback", "changed kernel after rollback",
		"observation before rollback intent", "regressed intent clock",
		"full successor", "wrong initial manifest", "wrong installed preflight", "wrong successor manifest", "overlapping stages",
	} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			full := name == "full successor" || name == "wrong initial manifest" || name == "wrong installed preflight" ||
				name == "wrong successor manifest" || name == "overlapping stages"
			first := upgradeReplayFixture().Attempts[0]
			first.Stages = upgradeReplayFixture().Attempts[1].Stages[:8]
			retainedIntent := false
			reuseTarget := name == "retry staged release" || name == "retry rollback intent target"
			switch name {
			case "rollback intent at swap", "rollback intent with state writes", "rollback intent below floor", "retry rollback intent target":
				// The receipt follows rollback_intent, but the swapped helper
				// may already have run before helper_started was recorded.
				retainedIntent = true
				first.Stages = append(first.Stages[:7:7], "rollback_intent")
				f.e.Compat.Record.HelperStartWritesState = name == "rollback intent with state writes"
				if name == "rollback intent below floor" {
					f.e.Compat.Record.NodeRollbackFloor = f.e.Manifest.Version
				}
			case "rollback with helper bound policy":
				pinUpgradeHelperPolicy(f)
				first.Stages = first.Stages[:1]
			case "retry staged release":
				first.Stages = first.Stages[:2]
			case "rollback before swap":
				first.Stages = first.Stages[:6]
				f.e.Compat.Record.NodeRollbackFloor = f.e.Manifest.Version
			case "compatible rollback at swap", "lost floor at swap":
				// The candidate may have run after swapped, even without
				// helper_started. Its floor admits the installed release
				// (build metadata has no precedence), but must survive rollback.
				first.Stages = first.Stages[:7]
				f.e.Compat.Record.NodeRollbackFloor = "v1.3.0+candidate"
			case "interrupted helper start":
				first.Stages = first.Stages[:7]
				f.e.Compat.Record.NodeRollbackFloor = f.e.Manifest.Version
			case "state writes before quiescence", "state writes after quiescence", "state writes after recorded stop":
				// Stop can finish after quiescence and before helper_stopped.
				count := map[string]int{"state writes before quiescence": 3, "state writes after quiescence": 4, "state writes after recorded stop": 5}
				first.Stages = first.Stages[:count[name]]
				f.e.Compat.Record.HelperStartWritesState = true
			case "rollback with state writes":
				f.e.Compat.Record.HelperStartWritesState = true
			case "rollback below data floor":
				f.e.Compat.Record.NodeRollbackFloor = f.e.Manifest.Version
			case "stale source after completion", "completed successor", "return to original", "lost completed epoch", "stale agent", "changed smoke after completion", "changed size after completion":
				*f.e.SecurityFloor = 1
				first = upgradeReplayFixture().Attempts[1]
			}
			if full {
				first = upgradeReplayFixture().Attempts[1]
			}
			agent := "new"
			if name == "return to original" {
				// The initial A and completed B both admit epoch 1. A remains
				// inside the rollback floor and the CP predecessor window.
				*f.e.Compat.Record.SecurityEpoch = 1
			}
			if name == "completed successor" {
				agent = "larger-agent"
				f.b.TargetAgentSHA256 = hash([]byte(agent))
				f.b.TargetAgentSize = int64(len(agent))
				f.a.Artifacts.Helper = f.b.TargetAgentSHA256
			}
			f, releases := archiveUpgrade(t, f, agent)
			initialUpgradeFixture(t, f, releases)
			pub, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			snapshot := upgradeSnapshot{1, f.a.NodeID, hash(installIntentBytes(f.e.Installed)), f.b.FromReceiptSHA256, f.b.FromReceiptSHA256}
			reply := upgradeCurrentReply{Proofs: []string{}}
			var journal []map[string]string
			fromManifest := f.initial.ManifestSHA256
			add := func(attempt upgradeReplayAttempt) {
				f.b.FromReceiptSHA256, f.e.HeadReceiptSHA256 = snapshot.HeadSHA256, snapshot.HeadSHA256
				var want error
				if name == "reissued consumed ID" && len(journal) > 0 {
					want = errUpgradeReplay
				}
				f.check(t, f.sign(t), want)
				var records map[string]string
				if full {
					target, ok := upgradedPlan(f.e.Installed, f.e.Manifest)
					_, to, derived := upgradedPreflights(f.e.Installed, target, f.initial)
					if !ok || !derived {
						t.Fatal("cannot derive target preflight")
					}
					preflight := hash(to)
					if len(journal) == 0 {
						if name == "wrong initial manifest" {
							fromManifest = hash([]byte("other installation"))
						}
						if name == "wrong installed preflight" {
							preflight = hash([]byte("other preflight"))
						}
					} else if name == "wrong successor manifest" {
						fromManifest = f.initial.ManifestSHA256
					}
					generation := f.e.Generation
					generation.CgroupInode++
					generation.HelperSHA256 = f.b.TargetAgentSHA256
					generation.Artifacts = &f.a.Artifacts
					envelope := *generation.ResourceEnvelope
					envelope.NodeExecutableSHA256 = generation.HelperSHA256
					generation.ResourceEnvelope = &envelope
					records = upgradeFullRecords(t, f, fromManifest, preflight, generation.SHA256())
					fromManifest = f.b.ManifestSHA256
				} else {
					records = upgradeRecords(t, f, attempt)
				}
				journal = append(journal, records)
				reply.Proofs = append(reply.Proofs, string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now})))
				f.e.Consumed[f.b.AuthorizationSHA256] = f.a.ID
				snapshot.HeadSHA256 = hash([]byte(records["receipt.json"]))
			}
			add(first)
			if full {
				var receipt upgradeJournalReceipt
				if !canonicalUpgradeRecord(journal[0]["receipt.json"], &receipt) || receipt.Completion == nil {
					t.Fatal("invalid first completion")
				}
				times := receipt.Completion.StageTimes
				f.now = times[len(times)-1]
				f.e.Host.ObservedAt = f.now
				if name == "overlapping stages" {
					f.e.Host.ObservedAt = f.now.Add(-time.Nanosecond)
				}
			}
			if first.Outcome == "rolled_back" && !reuseTarget {
				// A distinct signed binary avoids masking the policy under test
				// with a collision at the retained staging directory.
				f.b.TargetAgentSHA256 = hash([]byte("two"))
				f.a.Artifacts.Helper = f.b.TargetAgentSHA256
				_, second := archiveUpgrade(t, f, "two")
				releases[f.b.ManifestSHA256] = second[f.b.ManifestSHA256]
			}
			if name != "rollback before swap" {
				f.e.DataFloor = f.e.Compat.Record.NodeRollbackFloor
			}
			switch name {
			case "observation before rollback intent":
				f.e.Host.ObservedAt = f.now.Add(-time.Nanosecond)
			case "regressed intent clock":
				f.now = f.now.Add(-time.Second)
				f.e.Host.ObservedAt = f.now
			case "changed preflight after rollback", "changed kernel after rollback":
				g := &f.e.Generation
				if name == "changed preflight after rollback" {
					g.PreflightPolicySHA256 = hash([]byte("other policy"))
				} else {
					g.Artifacts.Kernel = hash([]byte("other kernel"))
					f.a.Artifacts.Kernel = g.Artifacts.Kernel
				}
				f.b.GenerationSHA256 = g.SHA256()
				f.a.GenerationSHA256 = f.b.GenerationSHA256
			case "changed CA after rollback":
				f.e.Installed.ServerCA.SHA256 = hash([]byte("other server CA"))
				f.e.Installed = sealFixture(f.e.Installed)
				f.b.FromPlanSHA256 = f.e.Installed.Digest
			case "changed CP trust":
				other := newUpgradeFixture(t)
				f.e.RuntimeTrust = other.e.RuntimeTrust
				f.e.Installed.RuntimeTrust = other.e.Installed.RuntimeTrust
				f.e.Installed = sealFixture(f.e.Installed)
				f.b.FromPlanSHA256 = f.e.Installed.Digest
				f.a.KeyID, f.key = other.a.KeyID, other.key
			case "full successor", "wrong initial manifest", "wrong installed preflight", "wrong successor manifest", "overlapping stages",
				"completed successor", "return to original", "lost completed epoch", "stale agent", "changed smoke after completion", "changed size after completion":
				// Build another independently signed target. The two
				// observations are each valid even in the stale cases.
				f.e.InstalledRelease = f.e.Manifest.Version
				if name != "lost completed epoch" {
					*f.e.SecurityFloor = f.e.Compat.Record.Epoch()
				}
				if name != "stale agent" {
					p := &f.e.Installed
					p.Agent.SHA256 = f.b.TargetAgentSHA256
					p.Config.Installer.Artifacts[0] = p.Agent
					p.Snapshot.Artifacts[0].SHA256 = p.Agent.SHA256
					p.Snapshot.Artifacts[0].SizeBytes = f.b.TargetAgentSize
					switch name {
					case "changed smoke after completion":
						p.SmokeProfile.SHA256 = hash([]byte("other profile"))
					case "changed size after completion":
						p.Snapshot.Artifacts[0].SizeBytes++
					}
					*p = sealFixture(*p)
					f.b.FromPlanSHA256 = p.Digest
					g := &f.e.Generation
					if full {
						g.CgroupInode++
					}
					g.HelperSHA256, g.Artifacts.Helper, g.ResourceEnvelope.NodeExecutableSHA256 = p.Agent.SHA256, p.Agent.SHA256, p.Agent.SHA256
					f.b.GenerationSHA256 = g.SHA256()
					f.a.GenerationSHA256 = f.b.GenerationSHA256
				}
				if name == "return to original" {
					a := releases[f.initial.ManifestSHA256]
					f.e.Manifest, f.e.Compat, err = release.VerifyWithCompat(t.Context(), a.Manifest, a.Signature, a.Archive, a.Key,
						release.Expectation{Version: f.initial.Version, OS: "linux", Arch: "amd64", MinSecurityEpoch: *f.e.SecurityFloor})
					if err != nil {
						t.Fatal(err)
					}
					f.a.ManifestSHA256, f.b.ManifestSHA256 = f.initial.ManifestSHA256, f.initial.ManifestSHA256
					f.b.AcknowledgeDowngrade = true
					f.b.TargetAgentSHA256 = hash([]byte("old"))
					f.a.Artifacts.Helper = f.b.TargetAgentSHA256
					break
				}
				f.e.Manifest.Version, f.e.Compat.Record.Release = "v1.5.0", "v1.5.0"
				f.a.PreviousRelease, f.a.CPRelease = f.e.InstalledRelease, f.e.Manifest.Version
				f.b.TargetAgentSHA256 = hash([]byte("two"))
				f.b.TargetAgentSize = 3
				f.a.Artifacts.Helper = f.b.TargetAgentSHA256
				_, second := archiveUpgrade(t, f, "two")
				releases[f.b.ManifestSHA256] = second[f.b.ManifestSHA256]
			case "lost helper floor", "lost floor at swap":
				f.e.DataFloor = "v1.2.0"
			case "lower security floor":
				*f.e.SecurityFloor--
			case "lower data floor":
				f.e.DataFloor = "v1.1.0"
			case "changed installed release":
				f.e.InstalledRelease = "v1.3.1"
			}
			if name == "reissued consumed ID" {
				// A re-signed envelope with the same ID has a different byte digest.
				f.a.IssuedAt = f.a.IssuedAt.Add(time.Second)
			} else {
				f.a.ID = "00000000000000000000000000000002"
			}
			reply.Envelope = string(signUpgradeSnapshot(t, key, snapshot))
			source := fixtureUpgradeSource(pub, key, f.a.NodeID, &reply)
			source.Initial = f.initial
			source.Releases = releases
			scan := func(s upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
				h := upgradeReplayHistory{InstallReceiptSHA256: s.InstallReceiptSHA256, PendingResolved: true}
				for i, records := range journal {
					a, err := verify(records)
					if err != nil {
						return nil, err
					}
					a.Sequence = i + 1
					a.DirectoryPlanSHA256 = hash([]byte(records["plan.json"]))
					a.ReceiptSHA256 = hash([]byte(records["receipt.json"]))
					h.Attempts = append(h.Attempts, a)
				}
				return consumedUpgradeAuthorizations(h, s.HeadSHA256)
			}
			// Inspect the rollback alone. A later proposal targeting the same
			// pinned helper would fail independently and mask a bad receipt.
			if name == "rollback with helper bound policy" {
				if _, ok := upgradedPlan(f.e.Installed, f.e.Manifest); ok {
					t.Fatal("fixture unexpectedly permits replacing the helper")
				}
				if got, err := source.verifyScan(t.Context(), scan); got != nil || !errors.Is(err, ErrRecoveryRequired) {
					t.Fatalf("accepted rollback of an invalid transition: %v, %v", got, err)
				}
				return
			}
			if retainedIntent {
				// Check the rollback in isolation so a bad successor cannot
				// conceal an accepted rollback or an invalid first receipt.
				got, err := source.verifyScan(t.Context(), scan)
				if name == "rollback intent at swap" || reuseTarget {
					if err != nil || len(got) != 1 {
						t.Fatal("valid rollback intent history refused", err)
					}
				} else if got != nil || !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal("unsafe rollback intent history accepted", err)
				}
			}
			// Validate the second attempt against the first receipt before
			// it becomes part of the journal or the signed witness history.
			valid := name == "rollback intent at swap" || name == "state writes before quiescence" || name == "rollback before swap" ||
				name == "compatible rollback at swap" || name == "rollback after helper start" || name == "completed successor" ||
				name == "full successor" || name == "wrong successor manifest"
			f.b.FromReceiptSHA256, f.e.HeadReceiptSHA256 = snapshot.HeadSHA256, snapshot.HeadSHA256
			proposal := nextUpgradeFixture(t, f)
			used, err := source.verifyHistory(t.Context(), scan, &proposal)
			if valid {
				if err != nil || len(used) != 1 {
					t.Fatal("valid successor refused", err)
				}
			} else if used != nil || err == nil {
				t.Error("accepted inconsistent successor")
			}
			if (name == "return to original" || reuseTarget) && !errors.Is(err, errUpgradeTarget) {
				t.Fatal("expected a retained release directory refusal", err)
			}
			if name == "lost floor at swap" && !errors.Is(err, ErrRecoveryRequired) {
				t.Error("expected recovery after losing the swapped helper's data floor", err)
			}
			if name == "reissued consumed ID" && !errors.Is(err, errUpgradeReplay) {
				t.Fatal("missing replay refusal", err)
			}
			add(upgradeReplayFixture().Attempts[1])
			reply.Envelope = string(signUpgradeSnapshot(t, key, snapshot))
			got, err := source.verifyScan(t.Context(), scan)
			if valid && name != "wrong successor manifest" {
				if err != nil || len(got) != 2 {
					t.Fatalf("valid history refused: %v", err)
				}
			} else if got != nil || !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("accepted inconsistent signed history")
			}
		})
	}
}

// Every signature verifies in isolation. Changing who signs the archive,
// inventory or CP grant must still respect the independent trust boundaries.
func TestUpgradePlanIndependentSigningRoles(t *testing.T) {
	for _, name := range []string{"same publisher", "CP witness", "retired witness", "initial CP publisher", "initial retired publisher", "initial witness publisher", "target CP publisher", "target retired publisher", "target witness publisher"} {
		t.Run(name, func(t *testing.T) {
			generate := func() ed25519.PrivateKey {
				_, k, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				return k
			}
			f := newUpgradeFixture(t)
			witness, retired, publisher := generate(), generate(), generate()
			initial, target := publisher, publisher
			switch name {
			case "CP witness":
				witness = f.key
			case "retired witness":
				witness = retired
			case "initial CP publisher":
				initial = f.key
			case "initial retired publisher":
				initial = retired
			case "initial witness publisher":
				initial = witness
			case "target CP publisher":
				target = f.key
			case "target retired publisher":
				target = retired
			case "target witness publisher":
				target = witness
			}
			var trust runtimeTrustDocument
			if err := decode(f.e.RuntimeTrust, &trust); err != nil {
				t.Fatal(err)
			}
			trust.RetiredPublicKeys = []string{base64.RawURLEncoding.EncodeToString(retired.Public().(ed25519.PublicKey))}
			f.e.RuntimeTrust = upgradeJSON(t, trust)
			f.e.Installed.RuntimeTrust.SHA256 = hash(f.e.RuntimeTrust)
			f.e.Installed = sealFixture(f.e.Installed)
			f.b.FromPlanSHA256 = f.e.Installed.Digest
			f, catalog := archiveUpgradeWithKey(t, f, "new", target)
			initialUpgradeFixtureWithKey(t, f, catalog, initial)
			f.check(t, f.sign(t), nil)
			records := upgradeRecords(t, f, upgradeReplayFixture().Attempts[0])
			snapshot := upgradeSnapshot{1, f.a.NodeID, hash(installIntentBytes(f.e.Installed)), f.b.FromReceiptSHA256, hash([]byte(records["receipt.json"]))}
			reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, witness, snapshot)), Proofs: []string{string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now}))}}
			source := fixtureUpgradeSource(witness.Public().(ed25519.PublicKey), witness, f.a.NodeID, &reply)
			source.Initial, source.Releases = f.initial, catalog
			got, err := source.verifyScan(t.Context(), func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
				a, err := verify(records)
				if err != nil {
					return nil, err
				}
				return upgradeConsumption{a.Intent.AuthorizationSHA256: a.AuthorizationID}, nil
			})
			if name == "same publisher" {
				if err != nil || len(got) != 1 {
					t.Fatal("valid publisher continuity refused", err)
				}
			} else if got != nil || !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("accepted overlapping signing roles")
			}
		})
	}
}
