package serviceinstall

import (
	"crypto/ed25519"
	"encoding/json"
	"maps"
	"slices"
	"testing"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

func upgradeNodeSource(t *testing.T, p Plan, node string) []byte {
	return upgradeJSON(t, nodeclient.Config{ServerURL: "https://cp.example", ServerCAFile: p.ServerCA.Path, NodeCAFile: p.NodeCA.Path,
		StateDirectory: p.Config.Installer.DataDir + "/service-agent", ExpectedNodeID: node, TicketFile: "/etc/shapebox-input/ticket",
		HelperSocket: "/run/shapebox-helper/helper.sock", AutoQualification: p.AutomaticQualification})
}

func initialUpgradeFixture(t *testing.T, f *upgradeFixture, catalog map[string]upgradeReleaseArchive) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	initialUpgradeFixtureWithKey(t, f, catalog, key)
}

func initialUpgradeFixtureWithKey(t *testing.T, f *upgradeFixture, catalog map[string]upgradeReleaseArchive, key ed25519.PrivateKey) {
	t.Helper()
	initialUpgradeFixtureWithNode(t, f, catalog, key, upgradeNodeSource(t, f.e.Installed, f.e.NodeID))
}

func initialUpgradeFixtureWithNode(t *testing.T, f *upgradeFixture, catalog map[string]upgradeReleaseArchive, key ed25519.PrivateKey, nodeSource []byte) {
	t.Helper()
	initialUpgradeFixtureWithDeclaration(t, f, catalog, key, nodeSource, false)
}

func initialUpgradeFixtureWithDeclaration(t *testing.T, f *upgradeFixture, catalog map[string]upgradeReleaseArchive, key ed25519.PrivateKey, nodeSource []byte, writes bool) {
	t.Helper()
	old := newUpgradeFixture(t)
	old.e.Manifest.Version = "v1.3.0"
	old.e.Compat.Record.Release = "v1.3.0"
	old.e.Compat.Record.NodeRollbackFloor = "v1.2.0"
	old.e.Compat.Record.HelperStartWritesState = writes
	*old.e.Compat.Record.SecurityEpoch = 1
	old.b.TargetAgentSHA256 = f.e.Installed.Agent.SHA256
	_, archives := archiveUpgradeWithKey(t, old, "old", key)
	maps.Copy(catalog, archives)
	p := f.e.Installed
	preflight := upgradeJSON(t, p.Config.Installer)
	done := completion{Version: 1, PlanDigest: p.Digest, ResumeRetirementPolicy: p.Config.ResumeRetirementPolicy,
		State:       record{Path: p.Config.Installer.DataDir + "/service-agent", Mode: 0700, UID: UID, GID: GID, Device: 1, Inode: 1},
		MountTarget: record{Path: "/var/lib/shapebox-node", Mode: 0700, Device: 1, Inode: 2}}
	for i, path := range slices.Sorted(maps.Keys(expectedInstalledFiles(p))) {
		r := record{Path: path, Mode: 0600, SHA256: hash([]byte(path)), Device: 1, Inode: uint64(i + 3)}
		if raw, ok := InstalledFileBytes(p, path); ok {
			r.SHA256 = hash(raw)
		}
		switch path {
		case releaseRoot + "/releases/" + p.Agent.SHA256 + "/node-agent":
			r.SHA256, r.Mode = p.Agent.SHA256, 0555
		case configRoot + "/node.json", configRoot + "/preflight.json":
			source := nodeSource
			if path == configRoot+"/preflight.json" {
				source = preflight
			}
			installed, err := DeriveTeardownFile(p, path, source)
			if err != nil {
				t.Fatal(err)
			}
			r.SHA256 = hash(installed)
		case configRoot + "/runtime-trust.json":
			r.SHA256 = p.RuntimeTrust.SHA256
		case configRoot + "/server-ca.pem":
			r.SHA256 = p.ServerCA.SHA256
		case configRoot + "/node-ca.pem":
			r.SHA256 = p.NodeCA.SHA256
		case configRoot + "/smoke-profile.json":
			r.SHA256 = p.SmokeProfile.SHA256
		case configRoot + "/ticket":
			r.SHA256 = ""
		case unitPath(nodeUnitName), unitPath(helperUnitName):
			r.Mode = 0644
		}
		done.Files = append(done.Files, r)
	}
	plan, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	f.initial = upgradeInitialInstall{NodeConfig: string(nodeSource), HelperPreflight: string(preflight), Plan: string(plan) + "\n", Completion: string(upgradeJSON(t, done)), RuntimeTrust: string(f.e.RuntimeTrust), Version: old.e.Manifest.Version, ManifestSHA256: old.b.ManifestSHA256}
	f.b.FromReceiptSHA256 = hash([]byte(f.initial.Completion))
	f.e.HeadReceiptSHA256 = f.b.FromReceiptSHA256
}

func TestUpgradePreflightSourceDeclaration(t *testing.T) {
	_, publisher, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, writes := range []bool{false, true} {
		// Sign opposite declarations so the target cannot stand in for the
		// installed source before completion, even after staging.
		f := newUpgradeFixture(t)
		f.e.Compat.Record.HelperStartWritesState = !writes
		_, catalog := archiveUpgradeWithKey(t, f, "new", publisher)
		initialUpgradeFixtureWithDeclaration(t, f, catalog, publisher, upgradeNodeSource(t, f.e.Installed, f.e.NodeID), writes)
		snapshot := upgradeSnapshot{1, f.a.NodeID, hash(installIntentBytes(f.e.Installed)), f.b.FromReceiptSHA256, f.b.FromReceiptSHA256}
		reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, snapshot)), Proofs: []string{}}
		s := fixtureUpgradeSource(pub, key, f.a.NodeID, &reply)
		s.Initial, s.Releases = f.initial, catalog
		pins, err := s.initialPins(t.Context(), snapshot)
		if err != nil || pins.sourceWithoutCompat || pins.sourceHelperStartWritesState != writes {
			t.Fatalf("lost initial declaration %v, err=%v", writes, err)
		}
		if writes {
			next := nextUpgradeFixture(t, f)
			var preflight upgradeHistoryPins
			next.history = &preflight
			empty := func(upgradeSnapshot, verifyUpgradeRecords) (upgradeConsumption, error) {
				return upgradeConsumption{}, nil
			}
			if _, err := s.verifyHistory(t.Context(), empty, &next); err != nil || !preflight.sourceHelperStartWritesState || preflight.sourceWithoutCompat {
				t.Fatal("preflight lost the signed source declaration", err)
			}
		}

		proof := upgradeHistoricalProof{f.e, f.now}
		reply.Proofs = []string{string(upgradeJSON(t, proof))}
		for _, attempt := range upgradeReplayFixture().Attempts {
			records := upgradeRecords(t, f, attempt)
			snapshot.HeadSHA256 = hash([]byte(records["receipt.json"]))
			reply.Envelope = string(signUpgradeSnapshot(t, key, snapshot))
			h, err := s.verifySnapshotHistory(t.Context(), reply, func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
				a, err := verify(records)
				return upgradeConsumption{a.Intent.AuthorizationSHA256: a.AuthorizationID}, err
			})
			want := writes
			if attempt.Outcome == "completed" {
				want = !writes
				// A compact completion after a verified restart fails the
				// outer history check after the tentative advance.
				pins.restoredGeneration = f.e.Generation.SHA256()
				trial := pins
				if !trial.advance(proof, attempt, f.initial, f.b.ManifestSHA256) || trial.sourceHelperStartWritesState != want {
					t.Fatal("expected a valid tentative completion")
				}
				if pins.advanceHistory(proof, attempt, f.initial, f.b.ManifestSHA256, legacyNodeSource{}, nil, "") || pins.sourceHelperStartWritesState != writes {
					t.Fatal("rejected completion changed the source declaration")
				}
			}
			if err != nil || h.pins.sourceWithoutCompat || h.pins.sourceHelperStartWritesState != want {
				t.Fatalf("after %s wanted source declaration %v, err=%v", attempt.Outcome, want, err)
			}
		}
	}
}

// A freshly signed empty history must still have independent provenance.
func TestUpgradePlanInitialInstall(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"valid", "compact", "compact reformatted", "unmanaged publication", "preview missing lifecycle", "preview missing runtime", "unused reserve", "valid preview",
		"wrong preflight source", "wrong node source", "wrong installed node", "wrong installed preflight", "no plan", "noncanonical plan", "wrong intent", "wrong receipt", "wrong node", "wrong trust", "missing archive", "wrong key", "wrong manifest", "wrong version", "signed different agent", "wrong size", "ticket digest", "wrong helper", "wrong smoke", "noncanonical completion", "mixed boots", "conflicting UUID", "partial device stamps", "valid stamps", "missing device", "missing inode", "file alias", "directory alias", "invalid stamp", "directory hash"} {
		t.Run(name, func(t *testing.T) {
			f, catalog := archivedUpgradeFixture(t)
			i := f.initial
			node := f.a.NodeID
			intent := hash(installIntentBytes(f.e.Installed))
			switch name {
			case "compact", "compact reformatted":
				f.e.Installed = sizedPlanFixture(t, f.e.Installed, true, 16385)
				initialUpgradeFixture(t, f, catalog)
				i = f.initial
				i.Plan = string(encodedPlanFixture(t, f.e.Installed, false))
				intent = hash(installIntentBytes(f.e.Installed))
				if name == "compact reformatted" {
					i.Plan += " "
				}
				if _, ok := upgradedPlan(f.e.Installed, f.e.Manifest); !ok {
					t.Fatal("compact target refused")
				}
			case "unmanaged publication", "preview missing lifecycle", "preview missing runtime", "unused reserve", "valid preview":
				// Re-pin the source, regenerate the installed bytes and freshly
				// sign the inventory. Only the installer relationship is wrong.
				var nc nodeclient.Config
				if err := decode([]byte(i.NodeConfig), &nc); err != nil {
					t.Fatal(err)
				}
				p := f.e.Installed
				switch name {
				case "unmanaged publication":
					nc.PublicationReconciliation, nc.LifecycleReconciliation = true, true
					nc.PublicationBackendFile = "/etc/source/backend.json"
				case "unused reserve":
					nc.AutoQualification, p.AutomaticQualification = false, false
				default:
					nc.PreviewRelay = true
					nc.LifecycleReconciliation = name != "preview missing lifecycle"
					nc.RuntimeReconciliation = name != "preview missing runtime"
				}
				raw := upgradeJSON(t, nc)
				p.NodeConfig.SHA256 = hash(raw)
				f.e.Installed = SealPlan(p)
				if err := ValidatePlan(f.e.Installed); err != nil {
					t.Fatal(err)
				}
				_, publisher, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				initialUpgradeFixtureWithNode(t, f, catalog, publisher, raw)
				i = f.initial
				intent = hash(installIntentBytes(f.e.Installed))
			case "wrong preflight source":
				i.HelperPreflight += " "
			case "wrong node source":
				i.NodeConfig += " "
			case "no plan":
				i.Plan = ""
			case "noncanonical plan":
				i.Plan += "\n"
			case "wrong intent":
				intent = hash(nil)
			case "wrong node":
				node = f.a.ID
			case "wrong trust":
				i.RuntimeTrust += " "
			case "missing archive":
				delete(catalog, i.ManifestSHA256)
			case "wrong key":
				a := catalog[i.ManifestSHA256]
				a.Key = pub
				catalog[i.ManifestSHA256] = a
			case "wrong manifest":
				catalog[hash(nil)] = catalog[i.ManifestSHA256]
				i.ManifestSHA256 = hash(nil)
			case "wrong version":
				i.Version = "v1.3.1"
			case "signed different agent":
				i.Version = f.e.Manifest.Version
				i.ManifestSHA256 = f.b.ManifestSHA256
			case "wrong size":
				f.e.Installed.Snapshot.Artifacts[0].SizeBytes++
				f.e.Installed = sealFixture(f.e.Installed)
				initialUpgradeFixture(t, f, catalog)
				i = f.initial
				intent = hash(installIntentBytes(f.e.Installed))
			case "noncanonical completion":
				i.Completion += "\n"
			case "mixed boots", "conflicting UUID", "partial device stamps", "valid stamps", "missing device", "missing inode", "file alias", "directory alias", "invalid stamp", "directory hash":
				var done completion
				if err := decode([]byte(i.Completion), &done); err != nil {
					t.Fatal(err)
				}
				switch name {
				case "mixed boots", "conflicting UUID", "partial device stamps", "valid stamps":
					done.State.Device, done.MountTarget.Device = 2, 3
					done.State.BootID, done.State.FilesystemUUID = hiBootA, hiUUIDA
					done.MountTarget.BootID, done.MountTarget.FilesystemUUID = hiBootA, hiUUIDB
					switch name {
					case "mixed boots":
						done.MountTarget.BootID = hiBootB
					case "conflicting UUID":
						done.MountTarget.Device = done.State.Device
					case "partial device stamps":
						done.MountTarget.Device = done.Files[0].Device
					}
				case "missing device":
					done.Files[0].Device = 0
				case "missing inode":
					done.State.Inode = 0
				case "file alias":
					done.Files[1].Inode = done.Files[0].Inode
				case "directory alias":
					done.MountTarget.Inode = done.State.Inode
				case "invalid stamp":
					done.Files[0].BootID = hiBootA
				case "directory hash":
					done.MountTarget.SHA256 = hash(nil)
				}
				i.Completion = string(upgradeJSON(t, done))
			case "ticket digest", "wrong helper", "wrong smoke", "wrong installed node", "wrong installed preflight":
				var done completion
				if err := decode([]byte(i.Completion), &done); err != nil {
					t.Fatal(err)
				}
				path := map[string]string{"wrong installed node": "node.json", "wrong installed preflight": "preflight.json", "ticket digest": "ticket", "wrong helper": "helper.json", "wrong smoke": "smoke-profile.json"}[name]
				for n, r := range done.Files {
					if r.Path == configRoot+"/"+path {
						done.Files[n].SHA256 = hash(nil)
					}
				}
				i.Completion = string(upgradeJSON(t, done))
			}
			receipt := hash([]byte(i.Completion))
			if name == "wrong receipt" {
				receipt = hash(nil)
			}
			snapshot := upgradeSnapshot{1, node, intent, receipt, receipt}
			reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, snapshot)), Proofs: []string{}}
			source := fixtureUpgradeSource(pub, key, node, &reply)
			source.Initial = i
			source.Releases = catalog
			called := false
			got, err := source.verifyScan(t.Context(), func(_ upgradeSnapshot, _ verifyUpgradeRecords) (upgradeConsumption, error) {
				called = true
				return upgradeConsumption{}, nil
			})
			if name == "valid" || name == "compact" || name == "valid stamps" || name == "valid preview" {
				if !called || err != nil || got == nil || len(got) != 0 {
					t.Fatal("valid install refused", err)
				}
			} else if called || got != nil || err != ErrRecoveryRequired {
				t.Fatal("unverified installation reached scanner")
			}
		})
	}
}

func TestUpgradePlanFirstObservation(t *testing.T) {
	for _, name := range []string{"plan", "release", "epoch", "floor"} {
		t.Run(name, func(t *testing.T) {
			f, catalog := archivedUpgradeFixture(t)
			intent := hash(installIntentBytes(f.e.Installed))
			switch name {
			case "plan":
				f.e.Installed.ServerCA.SHA256 = hash(nil)
				f.e.Installed = sealFixture(f.e.Installed)
				f.b.FromPlanSHA256 = f.e.Installed.Digest
			case "release":
				f.e.InstalledRelease = "v1.3.1"
			case "epoch":
				*f.e.SecurityFloor = 0
			case "floor":
				f.e.DataFloor = "v1.1.0"
			}
			// The new grant and witnessed proof are internally consistent.
			f.check(t, f.sign(t), nil)
			records := upgradeRecords(t, f, upgradeReplayFixture().Attempts[1])
			pub, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			snapshot := upgradeSnapshot{1, f.a.NodeID, intent, f.b.FromReceiptSHA256, hash([]byte(records["receipt.json"]))}
			reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, snapshot)), Proofs: []string{string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now}))}}
			source := fixtureUpgradeSource(pub, key, f.a.NodeID, &reply)
			source.Initial = f.initial
			source.Releases = catalog
			called := false
			got, err := source.verifyScan(t.Context(), func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
				called = true
				a, err := verify(records)
				return upgradeConsumption{a.Intent.AuthorizationSHA256: a.AuthorizationID}, err
			})
			if !called || got != nil || err != ErrRecoveryRequired {
				t.Fatal("inconsistent first observation accepted or not inspected")
			}
		})
	}
}
