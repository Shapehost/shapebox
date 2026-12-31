package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestFreshWriterJournalRoot(t *testing.T) {
	t.Setenv("TMPDIR", rootFixture(t))
	for _, name := range []string{"service-upgrade", terminalStageName, upgradeBackupRootName} {
		t.Run(name, func(t *testing.T) {
			data := newUpgradeJournal(t, 0).data
			journalOK(t, data.Chmod(0700))
			root, err := freshWriterJournalRoot(data)
			journalOK(t, err)
			other, err := os.Open(data.Name())
			journalOK(t, err)
			defer other.Close()
			if _, err := freshWriterJournalRoot(other); err != ErrRecoveryRequired {
				t.Fatal("accepted a different descriptor without the DATA lock")
			}
			if stamp, err := freshWriterJournalRoot(data); err != nil || stamp != root {
				t.Fatal("inspection changed the original root")
			}
			path := filepath.Join(data.Name(), name)
			journalOK(t, os.Symlink("absent", path))
			if _, err := freshWriterJournalRoot(data); err != ErrRecoveryRequired {
				t.Fatal("accepted a dangling link")
			}
			journalOK(t, os.Remove(path))
			journalOK(t, os.Mkdir(path, 0700))
			if _, err := freshWriterJournalRoot(data); err != ErrRecoveryRequired {
				t.Fatal("accepted a preexisting empty directory")
			}
		})
	}
}

// Real signed archives, locked DATA, installed agent and service forms.
// Only the running process is modeled here. The opt-in installed rehearsal
// exercises the independent systemd, helper generation and fleet checks.
func TestWriterJournalInputs(t *testing.T) {
	t.Setenv("TMPDIR", rootFixture(t))
	c, next, a, in := writerCatalog(t, true)
	var plan upgradeJournalPlan
	var proof upgradeHistoricalProof
	if !next.canonicalRecords(&plan, &proof.upgradePlanEvidence) {
		t.Fatal("invalid writer proposal")
	}
	e, p := proof.upgradePlanEvidence, proof.Installed
	const path = configRoot + "/preflight.json"
	raw, err := DeriveTeardownFile(p, path, []byte(c.s.Initial.HelperPreflight))
	journalOK(t, err)
	forms := pinnedUpgradeFormFixture(t, nil, map[string]upgradeBackupFile{
		unitPath(nodeUnitName):   {body: p.NodeUnit, mode: 0644},
		unitPath(helperUnitName): {body: p.HelperUnit, mode: 0644},
		path:                     {body: string(raw), mode: 0600},
	})
	roots := observationRoots{upgradeFixtureOpt(t), forms.units, forms.config}
	fixtureInstalledAgent(t, roots.opt, c.f)
	read := func(ctx context.Context) (writerJournalSnapshot, error) {
		return scanWriterJournalInputs(ctx, c.j.data, roots, in.catalog, a, proof)
	}
	first, err := read(t.Context())
	journalOK(t, err)
	head := plan.Binding.FromReceiptSHA256
	pins, err := c.s.initialPins(t.Context(), upgradeSnapshot{1, e.NodeID, hash(installIntentBytes(p)), head, head})
	journalOK(t, err)
	src := testStageSource()
	src.installation, src.reviewed, src.generation, src.boot = p.Digest, a.journal, e.Generation.SHA256(), e.Host.BootID
	src.capacity, src.process.digest, src.process.executable = p.Config.Runtime.Capacity, a.sourceAgent, first.files.destination.installed[1]
	v := writerIntentTransport{scope: upgradeLaunchScope{intent: writerIntentPermit{approval: a}}, source: src,
		review: writerIntentReview{input: in, pins: pins, proposal: next}}
	for _, name := range []string{"exact", "canceled", "generation", "agent inode", "data inode", "history", "source archive", "target archive", "signature", "compatibility", "manifest", "absent floor", "version", "absent compatibility"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			candidate, files, evidence := v, first.files, e
			candidate.review.input = in.cloneTrust()
			releases := candidate.review.input.catalog.Releases
			switch name {
			case "canceled":
				cancel()
				if _, err := read(ctx); err != ErrRecoveryRequired {
					t.Fatal("scanned after cancellation")
				}
			case "generation":
				candidate.source.generation = hash([]byte("other"))
			case "agent inode":
				candidate.source.process.executable.Ino++
			case "data inode":
				files.root.Ino++
			case "history":
				candidate.review.pins.sourceHelperStartWritesState = false
			case "source archive":
				releases[a.source.ManifestSHA256] = releases[a.operator.Release.ManifestSHA256]
			case "target archive":
				releases[a.operator.Release.ManifestSHA256] = releases[a.source.ManifestSHA256]
			case "compatibility":
				other := *e.Compat
				other.SHA256 = hash([]byte("other compatibility"))
				evidence.Compat = &other
			case "manifest":
				evidence.Manifest.SourceCommit = "bad"
			case "absent floor":
				evidence.SecurityFloor = nil
			case "absent compatibility":
				evidence.Compat = nil
			case "version":
				candidate.scope.intent.approval.operator.Release.Version = "v0.0.0-ci.90"
			case "signature":
				candidate.scope.intent.approval.signature = hash([]byte("different signature"))
			}
			got, err := checkWriterJournalInputs(ctx, candidate, evidence, plan, files)
			if name == "exact" {
				if err != nil || !reflect.DeepEqual(got, pins) {
					t.Fatal("refused exact signed writer inputs")
				}
			} else if err != ErrRecoveryRequired || !reflect.DeepEqual(got, upgradeHistoryPins{}) {
				t.Fatal("returned pins for uncertain inputs")
			}
		})
	}
	after, err := read(t.Context())
	if err != nil || !reflect.DeepEqual(first, after) || *c.reads != 0 {
		t.Fatal("inspection changed the fixture or challenged a witness")
	}
	unit := filepath.Join(roots.units.Name(), helperUnitName)
	journalOK(t, exclusive(unit+".new", []byte(p.HelperUnit), 0644))
	journalOK(t, os.Rename(unit+".new", unit))
	changed, err := read(t.Context())
	if err != nil || reflect.DeepEqual(first.forms, changed.forms) {
		t.Fatal("missed byte-identical unit replacement")
	}
	journalOK(t, os.Mkdir(filepath.Join(c.j.data.Name(), upgradeBackupRootName), 0700))
	if _, err := read(t.Context()); err != ErrRecoveryRequired {
		t.Fatal("accepted a backup root after review")
	}
}
