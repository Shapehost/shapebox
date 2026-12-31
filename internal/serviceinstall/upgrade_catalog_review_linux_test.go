package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/release"
	"golang.org/x/sys/unix"
)

// Only the synthetic owner in an opted-in test may name an approved pair.
type fixtureSourceApproval func(manifest string) modernNodeSource

// Build a retained catalog outside DATA, with genuine signed archives and
// the production release basenames. Only the publisher is shared between
// the installation and candidate. Neither witness supplies a release path.
func upgradeReviewCatalog(t *testing.T, f *upgradeFixture, s upgradeCurrentSource, issuer ed25519.PublicKey, legacy, initialWrites bool, approve fixtureSourceApproval) (upgradeCurrentSource, upgradeReleasePin) {
	t.Helper()
	root := t.TempDir()
	archives, keys := filepath.Join(root, "archives"), filepath.Join(root, "keys")
	pub, k, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	der, err := x509.MarshalPKIXPublicKey(pub)
	journalOK(t, err)
	journalOK(t, os.Mkdir(keys, 0700))
	journalOK(t, os.WriteFile(filepath.Join(keys, release.KeyID(pub)+".pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600))
	f.e.Manifest.Archive.Name = "shapebox-" + f.e.Manifest.Version + "-linux-amd64.tar.gz"
	_, catalog := archiveUpgradeWithKey(t, f, "new", k)
	initialUpgradeFixtureWithDeclaration(t, f, catalog, k, upgradeNodeSource(t, f.e.Installed, f.e.NodeID), initialWrites)
	if legacy {
		legacyInitialRelease(t, f, catalog, k)
	}
	read := func(p string) []byte { raw, err := os.ReadFile(p); journalOK(t, err); return raw }
	idx := upgradeReleaseIndex{Version: 1}
	for digest, a := range catalog {
		var m release.Manifest
		journalOK(t, json.Unmarshal(read(a.Manifest), &m))
		base := "shapebox-" + m.Version + "-linux-amd64"
		m.Archive.Name = base + ".tar.gz"
		raw, sig, err := release.Sign(m, k)
		journalOK(t, err)
		id := hash(raw)
		if digest == f.initial.ManifestSHA256 {
			f.initial.ManifestSHA256 = id
		} else if id != f.b.ManifestSHA256 {
			t.Fatal("target digest changed")
		}
		dir := filepath.Join(archives, id)
		journalOK(t, os.MkdirAll(dir, 0700))
		journalOK(t, os.WriteFile(filepath.Join(dir, base+".manifest.json"), raw, 0600))
		journalOK(t, os.WriteFile(filepath.Join(dir, base+".manifest.sig"), sig, 0600))
		journalOK(t, os.WriteFile(filepath.Join(dir, m.Archive.Name), read(a.Archive), 0600))
		idx.Entries = append(idx.Entries, upgradeReleasePin{id, m.Version, m.KeyID})
	}
	slices.SortFunc(idx.Entries, func(a, b upgradeReleasePin) int { return strings.Compare(a.ManifestSHA256, b.ManifestSHA256) })
	raw := upgradeJSON(t, idx)
	path := filepath.Join(root, "catalog.json")
	journalOK(t, os.WriteFile(path, raw, 0600))
	file, err := os.Open(path)
	journalOK(t, err)
	defer file.Close()
	s.Initial = f.initial
	var approved []modernNodeSource
	if approve != nil {
		approved = append(approved, approve(f.initial.ManifestSHA256))
	}
	source, err := s.withReleaseCatalog(t.Context(), file, hash(raw), archives, keys, issuer, approved...)
	journalOK(t, err)
	return source, upgradeReleasePin{f.b.ManifestSHA256, f.e.Manifest.Version, f.e.Manifest.KeyID}
}

type lockedCatalogFixture struct {
	j            *upgradeJournalFixture
	f            *upgradeFixture
	s            upgradeCurrentSource
	pin          upgradeReleasePin
	prior        upgradeIssuerHead
	rows         []string
	w            upgradeIssuerWitness
	raw          []byte
	reads        *int
	inventoryKey ed25519.PrivateKey
	head         *upgradeCurrentReply
}

func newLockedCatalogFixture(t *testing.T, name string) lockedCatalogFixture {
	t.Helper()
	return newConfiguredLockedCatalogFixture(t, name, nil)
}

func newConfiguredLockedCatalogFixture(t *testing.T, name string, configure func(*upgradeFixture)) lockedCatalogFixture {
	t.Helper()
	return buildLockedCatalogFixture(t, name, configure, false, nil)
}

func newLegacyLockedCatalogFixture(t *testing.T) lockedCatalogFixture {
	t.Helper()
	return buildLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
		f.e.Installed.Config.ResourceEnvelope = false
		f.e.Generation.ResourceEnvelope = nil
	}, true, nil)
}

func buildLockedCatalogFixture(t *testing.T, name string, configure func(*upgradeFixture), legacy bool, approve fixtureSourceApproval) lockedCatalogFixture {
	t.Helper()
	return buildDeclaredLockedCatalog(t, name, configure, legacy, false, approve)
}

func buildDeclaredLockedCatalog(t *testing.T, name string, configure func(*upgradeFixture), legacy, initialWrites bool, approve fixtureSourceApproval) lockedCatalogFixture {
	t.Helper()
	j := newUpgradeJournal(t, 0)
	root := j.data.Name()
	journalOK(t, os.Chmod(root, 0700))
	var st unix.Stat_t
	journalOK(t, unix.Fstat(int(j.data.Fd()), &st))
	f := newUpgradeFixture(t)
	if configure != nil {
		configure(f) // Before signing the release archives and issuing the grant.
	}
	p := &f.e.Installed
	p.Config.Installer.DataDir, p.Snapshot.DataDir = root, root
	p.Snapshot.DataDevice, p.Snapshot.DataInode = uint64(st.Dev), st.Ino
	p.NodeConfig.SHA256 = hash(upgradeNodeSource(t, *p, f.a.NodeID))
	p.HelperPreflight.SHA256 = hash(upgradeJSON(t, p.Config.Installer))
	*p = sealFixture(*p)
	if initialWrites {
		// The owner comparison uses a live clock. The initial plan predates
		// the observed running generation and its authorization.
		p.CreatedAt, p.Snapshot.ObservedAt = f.now.Add(-time.Hour), f.now.Add(-time.Hour)
		p.Digest = planHash(*p)
	}
	f.e.Host = p.Snapshot
	f.e.Host.ObservedAt = f.now
	f.b.FromPlanSHA256 = p.Digest
	inventory, inventoryKey, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	issuer, issuerKey, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	reply := upgradeCurrentReply{Proofs: []string{}}
	node := f.a.NodeID
	s, pin := upgradeReviewCatalog(t, f, fixtureUpgradeSource(inventory, inventoryKey, node, &reply), issuer, legacy, initialWrites, approve)
	install := f.b.FromReceiptSHA256
	intent := installIntentBytes(*p)
	journalOK(t, os.WriteFile(root+"/service-install/intent.json", intent, 0600))
	journalOK(t, os.WriteFile(root+"/service-install/complete.json", []byte(f.initial.Completion), 0600))
	snap := upgradeSnapshot{1, node, hash(intent), install, install}
	prior := initialUpgradeIssuerHead(node, install)
	current := upgradeIssuerStatement{node, install, hash(f.e.RuntimeTrust), 0, prior.SHA256}
	responder := upgradeIssuerResponder{prior: current, trust: string(f.e.RuntimeTrust), key: [32]byte(issuer), journal: [32]byte(inventory), publishers: [][32]byte{[32]byte(s.Releases[pin.ManifestSHA256].Key)}}
	var rows []string
	appendGrant := func(raw []byte) {
		current.Count++
		row := upgradeIssuerEntry{current.Count, current.Head, strings.Repeat("c", 32), hash(raw), raw}
		encoded := string(upgradeJSON(t, row))
		rows = append(rows, encoded)
		current.Head = hash([]byte(encoded))
	}
	used := upgradeConsumption{}
	var receiptPath string
	if name != "initial" {
		// The rolled-back attempt still consumes its grant, although the
		// next proposal targets the same release from the same installed plan.
		appendGrant(f.sign(t))
		reply.Proofs = append(reply.Proofs, string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now})))
		rollback := upgradeRetryFixture()[0]
		if name == "retry staged release" {
			rollback = upgradeReplayFixture().Attempts[0]
		}
		records := upgradeRecords(t, f, rollback)
		dir := filepath.Join(root, "service-upgrade", "0001-"+hash([]byte(records["plan.json"])))
		journalOK(t, os.MkdirAll(dir, 0700))
		for file, b := range records {
			journalOK(t, os.WriteFile(filepath.Join(dir, file), []byte(b), 0600))
		}
		receiptPath = filepath.Join(dir, "receipt.json")
		snap.HeadSHA256 = hash([]byte(records["receipt.json"]))
		f.e.HeadReceiptSHA256, f.b.FromReceiptSHA256 = snap.HeadSHA256, snap.HeadSHA256
		used[f.b.AuthorizationSHA256] = f.a.ID
		if name != "omitted consumption" {
			f.e.Consumed = used
		}
		f.a.ID = strings.Repeat("d", 32)
		f.now = f.now.Add(time.Second)
		f.e.Host.ObservedAt = f.now
	}
	reply.Envelope = string(signUpgradeSnapshot(t, inventoryKey, snap))
	raw := f.sign(t)
	if name != "missing issuance" {
		appendGrant(raw)
	}
	reads := 0
	responder.checkpoint = fixtureIssuerCheckpoint(t, current)
	responder.observe = func(context.Context) (upgradeIssuerObservation, error) {
		reads++
		if other, err := lockData(root); err == nil {
			other.Close()
			t.Fatal("missing installer lock")
		}
		switch {
		case name == "archive drift" && reads == 1:
			journalOK(t, os.WriteFile(s.Releases[pin.ManifestSHA256].Archive, []byte("changed"), 0600))
		case name == "rollback receipt drift" && reads == 4:
			// Identical content under a replacement inode must still refuse.
			b, err := os.ReadFile(receiptPath)
			journalOK(t, err)
			journalOK(t, os.WriteFile(receiptPath+".new", b, 0600))
			journalOK(t, os.Rename(receiptPath+".new", receiptPath))
		case name == "late pending" && reads == 4:
			journalOK(t, os.WriteFile(j.pending, nil, 0600))
		}
		return upgradeIssuerObservation{current, rows, used}, nil
	}
	responder.sign = func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(issuerKey, b), nil }
	w := upgradeIssuerWitness{Key: issuer, Fetch: responder.reply}
	return lockedCatalogFixture{j, f, s, pin, prior, rows, w, raw, &reads, inventoryKey, &reply}
}

func TestUpgradeCatalogLockedReview(t *testing.T) {
	for _, name := range []string{"initial", "writer", "writer missing approval", "writer stripped review", "writer stale digest", "writer stale document", "writer expired", "writer changed declaration", "spurious acknowledgement", "after rollback", "installed and retained", "leftover directory", "leftover file", "dangling target", "missing releases", "linked releases", "unsafe releases", "detached opt", "replaced releases", "retry staged release", "changed approval", "changed document pin", "changed release pin", "changed acknowledgement", "missing document", "journal only", "archive drift", "rollback receipt drift", "late pending", "late installed agent drift", "omitted consumption", "missing issuance"} {
		t.Run(name, func(t *testing.T) {
			writer := strings.HasPrefix(name, "writer")
			var fixture lockedCatalogFixture
			if writer {
				fixture = newConfiguredLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
					f.e.Compat.Record.HelperStartWritesState = true
				})
			} else {
				fixture = newLockedCatalogFixture(t, name)
			}
			j, f, s, pin, prior, rows, w, raw := fixture.j, fixture.f, fixture.s, fixture.pin, fixture.prior, fixture.rows, fixture.w, fixture.raw
			root, node := j.data.Name(), f.a.NodeID
			probes := 0
			before, err := scanUpgradeJournal(j.data, nil)
			journalOK(t, err)
			journalOK(t, j.data.Close())
			ack := upgradeAcknowledgements{NoAutomaticRollback: writer}
			next, err := w.projectNext(t.Context(), s, pin, string(raw), string(upgradeJSON(t, f.e)), ack, func() time.Time { return f.now })
			journalOK(t, err)
			f.b.AcknowledgeNoAutomaticRollback = writer
			reviewed := hash([]byte(nextUpgradeFixture(t, f).Plan))
			// Simulate a separate review before any substitution. Recompute
			// the approved digest independently of the embedded value.
			var doc upgradeReviewProjection
			journalOK(t, json.Unmarshal([]byte(next.Review), &doc))
			doc.Digest = ""
			approval := upgradeProjectionApproval{Release: pin, Acknowledgements: ack, DocumentSHA256: hash(upgradeJSON(t, doc))}
			opt := upgradeFixtureOpt(t)
			releases := filepath.Join(opt.Name(), filepath.Base(releaseRoot), "releases")
			target := filepath.Join(releases, f.b.TargetAgentSHA256)
			var agent string
			if name == "installed and retained" {
				fixtureRetainedReleases(t, opt, f)
			} else if name != "missing releases" {
				agent = fixtureInstalledAgent(t, opt, f)
			}
			switch name {
			case "late installed agent drift":
				fetch := w.Fetch
				w.Fetch = func(ctx context.Context, node, install string, challenge [32]byte) (upgradeIssuerHead, []byte, error) {
					head, sig, err := fetch(ctx, node, install, challenge)
					journalOK(t, err)
					if *fixture.reads == 4 {
						if probes != 1 || len(sig) != ed25519.SignatureSize {
							t.Fatal("expected signed response after probe")
						}
						journalOK(t, os.WriteFile(agent, []byte("bad"), 0555))
					}
					return head, sig, err
				}
			case "leftover directory":
				journalOK(t, os.Mkdir(target, 0755))
			case "leftover file":
				journalOK(t, os.WriteFile(target, []byte("partial"), 0600))
			case "dangling target":
				journalOK(t, os.Symlink("missing", target))
			case "missing releases":
				journalOK(t, os.Remove(releases))
			case "linked releases":
				journalOK(t, os.Rename(releases, releases+".real"))
				journalOK(t, os.Symlink(releases+".real", releases))
			case "detached opt":
				journalOK(t, os.Rename(opt.Name(), opt.Name()+".detached"))
				journalOK(t, os.MkdirAll(releases, 0755))
				fixtureInstalledAgent(t, opt, f)
			case "unsafe releases":
				journalOK(t, os.Chmod(releases, 0777))
			case "changed approval":
				reviewed = hash(nil)
			case "changed document pin":
				approval.DocumentSHA256 = reviewed
			case "changed release pin":
				approval.Release.PublisherID = hash(nil)
			case "changed acknowledgement":
				approval.Acknowledgements.Stopped = true
			case "writer expired":
				next.Clock = func() time.Time { return f.a.ExpiresAt }
			case "writer changed declaration":
				f.e.Compat.Record.HelperStartWritesState = false
				next.Observation = string(upgradeJSON(t, f.e))
			case "spurious acknowledgement":
				approval.Acknowledgements.NoAutomaticRollback = true
			case "writer missing approval":
				approval.Acknowledgements.NoAutomaticRollback = false
			case "writer stale digest":
				f.b.AcknowledgeNoAutomaticRollback = false
				reviewed = hash([]byte(nextUpgradeFixture(t, f).Plan))
			case "writer stale document":
				doc.Acknowledgements = []string{}
				approval.DocumentSHA256 = hash(upgradeJSON(t, doc))
			case "missing document", "writer stripped review":
				next.Review = ""
			}
			observe := func(context.Context) (upgradeGenesisObservation, error) {
				probes++
				if name == "replaced releases" {
					journalOK(t, os.Rename(releases, releases+".old"))
					upgradeFixtureReleaseDir(t, releases)
					fixtureInstalledAgent(t, opt, f)
				}
				if *fixture.reads != 2 {
					t.Fatal("probe outside challenges")
				}
				return upgradeGenesisObservation{NodeID: node, RuntimeTrustSHA256: hash(f.e.RuntimeTrust), CertificateExpires: f.e.CertificateExpires, Host: f.e.Host, Helper: hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: f.e.Generation, SHA256: f.e.Generation.SHA256()}}, nil
			}
			if name == "journal only" || name == "writer stripped review" {
				err = w.checkLockedNext(t.Context(), root, opt, s, prior, rows, next, reviewed, observe)
			} else {
				err = w.checkLockedProjectedNext(t.Context(), root, opt, s, prior, rows, next, reviewed, approval, observe)
			}
			wantReads, wantProbes := 4, 1
			switch name {
			case "initial", "writer", "after rollback", "installed and retained":
				journalOK(t, err)
			default:
				if err != ErrRecoveryRequired {
					t.Fatal("accepted inconsistent review", err)
				}
				switch name {
				case "leftover directory", "leftover file", "dangling target":
					wantReads, wantProbes = 0, 0
					if _, err := os.Lstat(target); err != nil {
						t.Fatal("removed unrecorded destination", err)
					}
				case "missing releases", "linked releases", "unsafe releases", "detached opt", "changed approval", "changed document pin", "changed release pin", "changed acknowledgement", "missing document", "journal only", "writer missing approval", "writer stale digest", "writer stale document", "writer stripped review", "writer expired", "writer changed declaration", "spurious acknowledgement":
					wantReads, wantProbes = 0, 0
				case "late installed agent drift":
					got, err := os.ReadFile(agent)
					journalOK(t, err)
					if string(got) != "bad" {
						t.Fatal("expected changed installed bytes to remain untouched")
					}
				case "archive drift":
					wantReads, wantProbes = 2, 0
				case "omitted consumption", "missing issuance", "retry staged release":
					wantReads = 2
				}
			}
			if *fixture.reads != wantReads || probes != wantProbes {
				t.Fatalf("challenge reads %d, probes %d", *fixture.reads, probes)
			}
			data, err := lockData(root)
			journalOK(t, err)
			defer data.Close()
			if name != "late pending" && name != "rollback receipt drift" {
				after, err := scanUpgradeJournal(data, nil)
				journalOK(t, err)
				if !reflect.DeepEqual(before, after) {
					t.Fatal("review changed journal")
				}
			}
		})
	}
}
