package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/release"
	"golang.org/x/sys/unix"
)

// The independent operator and owner use a signed catalog, a real locked
// DATA tree and a distinct empty owner slot. Running service observations
// and the witness transports are simulated. No write handler is supplied.
func writerCatalog(t *testing.T, writes bool) (lockedCatalogFixture, upgradeProposal, writerIntentApproval, installedObservationInput) {
	return writerCatalogBoot(t, writes, "")
}

func writerCatalogBoot(t *testing.T, writes bool, boot string) (lockedCatalogFixture, upgradeProposal, writerIntentApproval, installedObservationInput) {
	t.Helper()
	c := buildDeclaredLockedCatalog(t, "initial", func(f *upgradeFixture) {
		f.now = time.Now().UTC().Truncate(time.Second)
		f.a.IssuedAt, f.a.ExpiresAt = f.now, f.now.Add(30*time.Minute)
		f.e.CertificateExpires = f.now.Add(time.Hour)
		f.e.Installed.NodeCA.SHA256 = hash([]byte(admissionFixtureCA))
		f.e.Installed.Config.ResourceEnvelope = false
		f.e.Generation.ResourceEnvelope = nil
		if boot != "" {
			f.e.Installed.Snapshot.BootID, f.e.Generation.BootID = boot, boot
		}
		f.b.GenerationSHA256 = f.e.Generation.SHA256()
		f.a.GenerationSHA256 = f.b.GenerationSHA256
		f.e.Compat.Record.HelperStartWritesState = true
	}, false, writes, nil)
	f, s := c.f, c.s
	ack := upgradeAcknowledgements{NoAutomaticRollback: true}
	next, err := c.w.projectNext(t.Context(), s, c.pin, string(c.raw), string(upgradeJSON(t, f.e)), ack, func() time.Time { return f.now })
	journalOK(t, err)
	archive := s.Releases[c.pin.ManifestSHA256]
	_, _, digests, err := release.VerifyWithDigests(t.Context(), archive.Manifest, archive.Signature, archive.Archive, archive.Key,
		release.Expectation{Version: c.pin.Version, OS: "linux", Arch: "amd64", MinSecurityEpoch: *f.e.SecurityFloor})
	journalOK(t, err)
	var doc upgradeReviewProjection
	journalOK(t, decode([]byte(next.Review), &doc))
	doc.Digest = ""
	f.b.AcknowledgeNoAutomaticRollback = true
	inspected := nextUpgradeFixture(t, f)
	in := installedObservationInput{catalog: s, witness: c.w, prior: c.prior, rows: c.rows, ca: []byte(admissionFixtureCA), enrolled: [32]byte{1}}
	in = in.cloneTrust()
	source := f.initial.ManifestSHA256
	approved := writerIntentApproval{
		intentOnly: true, source: upgradeReleasePin{source, f.initial.Version, release.KeyID(s.Releases[source].Key)},
		sourceAgent: f.e.Installed.Agent.SHA256, targetAgent: f.b.TargetAgentSHA256,
		operator: upgradeProjectionApproval{c.pin, ack, hash(upgradeJSON(t, doc))}, signature: digests.SignatureSHA256,
		journal: hash([]byte(inspected.Plan)), sealed: hash([]byte(next.Review)), observation: hash([]byte(inspected.Observation)),
		trust: in.trustDigest(f.e.Installed.NodeCA.SHA256), prior: c.prior, head: upgradeIssuerHead{len(c.rows), hash([]byte(c.rows[len(c.rows)-1]))},
		forward: f.now.Add(time.Minute),
	}
	if approved.commitment().digest == "" || approved.journal != hash([]byte(next.Plan)) || approved.observation != hash([]byte(next.Observation)) {
		t.Fatal("independent proposal pins differ")
	}
	return c, next, approved, in
}

func TestWriterIntentInspectionHasNoContinuation(t *testing.T) {
	t.Setenv("TMPDIR", rootFixture(t))
	c, next, a, _ := writerCatalog(t, true)
	opt := upgradeFixtureOpt(t)
	fixtureInstalledAgent(t, opt, c.f)
	var facts lockedProposalFacts
	probe := func(context.Context) (upgradeGenesisObservation, error) {
		t.Fatal("inspection probed with ambiguous purpose")
		return upgradeGenesisObservation{}, ErrRecoveryRequired
	}
	run := func(*upgradeJournalSnapshot, upgradePlanEvidence, upgradeHistoryPins, upgradeReplayHistory) error {
		t.Fatal("inspection reached write continuation")
		return ErrRecoveryRequired
	}
	for _, op := range []*upgradeProjectionApproval{nil, &a.operator} {
		var use lockedProposalContinuation
		if op != nil {
			use = run
		}
		err := c.w.reviewLockedProposal(t.Context(), c.j.data, opt, c.s, c.prior, c.rows, next, a.journal, op, probe, use, &facts)
		if err != ErrRecoveryRequired || *c.reads != 0 || !reflect.DeepEqual(facts, lockedProposalFacts{}) {
			t.Fatal("returned inspection facts or reached a witness without an exclusive review")
		}
	}
}

func TestWriterIntentInspection(t *testing.T) {
	t.Setenv("TMPDIR", rootFixture(t))
	for _, name := range []string{
		"exact", "different source declaration", "short owner", "occupied", "busy owner", "busy DATA", "stale commitment", "changed document", "changed trust",
		"unverified history", "history pointer", "changed head", "wrong issuing key", "changed probe", "lost in probe", "refused owner guard", "refused observer",
		"changed close", "close lost", "close agent", "close completion", "close slot", "close lock", "close target", "close manifest", "close signature", "close archive", "close pending",
		"owner approved wrong signature", "occupied slot", "owner key changed", "guard changed observer", "close changed observer",
	} {
		t.Run(name, func(t *testing.T) {
			c, next, a, in := writerCatalog(t, name != "different source declaration")
			f := c.f
			path := c.j.data.Name()
			before, err := scanUpgradeJournal(c.j.data, nil)
			journalOK(t, err)
			journalOK(t, c.j.data.Close())
			opt := upgradeFixtureOpt(t)
			agent := fixtureInstalledAgent(t, opt, f)
			target := filepath.Join(filepath.Dir(filepath.Dir(agent)), a.targetAgent)
			root := ownerAttemptFixture(t, rootFixture(t))
			pin, err := pinUpgradeOwner(root)
			journalOK(t, err)
			lost := make(chan struct{})
			end := a.forward.Add(upgradeCleanupGrace)
			if name == "short owner" {
				end = end.Add(-time.Nanosecond)
			}
			owner, stop := context.WithDeadline(t.Context(), end)
			defer stop()
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
			defer cancel()
			pub, key, err := ed25519.GenerateKey(nil)
			journalOK(t, err)
			defer clear(key)
			if name == "owner approved wrong signature" {
				a.signature = hash([]byte("another signed release"))
			}
			expected := a.commitment()
			if expected.digest == "" {
				t.Fatal("owner commitment is empty")
			}
			r := writerIntentInspection{root: root, pin: pin, lost: lost, approved: a, expected: expected, input: in}
			order := ""
			ownerChecks, observerChecks := 0, 0
			slot := filepath.Join(root.Name(), upgradeOwnerAttemptName)
			lock := filepath.Join(root.Name(), upgradeOwnerLockName)
			originalSlot := ""
			if name == "occupied slot" {
				originalSlot = "prior attempt"
				journalOK(t, os.WriteFile(slot, []byte(originalSlot), 0600))
			}
			locked := func() {
				t.Helper()
				test, err := os.Open(lock)
				journalOK(t, err)
				defer test.Close()
				if unix.Flock(int(test.Fd()), unix.LOCK_EX|unix.LOCK_NB) != unix.EWOULDBLOCK {
					t.Fatal("owner lock not held")
				}
				if other, err := lockData(path); err == nil {
					other.Close()
					t.Fatal("DATA lock not held")
				}
				if pin.occupied.Load() {
					t.Fatal("read-only comparison claimed the launch latch")
				}
			}
			r.check = func(step context.Context) error {
				ownerChecks++
				locked()
				if name == "guard changed observer" {
					r.input.ca[0]++
				}
				if name == "refused owner guard" {
					return ErrRecoveryRequired
				}
				return step.Err()
			}
			r.input.protected = func(step context.Context) error {
				observerChecks++
				if name == "refused observer" {
					return ErrRecoveryRequired
				}
				return step.Err()
			}
			replace := func(path string) {
				b, err := os.ReadFile(path)
				journalOK(t, err)
				st, err := os.Stat(path)
				journalOK(t, err)
				journalOK(t, os.WriteFile(path+".same", b, st.Mode().Perm()))
				journalOK(t, os.Rename(path+".same", path))
			}
			r.witness = writerIntentWitness{key: pub, fetch: func(step context.Context, q writerIntentChallenge) (writerIntentCommitment, []byte, error) {
				locked()
				reply := expected
				if q.previous == ([32]byte{}) {
					order += "O"
				} else {
					order += "C"
					archive := c.s.Releases[c.pin.ManifestSHA256]
					switch name {
					case "changed close":
						reply.digest = hash([]byte("superseded"))
					case "owner key changed":
						pub[0]++
					case "close changed observer":
						r.input.rows[0] += " "
					case "close lost":
						close(lost)
					case "close agent":
						replace(agent)
					case "close completion":
						replace(filepath.Join(path, "service-install", "complete.json"))
					case "close slot":
						replace(slot)
					case "close lock":
						replace(lock)
					case "close target":
						journalOK(t, os.Mkdir(target, 0700))
					case "close manifest":
						replace(c.s.Releases[a.source.ManifestSHA256].Manifest)
					case "close signature":
						replace(archive.Signature)
					case "close archive":
						replace(archive.Archive)
					case "close pending":
						journalOK(t, os.WriteFile(c.j.pending, nil, 0600))
					}
				}
				return reply, ed25519.Sign(key, q.message(reply)), step.Err()
			}}
			w, s := c.w, c.s
			w.Fetch = func(step context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
				locked()
				order += "I"
				head, sig, err := c.w.Fetch(step, node, install, nonce)
				if name == "changed head" && *c.reads == 4 {
					head.Count++
				}
				return head, sig, err
			}
			s.Fetch = func(step context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
				locked()
				order += "J"
				return c.s.Fetch(step, node, nonce)
			}
			probe := func(step context.Context) (upgradeGenesisObservation, error) {
				locked()
				order += "P"
				o := upgradeGenesisObservation{NodeID: s.NodeID, RuntimeTrustSHA256: hash(f.e.RuntimeTrust), CertificateExpires: f.e.CertificateExpires, Host: f.e.Host,
					Helper: hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: f.e.Generation, SHA256: f.e.Generation.SHA256()}}
				o.Host.ObservedAt = time.Now().UTC()
				if name == "changed probe" {
					o.Host.DataInode++
				}
				if name == "lost in probe" {
					close(lost)
				}
				return o, step.Err()
			}
			switch name {
			case "occupied":
				pin.occupied.Store(true)
			case "busy owner":
				held, err := os.Open(lock)
				journalOK(t, err)
				journalOK(t, unix.Flock(int(held.Fd()), unix.LOCK_EX|unix.LOCK_NB))
				defer held.Close()
			case "busy DATA":
				held, err := lockData(path)
				journalOK(t, err)
				defer held.Close()
			case "stale commitment":
				r.expected.digest = hash([]byte("stale"))
			case "changed document":
				next.Review += " "
			case "changed trust":
				r.input.enrolled[0]++
			case "unverified history":
				c.rows[0] += " "
			case "history pointer":
				next.history = new(upgradeHistoryPins)
			case "wrong issuing key":
				w.Key = pub
			}
			err = r.compare(ctx, owner, path, opt, w, s, c.prior, c.rows, next, a.forward, probe)
			if name == "exact" {
				if err != nil || order != "OIJPJIC" || *c.reads != 4 || ownerChecks < 6 || observerChecks != ownerChecks {
					t.Fatalf("err=%v order=%q issuer=%d guards=%d/%d", err, order, *c.reads, ownerChecks, observerChecks)
				}
			} else if err != ErrRecoveryRequired {
				t.Fatalf("admitted %s: %v", name, err)
			}
			switch name {
			case "short owner", "occupied", "busy owner", "busy DATA", "stale commitment", "changed document", "changed trust", "unverified history", "history pointer", "wrong issuing key", "refused owner guard", "refused observer",
				"occupied slot", "guard changed observer":
				if order != "" {
					t.Fatalf("reached challenges %q", order)
				}
			case "changed head":
				if order != "OIJPJI" {
					t.Fatalf("unexpected challenge sequence %q", order)
				}
			case "changed probe", "lost in probe":
				if order != "OIJP" {
					t.Fatalf("unexpected probe order %q", order)
				}
			default:
				if order != "OIJPJIC" {
					t.Fatalf("unexpected challenge sequence %q", order)
				}
			}
			if name != "occupied" && pin.occupied.Load() {
				t.Fatal("launch latch set")
			}
			if name != "busy owner" {
				held, err := os.Open(lock)
				journalOK(t, err)
				defer held.Close()
				journalOK(t, unix.Flock(int(held.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			}
			if b, err := os.ReadFile(slot); err != nil || string(b) != originalSlot {
				t.Fatal("attempt slot changed")
			}
			if _, err := os.Lstat(target); (name == "close target" && err != nil) || (name != "close target" && !os.IsNotExist(err)) {
				t.Fatal("unexpected target state")
			}
			if name == "busy DATA" {
				return
			}
			data, err := lockData(path)
			journalOK(t, err)
			defer data.Close()
			journalOK(t, requireNoUpgradeJournal(data))
			if name != "close pending" && name != "close completion" {
				after, err := scanUpgradeJournal(data, nil)
				journalOK(t, err)
				if !reflect.DeepEqual(before, after) {
					t.Fatal("journal changed")
				}
			}
		})
	}
}
