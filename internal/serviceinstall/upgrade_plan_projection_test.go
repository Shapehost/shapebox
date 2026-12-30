package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shapehost/shapebox/internal/release"
)

func TestUpgradeWriterProjection(t *testing.T) {
	for _, name := range []string{"writer", "missing acknowledgement", "unnecessary acknowledgement", "data floor", "candidate floor", "security floor"} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			f.e.Compat.Record.HelperStartWritesState = name != "unnecessary acknowledgement"
			switch name {
			case "data floor":
				f.e.DataFloor = "v1.3.1"
			case "candidate floor":
				f.e.Compat.Record.NodeRollbackFloor = "v1.3.1"
			case "security floor":
				*f.e.SecurityFloor++
			}
			_, catalog := archiveUpgrade(t, f, "new")
			initialUpgradeFixture(t, f, catalog)
			key := func() ed25519.PublicKey {
				pub, _, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				return pub
			}
			w := upgradeIssuerWitness{Key: key()}
			s := upgradeCurrentSource{Initial: f.initial, NodeID: f.a.NodeID, Releases: catalog, Witness: key()}
			pin := upgradeReleasePin{f.b.ManifestSHA256, f.e.Manifest.Version, f.e.Manifest.KeyID}
			raw := f.sign(t)
			ack := upgradeAcknowledgements{NoAutomaticRollback: name != "missing acknowledgement"}
			got, err := w.projectNext(t.Context(), s, pin, string(raw), string(upgradeJSON(t, f.e)), ack, func() time.Time { return f.now })
			if name != "writer" {
				if err != ErrRecoveryRequired || got.Plan != "" || got.Review != "" || got.Observation != "" || got.Clock != nil {
					t.Fatal("unsafe writer projection", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// Historical state writers have no acknowledgement field. They
			// remain readable and never acquire authority to roll back.
			legacy := nextUpgradeFixture(t, f)
			if strings.Contains(legacy.Plan, "AcknowledgeNoAutomaticRollback") ||
				strings.Replace(got.Plan, `,"AcknowledgeNoAutomaticRollback":true`, "", 1) != legacy.Plan ||
				hash([]byte(got.Plan)) == hash([]byte(legacy.Plan)) {
				t.Fatal("acknowledgement missing from journal pin or changed legacy encoding")
			}
			f.check(t, raw, nil)
			f.b.AcknowledgeNoAutomaticRollback = true
			f.check(t, raw, nil)
			if got.Plan != nextUpgradeFixture(t, f).Plan {
				t.Fatal("unexpected journal plan")
			}
			var doc upgradeReviewProjection
			if !canonicalUpgradeRecord(got.Review, &doc) || len(doc.Acknowledgements) != 1 ||
				doc.Acknowledgements[0] != "no_automatic_rollback" || !doc.Release.Compat.HelperStartWritesState {
				t.Fatal("operator review omits state risk")
			}
			digest := doc.Digest
			doc.Digest = ""
			if digest != hash(upgradeJSON(t, doc)) {
				t.Fatal("unbound operator document")
			}
			doc.Acknowledgements = []string{}
			if digest == hash(upgradeJSON(t, doc)) {
				t.Fatal("unsigned acknowledgement")
			}
			for _, count := range []int{6, 7, 8} {
				if state, err := rollbackDisposition(upgradeHistoricalProof{f.e, f.now}, count); err != nil || state != upgradeRetainStateRisk {
					t.Fatal("review changed rollback eligibility", count, err)
				}
			}
		})
	}
}

func TestUpgradePlanProjection(t *testing.T) {
	for _, name := range []string{"forward", "acknowledged stop", "acknowledged downgrade", "no stop acknowledgement", "extra stop acknowledgement", "no downgrade acknowledgement", "extra downgrade acknowledgement", "substituted grant", "noncanonical grant", "oversized grant", "ambiguous observation", "oversized observation", "missing catalog entry", "wrong publisher", "issuer publisher", "journal publisher", "overlapping keys", "wrong version", "bad archive", "untrusted execution key", "consumed", "consumed ID", "missing history", "interrupted", "security floor", "changed generation", "changed manifest", "changed compatibility", "stale certificate", "observation after start", "rollback", "expired during review", "canceled", "mutated key buffer", "no clock"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f, catalog := archivedUpgradeFixture(t)
			newKey := func() ed25519.PublicKey {
				k, _, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				return k
			}
			s := upgradeCurrentSource{Initial: f.initial, NodeID: f.a.NodeID, Releases: catalog, Witness: newKey()}
			w := upgradeIssuerWitness{Key: newKey()}
			digest := f.b.ManifestSHA256
			archive := s.Releases[digest]
			pin := upgradeReleasePin{digest, f.e.Manifest.Version, release.KeyID(archive.Key)}
			ack := upgradeAcknowledgements{}
			switch name {
			case "acknowledged stop", "no stop acknowledgement":
				f.a.StoppedMachines = 1
				ack.Stopped = name == "acknowledged stop"
			case "acknowledged downgrade", "no downgrade acknowledgement":
				f.e.InstalledRelease = "v1.5.0"
				ack.Downgrade = name == "acknowledged downgrade"
			case "extra stop acknowledgement":
				ack.Stopped = true
			case "extra downgrade acknowledgement":
				ack.Downgrade = true
			case "missing catalog entry":
				delete(catalog, digest)
			case "wrong publisher":
				pin.PublisherID = release.KeyID(newKey())
			case "issuer publisher":
				w.Key = archive.Key
			case "journal publisher":
				s.Witness = archive.Key
			case "overlapping keys":
				s.Witness = w.Key
			case "wrong version":
				pin.Version = "v1.5.0"
			case "bad archive":
				archive.Archive = archive.Manifest
				catalog[digest] = archive
			case "untrusted execution key":
				s.Initial.RuntimeTrust = "{}"
			case "missing history":
				f.e.Consumed = nil
			case "interrupted":
				f.e.Interrupted = true
			case "security floor":
				*f.e.SecurityFloor++
			case "changed generation":
				f.e.Generation.Kernel = "different"
			case "changed manifest":
				f.e.Manifest.Archive.SHA256 = hash(nil)
			case "changed compatibility":
				f.e.Compat.SHA256 = hash(nil)
			case "stale certificate":
				f.e.CertificateExpires = f.now.Add(time.Minute)
			case "observation after start":
				f.e.Host.ObservedAt = f.now.Add(time.Nanosecond)
			}
			raw := string(f.sign(t))
			switch name {
			case "substituted grant":
				raw = strings.Replace(raw, f.a.ID, strings.Repeat("d", 32), 1)
			case "noncanonical grant":
				raw += "\n"
			case "oversized grant":
				raw = strings.Repeat("x", maxJSON+1)
			case "consumed":
				f.e.Consumed[hash([]byte(raw))] = f.a.ID
			case "consumed ID":
				f.e.Consumed[hash(nil)] = f.a.ID
			}
			observation := string(upgradeJSON(t, f.e))
			if name == "ambiguous observation" {
				observation += " "
			}
			if name == "oversized observation" {
				observation = strings.Repeat("x", (128<<10)+1)
			}
			calls := 0
			clock := func() time.Time {
				calls++
				if name == "mutated key buffer" {
					clear(archive.Key)
				}
				if calls == 2 {
					switch name {
					case "rollback":
						return f.now.Add(-time.Nanosecond)
					case "expired during review":
						return f.a.ExpiresAt
					case "canceled":
						cancel()
					case "observation after start":
						return f.now.Add(time.Second)
					}
				}
				return f.now
			}
			if name == "no clock" {
				clock = nil
			}
			got, err := w.projectNext(ctx, s, pin, raw, observation, ack, clock)
			switch name {
			case "forward", "acknowledged stop", "acknowledged downgrade", "mutated key buffer":
				f.b.AcknowledgeDowngrade, f.b.AcknowledgeStopped = ack.Downgrade, ack.Stopped
				want := nextUpgradeFixture(t, f)
				if err != nil || got.Plan != want.Plan || got.Observation != want.Observation || got.Clock == nil || calls != 2 {
					t.Fatal("incorrect projection", err, calls)
				}
				if name == "forward" {
					again, err := w.projectNext(ctx, s, pin, raw, observation, ack, clock)
					if err != nil || got.Plan != again.Plan || got.Observation != again.Observation {
						t.Fatal("unstable projection", err)
					}
				}
			default:
				if err != ErrRecoveryRequired || got.Plan != "" || got.Observation != "" || got.Clock != nil {
					t.Fatal("invalid projection", err)
				}
				if (name == "expired during review" || name == "rollback" || name == "canceled") && calls != 2 {
					t.Fatal("final clock not reached")
				}
			}
		})
	}
}

func TestUpgradePlanProjectionElapsed(t *testing.T) {
	f, catalog := archivedUpgradeFixture(t)
	key := func() ed25519.PublicKey {
		k, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	s := upgradeCurrentSource{Initial: f.initial, NodeID: f.a.NodeID, Releases: catalog, Witness: key()}
	w := upgradeIssuerWitness{Key: key()}
	pin := upgradeReleasePin{f.b.ManifestSHA256, f.e.Manifest.Version, f.e.Manifest.KeyID}
	for _, tc := range []struct {
		name                   string
		grant, margin, elapsed time.Duration
		want                   error
	}{
		{"before expiry", time.Second, time.Minute, time.Second - time.Nanosecond, nil},
		{"at expiry", time.Second, time.Minute, time.Second, ErrRecoveryRequired},
		{"at certificate margin", time.Minute, time.Second, time.Second, nil},
		{"below certificate margin", time.Minute, time.Second, time.Second + time.Nanosecond, ErrRecoveryRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := *f
			fixture.a.ExpiresAt = fixture.a.IssuedAt.Add(tc.grant)
			fixture.e.CertificateExpires = fixture.now.Add(30*time.Minute + tc.margin)
			raw := string(fixture.sign(t))
			observation := string(upgradeJSON(t, fixture.e))
			// Replay uses only the recorded instant, even for an attempt
			// whose live deadline would expire during construction.
			rebuilt, err := w.buildUpgradeProjection(t.Context(), s, pin, raw, observation, upgradeAcknowledgements{}, nil, fixture.now)
			if err != nil || rebuilt.Clock != nil || rebuilt.Plan == "" || rebuilt.Review == "" {
				t.Fatal("historical projection", err)
			}
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				clock := func() time.Time {
					calls++
					if calls == 2 {
						time.Sleep(tc.elapsed)
					}
					return fixture.now
				}
				got, err := w.projectNext(t.Context(), s, pin, raw, observation, upgradeAcknowledgements{}, clock)
				if err != tc.want || calls != 2 {
					t.Fatalf("got %v after %d samples, want %v after two", err, calls, tc.want)
				}
				if err != nil {
					if got.Clock != nil || got.Plan != "" || got.Review != "" || got.Observation != "" {
						t.Fatal("expired projection returned evidence")
					}
					return
				}
				if got.Clock == nil || got.Plan != rebuilt.Plan || got.Review != rebuilt.Review || got.Observation != observation {
					t.Fatal("live projection changed the recorded review")
				}
			})
		})
	}
}

func TestUpgradePlanProjectionNeedsSeparateReview(t *testing.T) {
	f, catalog := archivedUpgradeFixture(t)
	journal, jkey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	issuer, ikey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	node, install := f.a.NodeID, f.b.FromReceiptSHA256
	snap := upgradeSnapshot{1, node, hash(installIntentBytes(f.e.Installed)), install, install}
	reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, jkey, snap)), Proofs: []string{}}
	s := fixtureUpgradeSource(journal, jkey, node, &reply)
	s.Initial, s.Releases = f.initial, catalog
	prior := initialUpgradeIssuerHead(node, install)
	raw := f.sign(t)
	row := upgradeIssuerEntry{1, prior.SHA256, strings.Repeat("c", 32), hash([]byte("request")), raw}
	rows := []string{string(upgradeJSON(t, row))}
	head := upgradeIssuerHead{1, hash([]byte(rows[0]))}
	calls := 0
	w := upgradeIssuerWitness{Key: issuer, Fetch: func(_ context.Context, n, i string, challenge [32]byte) (upgradeIssuerHead, []byte, error) {
		calls++
		stmt := upgradeIssuerStatement{n, i, hash(f.e.RuntimeTrust), 1, head.SHA256}
		msg := append([]byte(upgradeIssuerWitnessDomain), challenge[:]...)
		return head, ed25519.Sign(ikey, append(msg, upgradeJSON(t, stmt)...)), nil
	}}
	pin := upgradeReleasePin{f.b.ManifestSHA256, f.e.Manifest.Version, f.e.Manifest.KeyID}
	// Projection work spans two seconds. A verifier clock between those
	// samples is later than the initial read but has already rolled back.
	projectTime := f.now
	next, err := w.projectNext(t.Context(), s, pin, string(raw), string(upgradeJSON(t, f.e)), upgradeAcknowledgements{}, func() time.Time {
		now := projectTime
		projectTime = f.now.Add(2 * time.Second)
		return now
	})
	if err != nil || calls != 0 {
		t.Fatal("construction challenged issuer", err, calls)
	}
	scan := func(upgradeSnapshot, verifyUpgradeRecords) (upgradeConsumption, error) {
		return upgradeConsumption{}, nil
	}
	if got, err := w.verifyNext(t.Context(), s, scan, prior, rows, next, ""); err == nil || got != (upgradeIssuerHead{}) || calls != 0 {
		t.Fatal("unreviewed proposal")
	}
	// Build the expected bytes independently of the constructor's output.
	reviewed := hash([]byte(nextUpgradeFixture(t, f).Plan))
	if _, err := w.verifyNext(t.Context(), s, scan, prior, rows, next, reviewed); err == nil || calls != 0 {
		t.Fatal("operator document accepted with just a journal pin")
	}
	calls = 0
	verify := func(proposal upgradeProposal, expected string) (upgradeIssuerHead, error) {
		return w.verifyProjectedNext(t.Context(), s, scan, prior, rows, proposal, pin, upgradeAcknowledgements{}, reviewed, expected)
	}
	var doc upgradeReviewProjection
	if decode([]byte(next.Review), &doc) != nil {
		t.Fatal("invalid document")
	}
	document := doc.Digest
	if _, err := verify(next, reviewed); err == nil {
		t.Fatal("journal digest substituted for document")
	}
	altered := next
	altered.Review = strings.Replace(next.Review, "preflight.json", "other.json", 1)
	if altered.Review == next.Review {
		t.Fatal("missing preflight change")
	}
	if _, err := verify(altered, document); err == nil {
		t.Fatal("review did not match regenerated bytes")
	}
	early := next
	early.Clock = func() time.Time { return f.now.Add(-time.Nanosecond) }
	if _, err := verify(early, document); err == nil || calls != 0 {
		t.Fatal("future document reached witness")
	}
	early.Clock = func() time.Time { return projectTime.Add(-time.Nanosecond) }
	if got, err := verify(early, document); err != ErrRecoveryRequired || got != (upgradeIssuerHead{}) || calls != 0 {
		t.Fatal("clock rollback across projection reached witness", got, err, calls)
	}
	next.Clock = func() time.Time { return projectTime }
	if got, err := verify(next, document); err != nil || got != head || calls != 2 {
		t.Fatal("combined review", err, calls)
	}

}
