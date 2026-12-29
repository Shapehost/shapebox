package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/pem"
	"os"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func TestUpgradeGenesisEnrollment(t *testing.T) {
	const node = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	pins, saved := stoppedFixture(t, node)
	leaf, _ := pem.Decode(saved.Certificate)
	if expiry, err := genesisCertificateExpiry(node, pins.certificate, pins.nodeCA, leaf.Bytes); err != nil || !expiry.Equal(pins.expires) {
		t.Fatal("active enrollment refused")
	}
	ca, key, err := nodepki.CreateCA(time.Now())
	journalOK(t, err)
	clear(key)
	trust, err := nodepki.ParseNodeTrust(ca)
	journalOK(t, err)
	previous, err := nodepki.ParseNodeTrust(pins.nodeCA)
	journalOK(t, err)
	previous.Members[0].Role = nodepki.NodeTrustRecoveryOnly
	trust.Members = append(trust.Members, previous.Members[0])
	retired := trust.Encode()
	_, err = nodepki.ParseNodeTrust(retired)
	journalOK(t, err)
	for _, input := range []struct {
		node    string
		ca, der []byte
	}{
		{"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", pins.nodeCA, leaf.Bytes},
		{node, ca, leaf.Bytes},
		{node, retired, leaf.Bytes},
		{node, pins.nodeCA, nil},
	} {
		if expiry, err := genesisCertificateExpiry(input.node, pins.certificate, input.ca, input.der); err != ErrRecoveryRequired || !expiry.IsZero() {
			t.Fatal("accepted incorrect node, issuer, role or leaf")
		}
	}
}

func TestUpgradeGenesisInstalled(t *testing.T) {
	t.Setenv("TMPDIR", rootFixture(t))
	j := newUpgradeJournal(t, 0)
	path := j.data.Name()
	journalOK(t, os.Chmod(path, 0700))
	var root, agent unix.Stat_t
	journalOK(t, unix.Fstat(int(j.data.Fd()), &root))
	journalOK(t, unix.Stat(path+"/service-agent", &agent))
	journalOK(t, j.data.Close())
	data, err := os.Open(path)
	journalOK(t, err)
	defer data.Close()
	state, err := os.Open(path + "/service-agent")
	journalOK(t, err)
	defer state.Close()

	f := newUpgradeFixture(t)
	node := f.a.NodeID
	enrollment, saved := stoppedFixture(t, node)
	leaf, _ := pem.Decode(saved.Certificate)
	save := func(t *testing.T, id stoppedUpgradeIdentity) {
		t.Helper()
		raw := upgradeJSON(t, id)
		defer clear(raw)
		dest := state.Name() + "/" + upgradeIdentityName
		journalOK(t, exclusive(dest+".new", raw, 0600))
		journalOK(t, os.Chown(dest+".new", int(UID), int(GID)))
		journalOK(t, os.Rename(dest+".new", dest))
	}
	p := f.e.Installed
	p.Config.Installer.DataDir, p.Snapshot.DataDir = path, path
	p.Snapshot.DataDevice, p.Snapshot.DataInode = uint64(root.Dev), root.Ino
	p.NodeCA.SHA256, p.ServerCA.SHA256 = enrollment.nodeCAHash, enrollment.serverCAHash
	p.NodeConfig.SHA256 = hash(upgradeNodeSource(t, p, node))
	p.HelperPreflight.SHA256 = hash(upgradeJSON(t, p.Config.Installer))
	p = sealFixture(p)
	p.CreatedAt = time.Now().Add(-time.Hour).UTC()
	p.Snapshot.ObservedAt = p.CreatedAt
	p.Digest = planHash(p)
	f.e.Installed = p
	catalog := make(map[string]upgradeReleaseArchive)
	initialUpgradeFixture(t, f, catalog)
	plan, err := PlanFileBytes(p)
	journalOK(t, err)
	f.initial.Plan = string(plan)
	var done completion
	journalOK(t, decode([]byte(f.initial.Completion), &done))
	done.State.Device, done.State.Inode = uint64(agent.Dev), agent.Ino
	f.initial.Completion = string(upgradeJSON(t, done))
	intent := installIntentBytes(p)
	journalOK(t, os.WriteFile(path+"/service-install/intent.json", intent, 0600))
	journalOK(t, os.WriteFile(path+"/service-install/complete.json", []byte(f.initial.Completion), 0600))
	install := hash([]byte(f.initial.Completion))
	head := initialUpgradeIssuerHead(node, install)
	key := base64.RawURLEncoding.EncodeToString(f.key.Public().(ed25519.PublicKey))
	inventory, signing, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	defer clear(signing)
	issuer, issuerKey, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	defer clear(issuerKey)
	snapshot := upgradeSnapshot{1, node, hash(intent), install, install}
	reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, signing, snapshot)), Proofs: []string{}}
	source := fixtureUpgradeSource(inventory, signing, node, &reply)
	source.Initial, source.Releases = f.initial, catalog

	for _, name := range []string{
		"stable", "owner lost", "caller lost", "missing rows", "later grant", "prior drift", "wrong key",
		"unbounded owner", "unbounded caller", "missing guard", "wrong CA", "wrong certificate", "busy", "frozen",
		"owner failure", "during probe", "late identity", "late receipt", "heartbeat", "pending", "wrong trust", "revoked",
	} {
		t.Run(name, func(t *testing.T) {
			save(t, saved)
			parent, cancel := context.WithTimeout(t.Context(), 25*time.Second)
			defer cancel()
			observer, lost := context.WithTimeout(t.Context(), 15*time.Second)
			defer lost()
			pin := upgradeGenesisPin{node, install, key, head}
			reads, guards, samples := 0, 0, 0
			w := upgradeIssuerWitness{Key: issuer, Fetch: func(_ context.Context, n, i string, challenge [32]byte) (upgradeIssuerHead, []byte, error) {
				reads++
				switch {
				case reads == 1 && name == "heartbeat":
					// Before the stamped scan, a newer sequence is valid.
					id := saved
					id.Sequence++
					save(t, id)
				case reads == 2 && name == "late identity":
					// Preserve the directory stamp to isolate the final
					// identity stamp check from the journal comparison.
					id := saved
					id.Server = "https://changed.example"
					raw := upgradeJSON(t, id)
					defer clear(raw)
					journalOK(t, os.WriteFile(state.Name()+"/"+upgradeIdentityName, raw, 0600))
				}
				stmt := upgradeIssuerStatement{n, i, hash(f.e.RuntimeTrust), 0, head.SHA256}
				msg := append([]byte(upgradeIssuerWitnessDomain), challenge[:]...)
				return head, ed25519.Sign(issuerKey, append(msg, upgradeJSON(t, stmt)...)), nil
			}}
			in := installedObservationInput{state: restoredObserverState{data, state}, witness: w, catalog: source, prior: head,
				rows: []string{}, enrolled: enrollment.certificate, ca: enrollment.nodeCA}
			in = in.cloneTrust()
			in.protected = func(context.Context) error {
				guards++
				if reads == 2 {
					switch name {
					case "owner failure":
						return ErrRecoveryRequired
					case "late receipt":
						file := path + "/service-install/complete.json"
						journalOK(t, exclusive(file+".new", []byte(f.initial.Completion), 0600))
						journalOK(t, os.Rename(file+".new", file))
					}
				}
				return nil
			}
			held := func() {
				t.Helper()
				if other, err := lockData(path); err == nil {
					other.Close()
					t.Fatal("DATA released early")
				}
			}
			sample := func(ctx context.Context, installed Plan) (upgradeGenesisObservation, error) {
				samples++
				if reads != 1 || installed.Digest != p.Digest {
					t.Fatal("unwitnessed service observation")
				}
				held()
				trust := hash(f.e.RuntimeTrust)
				switch name {
				case "during probe":
					lost()
					select {
					case <-ctx.Done():
					case <-time.After(2 * time.Second):
						t.Fatal("owner cancellation never reached probe")
					}
				case "pending":
					journalOK(t, exclusive(j.pending, nil, 0400))
					t.Cleanup(func() { journalOK(t, os.Remove(j.pending)) })
				case "wrong trust":
					trust = hash(nil)
				}
				host := p.Snapshot
				host.ObservedAt = time.Now().UTC()
				g := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: f.e.Generation, SHA256: f.e.Generation.SHA256()}
				return upgradeGenesisObservation{Host: host, Helper: g, RuntimeTrustSHA256: trust}, nil
			}
			var other *os.File
			switch name {
			case "missing rows":
				in.rows = nil
			case "later grant":
				in.rows = []string{"{}"}
			case "prior drift":
				in.prior.Count++
			case "wrong key":
				pin.ExecutionPublicKey = ""
			case "unbounded owner":
				observer = context.Background()
			case "unbounded caller":
				parent = context.Background()
			case "missing guard":
				in.protected = nil
			case "wrong CA":
				in.ca[0] ^= 1
			case "wrong certificate":
				in.enrolled[0] ^= 1
			case "revoked":
				revoked := state.Name() + "/revoked.json"
				journalOK(t, exclusive(revoked, nil, 0600))
				t.Cleanup(func() { journalOK(t, os.Remove(revoked)) })
			case "busy":
				locked, err := lockData(path)
				journalOK(t, err)
				other = locked
			}
			var verify func(context.Context) (upgradegrant.GenesisLease, error)
			var err error
			der := append([]byte(nil), leaf.Bytes...)
			if name == "busy" || name == "unbounded caller" {
				verify, err = in.genesisVerifier(observer, pin, der)
			} else {
				verify, err = in.prepareGenesis(observer, pin, der, sample)
			}
			switch name {
			case "missing rows", "later grant", "prior drift", "wrong key", "unbounded owner", "missing guard", "wrong CA", "wrong certificate":
				if err != ErrRecoveryRequired || verify != nil || guards != 0 || reads != 0 {
					t.Fatal("unsafe preparation")
				}
				return
			}
			journalOK(t, err)
			if guards != 0 || reads != 0 || samples != 0 {
				t.Fatal("eager genesis acquisition")
			}
			if name == "frozen" {
				clear(der)
				clear(in.ca)
				clear(in.witness.Key)
				clear(in.catalog.Witness)
				clear(in.catalog.Releases)
			}
			lease, err := verify(parent)
			switch name {
			case "stable", "frozen", "owner lost", "caller lost", "heartbeat":
				journalOK(t, err)
				defer lease.Close()
				held()
				guardCount := guards
				proof, ok := lease.Evidence()
				end, bounded := lease.Context().Deadline()
				limit, _ := observer.Deadline()
				if !ok || !bounded || end.After(limit) || proof.NodeID != node || proof.HeadSHA256 != head.SHA256 ||
					proof.GenerationSHA256 != f.e.Generation.SHA256() || !proof.CertificateExpires.Equal(enrollment.expires) ||
					reads != 2 || samples != 1 || guardCount < 3 || guards != guardCount {
					t.Fatal("incomplete or reentrant genesis review")
				}
				if name == "owner lost" || name == "caller lost" {
					if name == "owner lost" {
						lost()
						if _, ok := lease.Evidence(); ok {
							t.Fatal("owner loss not visible to synchronous consumer")
						}
					} else {
						cancel()
					}
					select {
					case <-lease.Context().Done():
					case <-time.After(2 * time.Second):
						t.Fatal("lost protection did not interrupt consumer")
					}
					if p, ok := lease.Evidence(); ok || p != (upgradegrant.GenesisEvidence{}) {
						t.Fatal("evidence survived protection loss")
					}
					held()
				}
				lease.Close()
				lease.Close()
			default:
				if err != ErrRecoveryRequired || lease != nil {
					t.Fatal("unsafe observation returned")
				}
			}
			if name == "revoked" && (reads != 0 || samples != 0) {
				t.Fatal("contacted a witness for revoked enrollment")
			}
			if (name == "late identity" || name == "late receipt" || name == "owner failure") && (guards != 3 || reads != 2 || samples != 1) {
				t.Fatal("late refusal never reached final owner check")
			}
			if again, err := verify(parent); err != ErrRecoveryRequired || again != nil {
				t.Fatal("reused genesis review")
			}
			if other != nil {
				held()
				journalOK(t, other.Close())
			}
			if _, err := data.Stat(); err != nil {
				t.Fatal("borrowed DATA pin closed")
			}
			if _, err := state.Stat(); err != nil {
				t.Fatal("borrowed agent pin closed")
			}
			next, err := lockData(path)
			journalOK(t, err)
			journalOK(t, next.Close())
		})
	}
}
