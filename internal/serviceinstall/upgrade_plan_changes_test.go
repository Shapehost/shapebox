package serviceinstall

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Compare the projection with the release files, the initial installer
// bytes and the original signed grant, without consulting the host.
func TestUpgradeClassIIChanges(t *testing.T) {
	for _, mode := range []string{"ordinary", "forwarding", "stopped downgrade"} {
		t.Run(mode, func(t *testing.T) {
			f, catalog := archivedUpgradeFixture(t)
			p := f.e.Installed
			if mode == "forwarding" {
				p.Config.ManagedIPv4Forwarding = true
				p.Forwarding = &ForwardingPlan{Before: forwardingFixture()}
				p = SealPlan(p)
				f.e.Installed = p
				f.b.FromPlanSHA256 = p.Digest
				initialUpgradeFixture(t, f, catalog)
			}
			ack := upgradeAcknowledgements{}
			acks := []string{}
			if mode == "stopped downgrade" {
				f.e.InstalledRelease = "v1.5.0"
				f.a.StoppedMachines = 1
				ack = upgradeAcknowledgements{Stopped: true, Downgrade: true}
				acks = []string{"stopped_restart_refused", "downgrade"}
			}
			issuer, _, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			journal, _, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			w := upgradeIssuerWitness{Key: issuer}
			s := upgradeCurrentSource{Initial: f.initial, NodeID: f.a.NodeID, Releases: catalog, Witness: journal}
			pin := upgradeReleasePin{f.b.ManifestSHA256, f.e.Manifest.Version, f.e.Manifest.KeyID}
			grant := f.sign(t)
			observation := string(upgradeJSON(t, f.e))
			project := func() (upgradeProposal, error) {
				return w.projectNext(t.Context(), s, pin, string(grant), observation, ack, func() time.Time { return f.now })
			}
			got, err := project()
			if err != nil {
				t.Fatal(err)
			}
			f.b.AcknowledgeDowngrade, f.b.AcknowledgeStopped = ack.Downgrade, ack.Stopped
			if got.Plan != nextUpgradeFixture(t, f).Plan || got.Observation != observation {
				t.Fatal("journal projection changed")
			}
			again, err := project()
			if err != nil || got.Review != again.Review {
				t.Fatal("unstable operator projection", err)
			}
			var r upgradeReviewProjection
			if decode([]byte(got.Review), &r) != nil || string(upgradeJSON(t, r)) != got.Review {
				t.Fatal("noncanonical review")
			}
			if r.Version != 1 || r.Class != "ii" || r.CreatedAt != f.now || r.Stack != nil || !reflect.DeepEqual(r.Acknowledgements, acks) {
				t.Fatal("wrong review scope")
			}
			if r.From.PlanSHA256 != p.Digest || r.From.ReceiptSHA256 != f.e.HeadReceiptSHA256 || r.From.GenerationSHA256 != f.e.Generation.SHA256() ||
				r.From.Release != f.e.InstalledRelease || r.From.HelperSHA256 != p.Agent.SHA256 {
				t.Fatal("wrong predecessor")
			}
			readDigest := func(path string) string {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return hash(data)
			}
			archive := catalog[pin.ManifestSHA256]
			next := hash([]byte("new"))
			if r.Release.ManifestSHA256 != readDigest(archive.Manifest) || r.Release.SignatureSHA256 != readDigest(archive.Signature) ||
				r.Release.KeyID != pin.PublisherID || r.Release.Version != pin.Version || r.Release.OS != "linux" || r.Release.Arch != "amd64" ||
				r.Release.NodeAgent.SHA256 != next || r.Release.NodeAgent.Size != 3 || r.Release.CompatSHA256 != f.e.Compat.SHA256 ||
				!reflect.DeepEqual(r.Release.Compat, f.e.Compat.Record) {
				t.Fatal("wrong release")
			}
			if r.Authorization.SHA256 != hash(grant) || r.Authorization.NodeID != f.a.NodeID || r.Authorization.Class != f.a.Class ||
				r.Authorization.ExpiresAt != f.a.ExpiresAt || r.Authorization.CPSchemaVersion != f.a.CPSchemaVersion {
				t.Fatal("wrong authorization")
			}
			// Independently replace every digest in the ordinary plan that
			// names the shared executable. The fixture binaries have equal size.
			original := upgradeJSON(t, p)
			var target Plan
			if err := json.Unmarshal(bytes.ReplaceAll(original, []byte(p.Agent.SHA256), []byte(next)), &target); err != nil {
				t.Fatal(err)
			}
			target.Digest = planHash(target)
			if ValidatePlan(r.Target) != nil || !reflect.DeepEqual(r.Target, target) {
				t.Fatal("wrong target plan")
			}
			changes := []upgradeFileChange{{releaseRoot + "/releases/" + next + "/node-agent", "", next, "release"}}
			unit := func(name, old string) {
				updated := strings.ReplaceAll(old, p.Agent.SHA256, next)
				changes = append(changes, upgradeFileChange{unitPath(name), hash([]byte(old)), hash([]byte(updated)), "unit"})
			}
			if p.Forwarding != nil {
				unit(networkUnitName, p.Forwarding.Unit)
			}
			unit(helperUnitName, p.HelperUnit)
			unit(nodeUnitName, p.NodeUnit)
			path := configRoot + "/preflight.json"
			old, err := DeriveTeardownFile(p, path, []byte(f.initial.HelperPreflight))
			if err != nil {
				t.Fatal(err)
			}
			updated := bytes.ReplaceAll(old, []byte(p.Agent.SHA256), []byte(next))
			changes = append(changes, upgradeFileChange{path, hash(old), hash(updated), "preflight"})
			if !reflect.DeepEqual(r.Changes, changes) {
				t.Fatal("incomplete or unexpected file change")
			}
			digest := r.Digest
			r.Digest = ""
			if digest != hash(upgradeJSON(t, r)) {
				t.Fatal("outer plan digest")
			}
			s.Initial.HelperPreflight += " "
			if bad, err := project(); err != ErrRecoveryRequired || bad.Review != "" || bad.Plan != "" {
				t.Fatal("accepted changed preflight source")
			}
		})
	}
}
