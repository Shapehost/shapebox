package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestModernRollbackRegistration(t *testing.T) {
	for _, fault := range []string{
		"swap", "helper", "manifest", "agent", "legacy", "unknown_compat", "rollback_floor", "plan",
		"observations", "intent_time", "issuer", "unresolved", "inode", "generation", "certificate",
		"expired", "pending", "ack", "identity", "lock", "lost", "attempted", "consumed",
	} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			var pins upgradeStartPins
			var saved stoppedUpgradeIdentity
			c := newConfiguredLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
				pins, saved = stoppedFixture(t, f.a.NodeID)
				f.e.Installed.NodeCA.SHA256 = pins.nodeCAHash
				f.e.Installed.ServerCA.SHA256 = pins.serverCAHash
				f.e.CertificateExpires = pins.expires
			})
			n := 8
			if fault == "swap" {
				n = 6
			}
			data := c.j.data
			prior, tail := interruptedUpgradeFixture(t, c.f, n)
			proof := tail.Proof
			history, err := c.s.initialPins(ctx, upgradeSnapshot{
				InstallIntentSHA256:  hash(installIntentBytes(proof.Installed)),
				InstallReceiptSHA256: c.f.b.FromReceiptSHA256,
			})
			journalOK(t, err)
			var plan upgradeJournalPlan
			if !canonicalUpgradeRecord(tail.Records["plan.json"], &plan) {
				t.Fatal("plan")
			}
			r, stage, _ := legacyRestartWriter(t, c.f, n, data)
			in := upgradeCompletionInput{stage: stage, reviewed: tail.Reviewed, initial: c.f.initial, settled: prior, pins: history}
			in.backups, err = os.Open(rootFixture(t))
			journalOK(t, err)
			defer in.backups.Close()
			for i := 0; i < n; i++ {
				in.prior = append(in.prior, proof.IntentTime.Add(time.Duration(i)*time.Second))
			}
			r.intentAt = proof.IntentTime.Add(time.Duration(n) * time.Second)
			pins.pending = upgradegrant.Pending{Plan: in.reviewed, Authorization: plan.Binding.AuthorizationSHA256}
			raw := upgradeJSON(t, saved)
			defer clear(raw)
			state := filepath.Dir(c.j.pending)
			write := func(name string, body []byte) {
				path := filepath.Join(state, name)
				journalOK(t, exclusive(path, body, 0600))
				journalOK(t, os.Chown(path, int(UID), int(GID)))
			}
			write("lock", nil)
			write(upgradeIdentityName, raw)
			identity, lock, err := pinReopenIdentity(ctx, data, pins)
			journalOK(t, err)
			agent := &stoppedAgent{identity, lock}
			defer agent.close()
			source := modernNodeSource{history.manifestSHA256, proof.Installed.Agent.SHA256}
			issuer := upgradeIssuerHead{len(c.rows), hash([]byte(c.rows[len(c.rows)-1]))}
			g := proof.Generation
			g.CgroupInode++
			generation := g.SHA256()
			switch fault {
			case "manifest":
				source.manifest = plan.Binding.ManifestSHA256
			case "agent":
				source.agent = plan.Binding.TargetAgentSHA256
			case "legacy":
				in.pins.sourceWithoutCompat = true
			case "unknown_compat":
				proof.Compat = nil
			case "rollback_floor":
				proof.Compat.Record.NodeRollbackFloor = "v9.0.0"
			case "plan":
				in.reviewed = hash(nil)
			case "observations":
				in.prior = in.prior[:6]
			case "intent_time":
				r.intentAt = proof.IntentTime
			case "issuer":
				issuer.Count = 0
			case "unresolved":
				in.settled.PendingResolved = false
			case "inode":
				g.CgroupInode = proof.Generation.CgroupInode
			case "generation":
				generation = hash(nil)
			case "certificate":
				pins.certificate[0]++
			case "expired":
				pins.expires = proof.IntentTime
			case "attempted":
				r.nodeAttempted = true
			case "consumed":
				r.consumed = true
			}
			calls := 0
			protected := func(context.Context) error {
				calls++
				if calls == 2 {
					switch fault {
					case "pending":
						journalOK(t, exclusive(c.j.pending, []byte("retain"), 0400))
					case "ack":
						write(nodeHealthAckName, []byte("retain"))
					case "identity":
						write("replaced", raw)
						journalOK(t, os.Rename(filepath.Join(state, "replaced"), filepath.Join(state, upgradeIdentityName)))
					case "lock":
						journalOK(t, lock.close())
					case "lost":
						return ErrRecoveryRequired
					}
				}
				return nil
			}
			got, err := r.rollbackRegistration(ctx, in, proof, plan, pins, agent, source, issuer, g.CgroupInode, generation, protected)
			if fault != "swap" && fault != "helper" {
				if err != ErrRecoveryRequired || got != (upgradegrant.RollbackHeartbeatRegistration{}) {
					t.Fatal("unexpected registration")
				}
				return
			}
			journalOK(t, err)
			addRollbackIntent(t, tail, upgradeRollbackPredecessor(n))
			want := upgradegrant.RollbackHeartbeatRegistration{
				Node: saved.Node, Certificate: pins.certificate, Expires: pins.expires.UTC(), Sequence: saved.Sequence + 1,
				Generation: generation, SourceGeneration: proof.Generation.SHA256(),
				Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: proof.HeadReceiptSHA256, PlanSHA256: tail.Reviewed, AuthorizationSHA256: plan.Binding.AuthorizationSHA256},
				IssuerHeadSHA256: issuer.SHA256, RollbackIntentSHA256: hash([]byte(tail.Records["rollback_intent.json"])),
				Intent: proof.IntentTime, RollbackIntent: r.intentAt,
			}
			if got != want || !got.Valid() || !agent.intact() || calls != 2 || !upgradeAgentRecordAbsent(identity.state, upgradeReportMarkerName) {
				t.Fatal("stopped review changed ownership or registration")
			}
		})
	}
}
