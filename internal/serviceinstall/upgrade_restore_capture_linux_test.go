package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestRestoredCapture(t *testing.T) {
	for _, name := range []string{"swap", "helper", "identity", "certificate", "ca", "missing_target", "forms", "time", "old_inode", "drift", "marker", "guard", "stack", "invocation", "missing_journal", "replaced_journal", "equal_dispatch", "earlier_dispatch", "prior_invocation"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			var pins upgradeStartPins
			var saved stoppedUpgradeIdentity
			c := newConfiguredLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
				pins, saved = stoppedFixture(t, f.a.NodeID)
				f.e.Installed.NodeCA.SHA256 = pins.nodeCAHash
				f.e.Installed.ServerCA.SHA256 = pins.serverCAHash
				f.e.CertificateExpires = pins.expires
			})
			raw := upgradeJSON(t, saved)
			defer clear(raw)
			dir := filepath.Dir(c.j.pending)
			write := func(file string, b []byte) {
				path := filepath.Join(dir, file)
				journalOK(t, exclusive(path, b, 0600))
				journalOK(t, os.Chown(path, int(UID), int(GID)))
			}
			write("lock", nil)
			write(upgradeIdentityName, raw)
			n := 8
			if name == "swap" {
				n = 6
			}
			f := newModernObserverFixture(t, c, n)
			pins.pending = upgradegrant.Pending{Plan: f.in.reviewed, Authorization: f.plan.Binding.AuthorizationSHA256}
			identity, lock, err := pinReopenIdentity(ctx, c.j.data, pins)
			journalOK(t, err)
			agent := &stoppedAgent{identity, lock}
			defer agent.close()
			original := f.helper.process
			original.start--
			fleet := restoredFleetSource{installation: f.proof.Installed.Digest, reviewed: f.in.reviewed, generation: f.proof.Generation.SHA256(), boot: f.helper.bootID, capacity: f.proof.Installed.Config.Runtime.Capacity, process: original, invocation: strings.Repeat("a", 32), captured: f.window.from - 500}
			pin, err := f.state.identityPin()
			journalOK(t, err)
			files := pinnedUpgradeFormFixture(t, f.r.forms.files[0], f.r.forms.files[1])
			files.forwarding = f.proof.Installed.Forwarding != nil
			f.r.forms, err = files.scan(ctx)
			journalOK(t, err)
			f.in.backups = files.backups
			capture := restoredCapture{fleet: fleet, certificate: pins.certificate, nodeCA: pins.nodeCA, stoppedEvidence: stoppedEvidence{observedRollbackStages: observedRollbackStages{journal: f.r.journal, identity: pin, historical: string(upgradeJSON(t, f.proof)), times: f.evidence.times, helperFrom: f.window.from - 250}, target: f.in.target, forms: *files}}
			c.s.modernSources = map[string]string{f.source.manifest: f.source.agent}
			g := f.proof.Generation
			g.CgroupInode = f.units.cgroupInode
			sampled := false
			health := helperHealthReview{
				clock:   func() (uint64, error) { return f.window.from, nil },
				observe: func(context.Context, string, Plan) (stoppedUpgradeUnits, error) { return f.helper, nil },
				cgroup: func() (uint64, uint64, error) {
					if name == "old_inode" {
						return g.CgroupDevice, f.proof.Generation.CgroupInode, nil
					}
					if sampled && name == "drift" {
						return g.CgroupDevice, g.CgroupInode + 1, nil
					}
					return g.CgroupDevice, g.CgroupInode, nil
				},
				stack: stoppedStackReview{continuity: func(context.Context, stoppedUpgradeUnits, uint64, uint64) error { return nil },
					probe: func(context.Context, int) (hostruntime.StoppedStackObservation, error) {
						sampled = true
						digest := g.StoppedStackSHA256()
						switch name {
						case "identity":
							write("replacement", raw)
							journalOK(t, os.Rename(filepath.Join(dir, "replacement"), filepath.Join(dir, upgradeIdentityName)))
						case "forms":
							journalOK(t, os.Remove(filepath.Join(files.config.Name(), "preflight.json")))
						case "marker":
							write(upgradeReportMarkerName, []byte("{}"))
						case "stack":
							digest = hash(nil)
						}
						return hostruntime.StoppedStackObservation{Version: 1, Scope: "stopped_stack_observation", SHA256: digest}, nil
					}},
			}
			switch name {
			case "prior_invocation":
				// State changed after dispatch, but the invocation predates it.
				f.helper.helper.started = capture.helperFrom - 1
			case "equal_dispatch":
				capture.helperFrom = fleet.captured
			case "earlier_dispatch":
				capture.helperFrom = fleet.captured - 1
			case "missing_journal":
				capture.journal = nil
			case "replaced_journal":
				path := filepath.Join(c.j.data.Name(), "service-upgrade", capture.journal.attempts[0], "rollback_intent.json")
				b, err := os.ReadFile(path)
				journalOK(t, err)
				journalOK(t, exclusive(path+".new", b, 0600))
				journalOK(t, os.Rename(path+".new", path))
			case "certificate":
				capture.certificate[0]++
			case "ca":
				capture.nodeCA = []byte("wrong")
			case "time":
				capture.times[1] = capture.times[0].Add(-1)
			case "missing_target":
				capture.target.Ino = 0
			case "invocation":
				capture.fleet.invocation = f.helper.helper.invocation
			}
			guard := func(context.Context) error {
				if !agent.intact() || name == "guard" && sampled {
					return ErrRecoveryRequired
				}
				return nil
			}
			got, err := f.state.prepareObserver(ctx, capture, c.w, c.s, c.prior, c.rows, func(prefix restoredPrefix) helperHealthReview {
				if len(prefix.settled.Attempts) != 0 || prefix.tail.Reviewed != f.in.reviewed || len(prefix.tail.Records) != n+2 {
					t.Fatal("unbound journal")
				}
				return health
			}, guard)
			if name != "swap" && name != "helper" {
				if err == nil || got.registration.Valid() || got.records != nil {
					t.Fatal("accepted uncertain capture")
				}
				return
			}
			journalOK(t, err)
			issuer := upgradeIssuerHead{len(c.rows), hash([]byte(c.rows[len(c.rows)-1]))}
			want, err := f.r.rollbackRegistration(ctx, f.in, f.proof, f.plan, pins, agent, f.source, issuer, g.CgroupInode, g.SHA256(), guard)
			journalOK(t, err)
			if !(&modernObservation{modernRestartObserver: got}).matchesAttempt(f.r, f.in, f.attempt) {
				t.Fatal("observer does not match writer attempt")
			}
			if !sampled || got.registration != want || want.Sequence != 18 || got.helper != f.helper || got.operator != nil || got.retain != nil || !agent.intact() || !upgradeAgentRecordAbsent(identity.state, upgradeReportMarkerName) {
				t.Fatal("registration or custody mismatch")
			}
		})
	}
}
