package serviceinstall

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestModernRollbackHold(t *testing.T) {
	for _, name := range []string{
		"verified", "wrong_pid", "before_dispatch", "wrong_node", "wrong_plan", "wrong_receipt", "wrong_source",
		"wrong_generation", "wrong_expiry", "wrong_authorization", "helper_replaced", "node_exec", "changed_stack",
		"expired", "anchor", "authorize_error", "confirm_error", "wrong_sequence", "wrong_invocation", "lost_protection",
		"process_drift", "late_generation", "late_journal", "canceled", "release_error", "after_release", "late_clock",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			f := newUpgradeFixture(t)
			f.now = time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
			f.a.IssuedAt, f.a.ExpiresAt = f.now, f.now.Add(30*time.Minute)
			f.e.Host.ObservedAt, f.e.CertificateExpires = f.now, f.now.Add(time.Hour)
			var auth upgradeAuthorization
			if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
				t.Fatal("invalid fixture authorization")
			}
			plan := upgradeJournalPlan{1, f.b, auth}
			proof := upgradeHistoricalProof{f.e, f.now}
			g := proof.Generation
			g.CgroupInode++
			if name == "changed_stack" {
				// Even a self-consistent registration cannot authorize a different stack.
				g.Kernel += "-changed"
			}
			r := upgradegrant.RollbackHeartbeatRegistration{
				Node: proof.NodeID, Certificate: [32]byte{1}, Expires: proof.CertificateExpires, Sequence: 29,
				Generation: g.SHA256(), SourceGeneration: proof.Generation.SHA256(),
				Binding: upgradegrant.ReplayBinding{
					PlanSHA256: hash(upgradeJSON(t, plan)), AuthorizationSHA256: plan.Binding.AuthorizationSHA256,
					FromReceiptSHA256: proof.HeadReceiptSHA256,
				},
				IssuerHeadSHA256: hash([]byte("issuer")), RollbackIntentSHA256: hash([]byte("rollback")),
				Intent: proof.IntentTime, RollbackIntent: proof.IntentTime.Add(time.Second),
			}
			if !r.Valid() || !g.ValidQualificationGeneration() {
				t.Fatal("invalid registration or generation fixture")
			}
			w, rows := healthJournalFixture()
			for _, row := range rows {
				row["_BOOT_ID"] = strings.ReplaceAll(g.BootID, "-", "")
			}
			rows[2]["MESSAGE"] = "Controlled node startup awaiting installer verification"
			node, helper, forwarding := expectedStoppedUnits(proof.Installed)
			proc := upgradeHelperProcess{pid: 42, start: 9, executable: upgradeJournalStamp{Dev: 1, Ino: 2, Size: 3}, digest: g.HelperSHA256}
			helper.MainPID = proc.pid
			stopped := stoppedUpgradeUnits{
				node:    upgradeUnitObservation{ServiceState: node, changed: w.from - 300},
				helper:  upgradeUnitObservation{ServiceState: helper, control: helperMemoryCgroup, invocation: strings.Repeat("c", 32), started: w.from - 200, changed: w.from - 100},
				process: proc, bootID: g.BootID,
				meminfo:    fmt.Sprintf("MemTotal: %d kB\n", proof.Host.MemoryTotalBytes/1024),
				nodeMemory: "MainPID=0\nControlGroup=" + nodeMemoryCgroup + "\nMemoryMax=268435456\nMemorySwapMax=0\n",
			}
			if proof.Installed.Forwarding != nil {
				stopped.forwarding = upgradeUnitObservation{ServiceState: forwarding, changed: w.from - 400}
			}
			node.MainPID, node.ActiveState, node.SubState = w.pid, "active", "running"
			units := runningUpgradeUnits{
				node:   upgradeUnitObservation{ServiceState: node, control: nodeMemoryCgroup, changed: w.started + 1, started: w.started, invocation: w.invocation},
				helper: stopped.helper, forwarding: stopped.forwarding, process: proc, nodeProcess: proc,
				bootID: g.BootID, cgroupDevice: g.CgroupDevice, cgroupInode: g.CgroupInode, nodeInode: 44, supervisorInode: 45,
			}
			units.nodeProcess.pid, units.nodeProcess.start = w.pid, proc.start+1
			now := w.from
			observations, probes, reads := 0, 0, 0
			reader := nodeHealthReader{
				clock: func() (uint64, error) { return now, nil },
				read: func(step context.Context, cursor string) ([]byte, error) {
					if cursor == "" {
						return encodeHealthJournal(t, rows[:1]), nil
					}
					if _, ok := step.Deadline(); !ok || cursor != w.cursor || observations != 2*reads+1 {
						t.Fatal("journal outside bounded process samples")
					}
					reads++
					if name == "verified" {
						return cursorFirstJournal(t, rows), nil
					}
					return encodeHealthJournal(t, rows), nil
				},
			}
			b, err := reader.capture(ctx, g.BootID, r.Binding.PlanSHA256)
			if err != nil {
				t.Fatal(err)
			}
			now = w.until
			live := runningReportReview{
				observe: func(step context.Context, p Plan, digest string) (runningUpgradeUnits, error) {
					if _, ok := step.Deadline(); !ok || digest != proc.digest || p.Digest != proof.Installed.Digest {
						t.Fatal("unexpected service review")
					}
					observations++
					if name == "late_clock" && observations == 6 {
						now = w.from + nodeHealthLimit
					}
					return units, nil
				},
				generation: func(step context.Context, pid int) (hostruntime.GenerationObservation, error) {
					if _, ok := step.Deadline(); !ok || pid != proc.pid {
						t.Fatal("unexpected generation probe")
					}
					probes++
					return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}, nil
				},
			}
			authorized, confirmed, released := false, false, false
			hold := modernRollbackHold{
				baseline: b, dispatch: w.from + 1, helper: stopped, reader: reader, live: live,
				protected: func(context.Context) error {
					if name == "lost_protection" && confirmed {
						return ErrRecoveryRequired
					}
					return nil
				},
				authorize: func(step context.Context, pid int, invocation string) error {
					if authorized || pid != w.pid || invocation != w.invocation || observations != 2 || reads != 1 || probes != 1 || step.Err() != nil {
						t.Fatal("invalid authorization order or identity")
					}
					authorized = true
					if name == "authorize_error" {
						return ErrRecoveryRequired
					}
					return nil
				},
				confirm: func(step context.Context, _ runningUpgradeUnits) (upgradegrant.RollbackHeartbeatConfirmation, error) {
					if !authorized || confirmed || step.Err() != nil {
						t.Fatal("unexpected confirmation")
					}
					confirmed = true
					c := upgradegrant.RollbackHeartbeatConfirmation{Registration: r, Invocation: w.invocation, AcceptedAt: time.Now().UTC()}
					switch name {
					case "confirm_error":
						return c, ErrRecoveryRequired
					case "wrong_sequence":
						c.Registration.Sequence++
					case "wrong_invocation":
						c.Invocation = strings.Repeat("e", 32)
					case "process_drift":
						units.nodeProcess.start++
					case "late_generation":
						g.WorkspaceInode++
					case "late_journal":
						rows[3]["MESSAGE"] = "Main process exited, code=exited"
					case "canceled":
						cancel()
					}
					return c, nil
				},
				release: func(step context.Context, c upgradegrant.RollbackHeartbeatConfirmation) error {
					if !confirmed || released || !c.Matches(r, w.invocation) || observations != 4 || reads != 2 || probes != 2 || step.Err() != nil {
						t.Fatal("invalid release order or proof")
					}
					released = true
					switch name {
					case "release_error":
						return ErrRecoveryRequired
					case "after_release":
						units.nodeProcess.start++
					}
					return nil
				},
			}
			pid := w.pid
			other := hash([]byte("other"))
			switch name {
			case "wrong_pid":
				pid++
			case "before_dispatch":
				hold.dispatch = w.started + 1
			case "wrong_node":
				r.Node = strings.Repeat("b", 32)
			case "wrong_plan":
				r.Binding.PlanSHA256 = other
			case "wrong_receipt":
				r.Binding.FromReceiptSHA256 = other
			case "wrong_source":
				r.SourceGeneration = other
			case "wrong_generation":
				r.Generation = other
			case "wrong_expiry":
				r.Expires = r.Expires.Add(time.Second)
			case "wrong_authorization":
				r.Binding.AuthorizationSHA256 = other
			case "helper_replaced":
				units.helper.invocation = strings.Repeat("d", 32)
			case "node_exec":
				units.nodeProcess.executable.Ino++
			case "expired":
				now = w.from + nodeHealthLimit
			case "anchor":
				rows[0]["MESSAGE"] = "Changed anchor"
			}

			got, err := hold.verify(ctx, proof, plan, r, pid)
			wantAuthorize, wantConfirm, wantRelease := false, false, false
			switch name {
			case "verified", "release_error", "after_release", "late_clock":
				wantRelease = true
				fallthrough
			case "confirm_error", "wrong_sequence", "wrong_invocation", "lost_protection", "process_drift", "late_generation", "late_journal", "canceled":
				wantConfirm = true
				fallthrough
			case "authorize_error":
				wantAuthorize = true
			}
			if authorized != wantAuthorize || confirmed != wantConfirm || released != wantRelease {
				t.Fatalf("unexpected phases authorized=%t confirmed=%t released=%t", authorized, confirmed, released)
			}
			if name == "verified" {
				if hold.journal != string(encodeHealthJournal(t, rows)) {
					t.Fatal("writer retained an unordered or incomplete journal")
				}
				if err != nil || units != got || !hold.confirmation.Matches(r, w.invocation) || observations != 6 || reads != 3 || probes != 3 {
					t.Fatalf("missing proof: %v, samples %d/%d/%d", err, observations, reads, probes)
				}
			} else if err != ErrRecoveryRequired || got != (runningUpgradeUnits{}) || hold.confirmation != (upgradegrant.RollbackHeartbeatConfirmation{}) {
				t.Fatalf("failed hold returned evidence or unexpected error %v", err)
			}
			before := observations
			if _, err := hold.verify(ctx, proof, plan, r, pid); err != ErrRecoveryRequired || observations != before {
				t.Fatal("reused rollback hold")
			}
		})
	}
}
