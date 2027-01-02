//go:build linux

package serviceinstall

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestVerifyRebootJournal(t *testing.T) {
	f := newUpgradeFixture(t)
	f.e.Installed.Config.ResourceEnvelope = false
	f.e.Installed = sealFixture(f.e.Installed)
	f.b.FromPlanSHA256 = f.e.Installed.Digest
	f.e.Generation.ResourceEnvelope = nil
	f.e.Generation.WorkspaceDevice, f.e.Generation.WorkspaceFilesystemUUID = 7, hiUUIDA
	f.b.GenerationSHA256 = f.e.Generation.SHA256()
	f.a.GenerationSHA256 = f.b.GenerationSHA256
	initialUpgradeFixture(t, f, make(map[string]upgradeReleaseArchive))
	p := f.e.Installed
	target, ok := upgradedPlan(p, f.e.Manifest)
	if !ok {
		t.Fatal("invalid target")
	}
	from, _, ok := upgradedPreflights(p, target, f.initial)
	if !ok {
		t.Fatal("invalid source preflight")
	}
	done, err := DecodeInstallCompletion(p, []byte(f.initial.Completion))
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{
		"exact", "bad-signature", "issuer", "floor", "consumed", "enabled", "envelope", "forwarding",
		"wrong-stop", "wrong-authorization", "wrong-generation", "wrong-swapped", "missing", "extra", "altered-link",
		"install-intent", "install-receipt", "source-replaced", "staged-replaced", "wrong-file", "attempt-replaced",
		"missing-stamp", "old-stamp", "agent-replaced", "staging-absent", "extra-attempt", "extra-directory",
		"noncanonical", "checkpoint", "operator", "receipt", "qualification", "manifest", "time", "expired-certificate",
		"previous-boot", "old-helper", "old-node", "sequence", "early-recovery", "no-journal",
	} {
		t.Run(fault, func(t *testing.T) {
			attempt := *f
			if fault == "bad-signature" {
				attempt.domain = "wrong domain"
			}
			records, rollback := fullRollbackRecords(t, &attempt, 7, target, from)
			proof := upgradeHistoricalProof{attempt.e, attempt.now}
			want := RebootVerification{
				CheckpointSHA256: hash([]byte("checkpoint")), OperatorIntentSHA256: hash([]byte("operator")),
				QualificationSHA256: hash([]byte("qualification")),
			}
			r := upgradegrant.RebootRollbackReceipt{
				RollbackReceipt: rollback, RebootVersion: 1, PreviousBootID: hiBootA, BootID: hiBootB,
				CheckpointSHA256: want.CheckpointSHA256, QualificationSHA256: want.QualificationSHA256,
				HelperInvocation: strings.Repeat("3", 32), NodeInvocation: strings.Repeat("4", 32),
				HeartbeatSequence: 7, RecoveredAt: f.now.Add(6500 * time.Millisecond),
			}
			r.DecisionSHA256 = (rebootDecision{Checkpoint: r.CheckpointSHA256, OperatorIntent: want.OperatorIntentSHA256,
				Plan: r.Binding.PlanSHA256, PreviousBootID: r.PreviousBootID, BootID: r.BootID}).digest()
			genesis := initialUpgradeIssuerHead(proof.NodeID, proof.HeadReceiptSHA256)
			row := upgradeIssuerEntry{1, genesis.SHA256, strings.Repeat("e", 32), hash([]byte("request")), attempt.sign(t)}
			c := rebootCheckpoint{Version: 1, Issuer: string(upgradeJSON(t, row)), InitialPlan: f.initial.Plan, Preflight: f.initial.HelperPreflight,
				PreviousHelper: strings.Repeat("5", 32), PreviousNode: strings.Repeat("6", 32)}
			c.Stop.Plan, c.Stop.Authorization, c.Stop.Generation = r.Binding.PlanSHA256, r.Binding.AuthorizationSHA256, proof.Generation.SHA256()
			c.Stop.Stage, c.Stop.Count, c.Stop.Signal, c.Stop.LastStage = "swapped", 7, 9, hash([]byte(records["swapped.json"]))
			copy(c.Times[:], r.Evidence.StageTimes)
			c.Baseline.Sequence, c.Baseline.CapturedAt = 6, c.Times[6].Add(time.Millisecond)
			c.Agent = upgradeJournalStamp{Dev: done.State.Device, Ino: done.State.Inode}
			for _, file := range done.Files {
				if file.Path == installedAgentPath(p) {
					c.Files.Source[1] = upgradeJournalStamp{Dev: file.Device, Ino: file.Inode, Size: installedUpgradeAgentSize(p)}
				}
			}
			c.Files.Target[1] = upgradeJournalStamp{Dev: r.Evidence.Files[3].Device, Ino: r.Evidence.Files[3].Inode, Size: attempt.b.TargetAgentSize}
			other := hash([]byte("other"))
			// Re-pin changed receipts to exercise their historical comparisons.
			switch fault {
			case "manifest":
				r.Evidence.ToManifestSHA256 = other
			case "wrong-file":
				r.Evidence.Files[0].SHA256 = other
			case "time":
				r.Evidence.StageTimes[2] = r.Evidence.StageTimes[1]
			case "previous-boot":
				r.PreviousBootID = "aaaa0000-89ab-cdef-0123-456789abcdef"
			case "old-helper":
				r.HelperInvocation = c.PreviousNode
			case "old-node":
				r.NodeInvocation = c.PreviousHelper
			case "sequence":
				r.HeartbeatSequence++
			case "early-recovery":
				r.RecoveredAt = c.Baseline.CapturedAt
			case "expired-certificate":
				r.VerifiedAt = proof.CertificateExpires
			}
			if !r.Valid() {
				t.Fatal("receipt fixture must be structurally valid")
			}
			records["receipt.json"] = string(upgradeJSON(t, r))
			if fault == "noncanonical" {
				records["receipt.json"] += "\n"
			}
			want.ReceiptSHA256 = hash([]byte(records["receipt.json"]))
			dir := "0001-" + c.Stop.Plan
			j := &upgradeJournalSnapshot{attempts: []string{dir}, records: map[string]map[string]string{dir: records},
				install: map[string]string{"intent.json": string(installIntentBytes(p)), "complete.json": f.initial.Completion}}
			root := proof.Host.DataDir
			active := root + "/service-upgrade/" + dir
			add := func(path, raw string) {
				j.stamps[path] = upgradeJournalStamp{Dev: 1, Ino: uint64(300 + len(j.stamps)), Size: int64(len(raw))}
			}
			j.stamps = make(map[string]upgradeJournalStamp)
			for _, path := range []string{root + "/service-install", root + "/service-upgrade", active} {
				add(path, "")
			}
			for name, raw := range j.install {
				add(root+"/service-install/"+name, raw)
			}
			for name, raw := range records {
				if name != "rollback_intent.json" && name != "receipt.json" {
					add(active+"/"+name, raw)
				}
			}
			c.Stamps = maps.Clone(j.stamps)
			add(active+"/rollback_intent.json", records["rollback_intent.json"])
			add(active+"/receipt.json", records["receipt.json"])
			add(root+"/"+terminalStageName, "")
			j.stamps[root+"/service-agent"] = c.Agent
			for _, path := range []string{active, root + "/service-agent"} {
				st := j.stamps[path]
				st.Size++
				st.Changed.Sec++
				j.stamps[path] = st
			}
			switch fault {
			case "issuer":
				row.Parent = other
				c.Issuer = string(upgradeJSON(t, row))
			case "floor":
				proof.DataFloor = proof.Manifest.Version
			case "consumed":
				proof.Consumed = upgradeConsumption{other: strings.Repeat("e", 32)}
			case "enabled":
				proof.Installed.Config.Installer.EnableService = true
			case "forwarding":
				proof.Installed.Forwarding = &ForwardingPlan{}
			case "envelope":
				proof.Installed.Config.ResourceEnvelope = true
			case "wrong-stop":
				c.Stop.Count--
			case "wrong-authorization":
				c.Stop.Authorization = other
			case "wrong-generation":
				c.Stop.Generation = other
			case "wrong-swapped":
				c.Stop.LastStage = other
			case "missing":
				delete(records, "intent.json")
			case "extra":
				records["admission_reopen_intent.json"] = ""
			case "altered-link":
				records["swap_intent.json"] = strings.Replace(records["swap_intent.json"], c.Stop.Plan, other, 1)
			case "install-intent":
				j.install["intent.json"] = strings.Replace(j.install["intent.json"], p.Digest, other, 1)
			case "install-receipt":
				j.install["complete.json"] = strings.Replace(j.install["complete.json"], p.Digest, other, 1)
			case "source-replaced":
				c.Files.Source[1].Ino++
			case "staged-replaced":
				c.Files.Target[1].Ino++
			case "attempt-replaced":
				c.Stamps[active] = c.Agent
			case "missing-stamp":
				delete(c.Stamps, active+"/swapped.json")
			case "old-stamp":
				st := c.Stamps[active+"/plan.json"]
				st.Changed.Sec++
				c.Stamps[active+"/plan.json"] = st
			case "agent-replaced":
				c.Agent.Ino++
			case "staging-absent":
				delete(j.stamps, root+"/"+terminalStageName)
			case "extra-attempt":
				j.attempts = append(j.attempts, dir)
			case "extra-directory":
				j.records["unknown"] = nil
			case "checkpoint":
				want.CheckpointSHA256 = other
			case "operator":
				want.OperatorIntentSHA256 = other
			case "receipt":
				want.ReceiptSHA256 = other
			case "qualification":
				want.QualificationSHA256 = other
			case "no-journal":
				j = nil
			}
			before := maps.Clone(records)
			plan, got, err := verifyRebootJournal(j, c, proof, want)
			if !maps.Equal(before, records) {
				t.Fatal("changed the original records")
			}
			if fault == "exact" {
				if err != nil || plan.Binding != attempt.b || !reflect.DeepEqual(got, r) || !slices.Equal(got.Evidence.StageTimes[:7], c.Times[:]) {
					t.Fatal("valid reboot history refused", err)
				}
				if _, _, accepted := decodeSettledReceipt(records["receipt.json"]); accepted {
					t.Fatal("reboot evidence entered generic replay")
				}
			} else if err != ErrRecoveryRequired || !reflect.DeepEqual(got, upgradegrant.RebootRollbackReceipt{}) || !reflect.DeepEqual(plan, upgradeJournalPlan{}) {
				t.Fatal("returned partial or accepted evidence", err)
			}
		})
	}
}
