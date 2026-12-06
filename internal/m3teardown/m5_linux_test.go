//go:build linux

package m3teardown

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func (mf *m5Fixture) mustPlan() string {
	mf.t.Helper()
	sha, _, err := mf.planM5()
	if err != nil {
		mf.t.Fatal(err)
	}
	return sha
}

// TestM5TeardownEndToEnd: plan and apply on the fixture installation leave
// nothing of it but the anchors and the database dump; the lab filesystem's
// contents are archived byte for byte before the unmount, the loop device
// is detached, the image and both lab directories are removed and the space
// returns; r3's steps still run.
func TestM5TeardownEndToEnd(t *testing.T) {
	mf := newM5Fixture(t)
	nodeState, _ := os.ReadFile(mf.env.path(NodeState + "/identity.json"))
	sha := mf.mustPlan()
	r, err := mf.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	if r.M5 == nil || !r.M5.Unmounted || !r.M5.LoopDetached || !r.M5.ImageRemoved || r.M5.HelperClose != "clean" || !r.M5.RevokedMarker {
		t.Fatalf("receipt %+v", r.M5)
	}
	// M5-H9 is decided outside r4 (runbook M, W6 end-of-run decisions): the
	// receipt states only that r4 purged nothing.
	if !strings.Contains(r.M5.SecretPurge, "r4 purges nothing") {
		t.Fatalf("secret purge %q", r.M5.SecretPurge)
	}
	if r.M5.DataFreeAfter-r.M5.DataFreeBefore != uint64(mf.spec.ImageBytes) || r.M5.LabArchive.Files == 0 {
		t.Fatalf("free %d -> %d, archive %+v", r.M5.DataFreeBefore, r.M5.DataFreeAfter, r.M5.LabArchive)
	}
	if r.Database != DatabaseDrop || r.DatabasePresent || len(r.AccountsRemoved) != 3 {
		t.Fatalf("r3 part %+v", r)
	}
	for _, p := range []string{mf.spec.Image, mf.spec.ImageDir, labMount(), InstallState, ConfigRoot, ReleaseRoot, mf.spec.HandoffStage, mf.spec.DeliveryStage, mf.spec.FaultState, ToolDir} {
		if ok, _ := exists(mf.env.path(p)); ok {
			t.Fatalf("%s remains", p)
		}
	}
	got, err := os.ReadFile(mf.env.path(labArchiveTarget() + "/service-agent/identity.json"))
	if err != nil || !bytes.Equal(got, nodeState) {
		t.Fatal("node state not archived from the lab filesystem", err)
	}
	for _, rel := range []string{"service-install/complete.json", "service-network/" + BootID + "/rolled-back.json", "service-agent/revoked.json", FirecrackerName} {
		if ok, _ := exists(mf.env.path(labArchiveTarget() + "/" + rel)); !ok {
			t.Fatalf("archive lacks %s", rel)
		}
	}
	for k := range labSkipped() {
		if ok, _ := exists(mf.env.path(labArchiveTarget() + "/" + k)); ok {
			t.Fatalf("pinned image %s was copied", k)
		}
	}
	st, err := os.Lstat(mf.env.path(labArchiveTarget() + "/service-agent"))
	if err != nil || !st.IsDir() {
		t.Fatal(err)
	}
	if id, _ := identity(st); id.uid != NodeUID {
		t.Fatal("archived node state lost its owner")
	}
	for _, p := range []string{mf.spec.HandoffStage, mf.spec.DeliveryStage, mf.spec.FaultState} {
		_ = p
	}
	// Both G4 records (the proof's and the settled W3b one) are archived.
	for _, rec := range []string{mf.spec.FaultCheckpoint, mf.spec.FaultSettled[0].Checkpoint} {
		if ok, _ := exists(mf.env.path(Anchors[1] + "/" + m5StageName(2) + "/" + rec + "/cleared")); !ok {
			t.Fatalf("G4 record %s not archived", rec)
		}
	}
	if ok, _ := exists(mf.env.path(Anchors[1] + "/handoff-stage/runs/" + mf.spec.HandoffWork + "/handoff.json")); !ok {
		t.Fatal("handoff work directory not archived")
	}
	if mf.host.lab.unmounts != 1 || mf.host.lab.detaches != 1 {
		t.Fatalf("unmounts %d detaches %d", mf.host.lab.unmounts, mf.host.lab.detaches)
	}
	// Replay re-verifies and returns the same receipt; plan refuses.
	again, err := mf.apply(sha)
	if err != nil || !bytes.Equal(canonical(again.M5), canonical(r.M5)) {
		t.Fatal("re-run of a completed apply differs", err)
	}
	if _, _, err = mf.planM5(); err == nil || !strings.Contains(err.Error(), "one-run") {
		t.Fatalf("second plan: %v", err)
	}
}

// TestM5PlanRefusesLookAlikes: every state that differs from the bound
// installation refuses at plan, before anything changes.
func TestM5PlanRefusesLookAlikes(t *testing.T) {
	cases := []struct {
		name string
		edit func(mf *m5Fixture)
		want string
	}{
		{"pending values", func(mf *m5Fixture) {
			mf.spec.Pending = []PendingValue{{"M5.Transition", "W5 I-K", "test"}}
		}, "still pending (M5.Transition)"},
		{"after a reboot", func(mf *m5Fixture) { mf.host.lab.mounted, mf.host.lab.attached = false, false }, "rebooted"},
		{"lab filesystem not mounted", func(mf *m5Fixture) { mf.host.lab.mounted = false }, "exactly the lab filesystem"},
		{"nested mount", func(mf *m5Fixture) { mf.host.lab.nested = []string{labMount() + "/workspace/x"} }, "exactly the lab filesystem"},
		{"another mount id", func(mf *m5Fixture) { mf.host.lab.mountID = "999" }, "data-fs XFS"},
		{"loop backed by another file", func(mf *m5Fixture) { mf.host.lab.backing = DataRoot + "/other.img" }, "loop device"},
		{"second loop on the image", func(mf *m5Fixture) { mf.host.lab.extraLoops = []string{"/dev/loop7"} }, "loop device"},
		{"discard re-enabled", func(mf *m5Fixture) { mf.host.lab.discard = "4294966784" }, "loop device"},
		{"G4 project still present", func(mf *m5Fixture) { mf.host.lab.projectRows = []string{"#46104 0 0 1824 00 [--------]"} }, "project 46104"},
		{"persistent mount record", func(mf *m5Fixture) { mf.host.lab.persistent = []string{"/etc/fstab: /dev/loop1 x"} }, "persistent"},
		{"image wrong size", func(mf *m5Fixture) { os.Truncate(mf.env.path(mf.spec.Image), 1<<20) }, "recorded size"},
		{"extra file beside the image", func(mf *m5Fixture) { mf.file(mf.spec.ImageDir+"/other", "x", 0o600) }, "other paths"},
		{"unexpected path on the lab filesystem", func(mf *m5Fixture) { mf.file(labMount()+"/stray", "x", 0o600) }, "unexpected path on the lab filesystem"},
		{"candidate copy changed", func(mf *m5Fixture) {
			p := labMount() + "/" + labCandidateRel() + "/data.ext4"
			os.Chmod(mf.env.path(p), 0o600)
			mf.file(p, "changed", 0o400)
		}, "lab filesystem path differs"},
		{"data-fs receipt on another boot", func(mf *m5Fixture) {
			mf.receipts["data-fs"]["boot_id"] = "00000000-0000-0000-0000-000000000000"
			mf.writeReceipt("data-fs")
		}, "data-fs receipt differs"},
		// W2's mount IDs are pinned (lab 62, data XFS 46 on 253:16): a
		// receipt and live mount that agree with each other but not with the
		// pin are another installation's.
		{"data-fs receipt and lab mount at another mount id", func(mf *m5Fixture) {
			mf.receipts["data-fs"]["mount_id"] = "63"
			mf.host.lab.mountID = "63"
			mf.writeReceipt("data-fs")
		}, "data-fs receipt differs"},
		{"data-fs receipt data XFS at another mount id", func(mf *m5Fixture) {
			mf.receipts["data-fs"]["image_filesystem"] = map[string]string{"mount_point": DataRoot, "mount_id": "47", "device": mf.spec.DataDevice, "source": mf.spec.SharedSource, "fstype": "xfs"}
			mf.writeReceipt("data-fs")
		}, "data-fs receipt differs"},
		{"data-fs receipt data XFS on another device", func(mf *m5Fixture) {
			mf.receipts["data-fs"]["image_filesystem"] = map[string]string{"mount_point": DataRoot, "mount_id": mf.spec.DataMountID, "device": "253:17", "source": mf.spec.SharedSource, "fstype": "xfs"}
			mf.writeReceipt("data-fs")
		}, "data-fs receipt differs"},
		{"live data XFS at another mount id", func(mf *m5Fixture) { mf.host.lab.dataMountID = "47" }, "data-fs mount ID and device"},
		{"live data XFS on another device", func(mf *m5Fixture) { mf.host.lab.dataDevice = "253:17" }, "data-fs mount ID and device"},
		{"data-fs receipt with an unknown key", func(mf *m5Fixture) {
			mf.receipts["data-fs"]["extra"] = true
			mf.writeReceipt("data-fs")
		}, "unknown field"},
		{"node-prepare receipt without the policy", func(mf *m5Fixture) {
			delete(mf.receipts["node-prepare"], "resume_retirement_policy")
			mf.writeReceipt("node-prepare")
		}, "node-prepare receipt differs"},
		{"complete.json without resume_retirement_policy", func(mf *m5Fixture) {
			mf.rewriteCompletion(func(v map[string]any) { delete(v, "resume_retirement_policy") })
		}, "resume_retirement_policy"},
		{"complete.json policy for another helper", func(mf *m5Fixture) {
			mf.rewriteCompletion(func(v map[string]any) {
				v["resume_retirement_policy"].(map[string]any)["historical_helper_sha256"] = strings.Repeat("9", 64)
			})
		}, "resume_retirement_policy"},
		{"complete.json with an unknown key", func(mf *m5Fixture) {
			mf.rewriteCompletion(func(v map[string]any) { v["upgraded"] = true })
		}, "unknown field"},
		{"helper.json without the policy", func(mf *m5Fixture) {
			mf.rewriteHelper(func(v map[string]any) { delete(v, "resume_retirement_policy") })
		}, "helper configuration"},
		{"helper.json with an unknown key", func(mf *m5Fixture) {
			mf.rewriteHelper(func(v map[string]any) { v["reboot_recovery"] = map[string]any{} })
		}, "unknown field"},
		{"node unit still the installer's bytes", func(mf *m5Fixture) { mf.file(UnitDir+"/"+NodeUnit, "[Unit]\nnode\n", 0o644) }, "drifted"},
		{"node unit third bytes", func(mf *m5Fixture) { mf.file(UnitDir+"/"+NodeUnit, "[Unit]\nnode C\n", 0o644) }, "drifted"},
		{"preflight not the target", func(mf *m5Fixture) { mf.file(ConfigRoot+"/preflight.json", `{}`, 0o600) }, "drifted"},
		{"handoff not completed", func(mf *m5Fixture) {
			mf.rewriteReceipt(func(r map[string]any) { r["completed"], r["stage"] = false, "failed_retained" })
		}, "completed A -> B"},
		{"handoff completed flag unset", func(mf *m5Fixture) { mf.rewriteReceipt(func(r map[string]any) { r["completed"] = false }) }, "completed A -> B"},
		{"handoff source helper not killed", func(mf *m5Fixture) { mf.rewriteReceipt(func(r map[string]any) { r["helper_killed"] = false }) }, "completed A -> B"},
		{"handoff rolled back", func(mf *m5Fixture) { mf.rewriteReceipt(func(r map[string]any) { r["rollback_completed"] = true }) }, "completed A -> B"},
		{"handoff backup not the installer's bytes", func(mf *m5Fixture) {
			mf.rewriteReceipt(func(r map[string]any) {
				r["backups"].(map[string]any)[UnitDir+"/"+NodeUnit].(map[string]any)["sha256"] = strings.Repeat("7", 64)
			})
		}, "not the installer's bytes"},
		{"handoff replaced a fourth file", func(mf *m5Fixture) {
			mf.rewriteReceipt(func(r map[string]any) {
				r["changes"].(map[string]any)[HelperConfig] = map[string]string{"path": "x", "sha256": strings.Repeat("1", 64)}
			})
		}, "two units and preflight"},
		{"handoff receipt with an unknown key", func(mf *m5Fixture) { mf.rewriteReceipt(func(r map[string]any) { r["reinstalled"] = true }) }, "unknown field"},
		{"handoff on another boot", func(mf *m5Fixture) {
			mf.rewriteReceipt(func(r map[string]any) { r["config"].(map[string]any)["boot_id"] = "x" })
		}, "handoff configuration differs"},
		{"handoff pinned the M3 installer journal", func(mf *m5Fixture) {
			mf.rewriteReceipt(func(r map[string]any) {
				r["config"].(map[string]any)["installer_journal"] = map[string]string{"path": DataRoot + "/service-install/complete.json", "sha256": strings.Repeat("2", 64)}
			})
		}, "handoff configuration differs"},
		{"release B at the installer's 0755", func(mf *m5Fixture) { os.Chmod(mf.env.path(filepath.Dir(helperBExe())), 0o755) }, "tool-created path identity differs"},
		{"a third release", func(mf *m5Fixture) {
			mf.dir(ReleaseRoot+"/releases/"+strings.Repeat("3", 64), 0o755)
		}, "unexpected path"},
		{"transition lifecycle incomplete", func(mf *m5Fixture) { mf.host.lab.transition.LifecycleOpen = 1 }, "transition lifecycle"},
		{"execution grant unexpired", func(mf *m5Fixture) { mf.host.lab.transition.GrantsUnexpired = 1 }, "transition lifecycle"},
		// G18 (0068): any cancellation is an escalation, not a teardown.
		{"G18 cancellation recorded", func(mf *m5Fixture) { mf.host.lab.transition.TransitionCancellations = 1 }, "outside r4: stop and escalate"},
		{"canceled incarnation recorded", func(mf *m5Fixture) { mf.host.lab.transition.IncarnationsCanceled = 1 }, "outside r4: stop and escalate"},
		{"cancellation pinned as the recorded run", func(mf *m5Fixture) {
			// A pin cannot admit it: the canceled attempt stays incomplete.
			for _, t := range []*TransitionState{&mf.spec.Transition, &mf.host.lab.transition} {
				t.TransitionAttempts, t.TransitionAttemptsOpen, t.Preparations, t.ResumeAttempts = 2, 1, 2, 4
				t.TransitionCancellations, t.IncarnationsCanceled = 1, 1
			}
		}, "outside r4: stop and escalate"},
		{"open attempt pinned as the recorded run", func(mf *m5Fixture) {
			for _, t := range []*TransitionState{&mf.spec.Transition, &mf.host.lab.transition} {
				t.TransitionAttempts, t.TransitionAttemptsOpen = 2, 1
			}
		}, "not settled: transition_attempts_incomplete=1"},
		{"open lifecycle pinned as the recorded run", func(mf *m5Fixture) {
			mf.spec.Transition.LifecycleOpen, mf.host.lab.transition.LifecycleOpen = 1, 1
		}, "not settled: lifecycle_incomplete=1"},
		{"unexpired preparation pinned as the recorded run", func(mf *m5Fixture) {
			mf.spec.Transition.PreparationsUnexpired, mf.host.lab.transition.PreparationsUnexpired = 1, 1
		}, "not settled: preparations_unexpired=1"},
		{"no transition recorded", func(mf *m5Fixture) {
			mf.host.lab.transition.TransitionAttempts, mf.host.lab.transition.LifecycleCleanup = 0, 0
		}, "transition lifecycle"},
		{"revoked node failed (pre-#472 form)", func(mf *m5Fixture) { mf.revokedNodeDown("failed", "failed") }, "unexpected agents-cloud-node.service state"},
		{"revoked node restarted", func(mf *m5Fixture) {
			mf.host.lab.details[NodeUnit] = UnitDetail{Result: "success", ExecMainCode: 1, ExecMainStatus: 77, NRestarts: 2}
		}, "exit 77"},
		{"node stopped by SIGTERM, not revoked", func(mf *m5Fixture) {
			mf.host.lab.details[NodeUnit] = UnitDetail{Result: "success", ExecMainCode: 2, ExecMainStatus: 15}
		}, "exit 77"},
		{"node exited 0, not revoked", func(mf *m5Fixture) {
			mf.host.lab.details[NodeUnit] = UnitDetail{Result: "success", ExecMainCode: 1, ExecMainStatus: 0}
		}, "exit 77"},
		{"revoked marker missing", func(mf *m5Fixture) { os.Remove(mf.env.path(NodeState + "/revoked.json")) }, "revoked.json"},
		{"revoked marker of another node", func(mf *m5Fixture) {
			mf.file(NodeState+"/revoked.json", `{"version":1,"node_id":"`+strings.Repeat("0", 32)+`","certificate_sha256":"`+strings.Repeat("d", 64)+`","path":"x","observed_at":"2026-11-20T12:00:00Z"}`, 0o600)
			mf.chown(NodeState+"/revoked.json", NodeUID, NodeGID)
		}, "does not name this node"},
		{"G4 fault not cleared", func(mf *m5Fixture) {
			os.Remove(mf.env.path(mf.spec.FaultState + "/" + mf.spec.FaultCheckpoint + "/cleared"))
		}, "not cleared"},
		{"G4 record for another owner", func(mf *m5Fixture) {
			mf.file(mf.spec.FaultState+"/"+mf.spec.FaultCheckpoint+"/record", "checkpoint="+mf.spec.FaultCheckpoint+"\nowner=x\nproject=46104\n", 0o644)
		}, "another checkpoint"},
		// Settled earlier records (W3b): each must be cleared and bound, and
		// no third record directory is admitted.
		{"settled G4 record not cleared", func(mf *m5Fixture) {
			os.Remove(mf.env.path(mf.spec.FaultState + "/" + mf.spec.FaultSettled[0].Checkpoint + "/cleared"))
		}, "not cleared"},
		{"settled G4 record missing", func(mf *m5Fixture) {
			os.RemoveAll(mf.env.path(mf.spec.FaultState + "/" + mf.spec.FaultSettled[0].Checkpoint))
		}, "stage path differs"},
		{"settled G4 record for another owner", func(mf *m5Fixture) {
			fr := mf.spec.FaultSettled[0]
			mf.file(mf.spec.FaultState+"/"+fr.Checkpoint+"/record", "checkpoint="+fr.Checkpoint+"\nowner="+mf.spec.FaultOwner+"\nproject=46104\n", 0o644)
		}, "another checkpoint"},
		{"settled G4 record for another project", func(mf *m5Fixture) {
			fr := mf.spec.FaultSettled[0]
			mf.file(mf.spec.FaultState+"/"+fr.Checkpoint+"/record", "checkpoint="+fr.Checkpoint+"\nowner="+fr.Owner+"\nproject=46105\n", 0o644)
		}, "another checkpoint"},
		{"a third G4 record", func(mf *m5Fixture) {
			other := mf.spec.FaultState + "/" + strings.Repeat("e", 32)
			mf.dir(other, 0o700)
			mf.file(other+"/record", "checkpoint="+strings.Repeat("e", 32)+"\nowner="+mf.spec.FaultOwner+"\nproject=46104\n", 0o644)
			mf.file(other+"/cleared", "", 0o644)
		}, "unexpected stage path"},
		{"settled G4 record nested path", func(mf *m5Fixture) {
			mf.dir(mf.spec.FaultState+"/"+mf.spec.FaultSettled[0].Checkpoint+"/sub", 0o700)
			mf.file(mf.spec.FaultState+"/"+mf.spec.FaultSettled[0].Checkpoint+"/sub/x", "", 0o644)
		}, "unexpected stage path"},
		{"settled G4 record holds an empty subdirectory", func(mf *m5Fixture) {
			mf.dir(mf.spec.FaultState+"/"+mf.spec.FaultSettled[0].Checkpoint+"/sub", 0o700)
		}, "unexpected stage path"},
		{"proof G4 record holds an empty subdirectory", func(mf *m5Fixture) {
			mf.dir(mf.spec.FaultState+"/"+mf.spec.FaultCheckpoint+"/sub", 0o700)
		}, "unexpected stage path"},
		{"settled G4 record holds a symlink", func(mf *m5Fixture) {
			if err := os.Symlink("record", mf.env.path(mf.spec.FaultState+"/"+mf.spec.FaultSettled[0].Checkpoint+"/link")); err != nil {
				panic(err)
			}
		}, "refusing symlink"},
		{"settled record names the proof's checkpoint", func(mf *m5Fixture) {
			mf.spec.FaultSettled = []FaultRecord{{Checkpoint: mf.spec.FaultCheckpoint, Owner: mf.spec.FaultOwner}}
		}, "invalid G4 fault record binding"},
		{"delivery stage extra file", func(mf *m5Fixture) { mf.file(mf.spec.DeliveryStage+"/stray.sh", "x", 0o600) }, "unexpected stage path"},
		{"handoff stage file not root", func(mf *m5Fixture) {
			mf.chown(mf.spec.HandoffStage+"/runs/"+mf.spec.HandoffWork+".run.stdout", 1000, 1000)
		}, "foreign owner"},
		{"node drop-in left by a delivery", func(mf *m5Fixture) {
			mf.dir("/run/systemd/system/"+NodeUnit+".d", 0o755)
			mf.file("/run/systemd/system/"+NodeUnit+".d/95-m5-delivery.conf", "[Service]\n", 0o644)
		}, "shadow unit path"},
		{"journal names another loop device", func(mf *m5Fixture) {
			lines := ExpectedJournal()
			for i := range lines {
				if lines[i].Kind == "loop-device" {
					lines[i].Target = "/dev/loop9"
				}
			}
			mf.writeJournal(lines)
		}, "install journal line"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mf := newM5Fixture(t)
			c.edit(mf)
			_, _, err := mf.planM5()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("plan: %v (want %q)", err, c.want)
			}
			if ok, _ := exists(mf.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("a refused plan wrote a manifest")
			}
		})
	}
}

func (mf *m5Fixture) rewriteCompletion(edit func(map[string]any)) {
	raw, _ := os.ReadFile(mf.env.path(NetworkConfig))
	h, _ := os.ReadFile(mf.env.path(HelperConfig))
	mf.writeCompletion(strings.Repeat("c", 64), digest(raw), digest(h), edit)
}

func (mf *m5Fixture) rewriteHelper(edit func(map[string]any)) {
	v := map[string]any{}
	json.Unmarshal([]byte(m5HelperJSON(mf.spec)), &v)
	edit(v)
	b, _ := json.Marshal(v)
	mf.file(HelperConfig, string(b), 0o600)
	mf.rewriteCompletion(nil)
}

func (mf *m5Fixture) rewriteReceipt(edit func(map[string]any)) {
	raw, _ := os.ReadFile(mf.env.path(ServiceJournal + "/complete.json"))
	mf.rewriteHandoff(digest(raw), edit)
}

// TestM5PlanRefusesAnEmptyDatabaseDecision: r4 has no database default
// (M5-H8); r2/r3 keep theirs.
func TestM5PlanRefusesAnEmptyDatabaseDecision(t *testing.T) {
	mf := newM5Fixture(t)
	_, _, err := mf.env.Plan(context.Background(), PlanOptions{BootID: BootID, Revocation: RevocationRevoked})
	if err == nil || !strings.Contains(err.Error(), "M5-H8") {
		t.Fatalf("plan without a database decision: %v", err)
	}
}

// TestM5CancellationIsEscalatedFirst: a G18 cancellation leaves the machine
// suspended with its holds when no later chain ran (the runbook's rule), which
// r3's checks would refuse with a less useful message; r4 names the
// escalation before any of them.
func TestM5CancellationIsEscalatedFirst(t *testing.T) {
	mf := newM5Fixture(t)
	mf.host.cp.MachinesNotDeleted, mf.host.cp.MachineHolds, mf.host.cp.CheckpointHolds = 1, 1, 1
	mf.host.lab.transition.TransitionCancellations, mf.host.lab.transition.IncarnationsCanceled = 1, 1
	_, _, err := mf.planM5()
	if err == nil || !strings.Contains(err.Error(), "outside r4: stop and escalate") || !strings.Contains(err.Error(), "do not give M5-H6(h)") {
		t.Fatalf("plan: %v", err)
	}
	if ok, _ := exists(mf.env.path(StateDir + "/" + manifestName)); ok {
		t.Fatal("a refused plan wrote a manifest")
	}
	t.Run("cancellation committed after the first read", func(t *testing.T) {
		// The snapshot the plan binds is checked itself, not only the
		// early read.
		mf := newM5Fixture(t)
		mf.host.lab.afterRead = func(l *fakeLab) { l.transition.TransitionCancellations = 1 }
		_, _, err := mf.planM5()
		if err == nil || !strings.Contains(err.Error(), "outside r4: stop and escalate") || mf.host.lab.transitionReads != 2 {
			t.Fatalf("plan: %v (reads %d)", err, mf.host.lab.transitionReads)
		}
	})
}

// TestM5PlanAndReceiptBindTheCancellationCounts: the plan's and the receipt's
// transition snapshot carry the 0068 counts (zero), so a reviewed manifest
// proves no cancellation existed at plan and at the apply recheck.
func TestM5PlanAndReceiptBindTheCancellationCounts(t *testing.T) {
	mf := newM5Fixture(t)
	sha := mf.mustPlan()
	var m map[string]any
	if err := mf.env.readPrivate(StateDir+"/"+manifestName, &m); err != nil {
		t.Fatal(err)
	}
	r, err := mf.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := json.Marshal(r)
	var rm map[string]any
	json.Unmarshal(rb, &rm)
	for name, doc := range map[string]map[string]any{"plan": m, "receipt": rm} {
		tr, _ := doc["m5"].(map[string]any)["transition"].(map[string]any)
		for _, k := range []string{"transition_cancellations", "incarnations_transition_canceled", "transition_attempts_incomplete"} {
			if v, ok := tr[k]; !ok || v != float64(0) {
				t.Fatalf("%s m5.transition.%s = %v (present %v)", name, k, v, ok)
			}
		}
	}
	t.Run("cancellation after plan", func(t *testing.T) {
		// It stops the apply at the recheck.
		mf := newM5Fixture(t)
		sha := mf.mustPlan()
		mf.host.lab.transition.TransitionCancellations = 1
		if _, err := mf.apply(sha); err == nil || !strings.Contains(err.Error(), "transition lifecycle state changed") {
			t.Fatalf("apply after a later cancellation: %v", err)
		}
	})
}

// TestM5HelperCloseAfterTransition: since #498 the helper's shutdown after a
// settled transition is clean (exit status 0), so r4 accepts only that form.
// The close error a helper reports over an unsettled transition or a claimed
// resume (exit status 1, recovery required) is refused like a killed helper,
// with or without a transition in the database, before and after an
// operator's reset-failed; a close record of the old exit-1 form is refused.
func TestM5HelperCloseAfterTransition(t *testing.T) {
	t.Run("clean exit after a transition", func(t *testing.T) {
		mf := newM5Fixture(t)
		if mf.spec.Transition.TransitionAttempts == 0 || mf.host.lab.transition.TransitionAttempts == 0 {
			t.Fatal("fixture records no transition")
		}
		mf.host.lab.helperClose = UnitDetail{Result: "success", ExecMainCode: 1, ExecMainStatus: 0}
		r, err := mf.apply(mf.mustPlan())
		if err != nil {
			t.Fatal(err)
		}
		if r.M5.HelperClose != "clean" {
			t.Fatalf("helper close %q", r.M5.HelperClose)
		}
	})
	for name, d := range map[string]UnitDetail{
		"close error after a transition (exit status 1)": {Result: "exit-code", ExecMainCode: 1, ExecMainStatus: 1},
		"SIGTERM death systemd counts as success":        {Result: "success", ExecMainCode: 2, ExecMainStatus: 15},
		"killed by a signal":                             {Result: "signal", ExecMainCode: 2, ExecMainStatus: 9},
		"stop timeout":                                   {Result: "timeout", ExecMainCode: 2, ExecMainStatus: 9},
		"other exit status":                              {Result: "exit-code", ExecMainCode: 1, ExecMainStatus: 3},
	} {
		t.Run(name, func(t *testing.T) {
			mf := newM5Fixture(t)
			mf.host.lab.helperClose = d
			_, err := mf.apply(mf.mustPlan())
			refusedHelperClose(t, err, d)
			if ok, _ := exists(mf.env.path(StateDir + "/" + stepsDirName + "/" + stepHelperStop + ".done.json")); ok {
				t.Fatal("refused helper stop recorded done")
			}
			if ok, _ := exists(mf.env.path(mf.env.stepFile(stepHelperStop, "close"))); ok {
				t.Fatal("refused helper stop recorded a close form")
			}
		})
	}
	for name, d := range map[string]UnitDetail{
		"killed, then reset-failed by an operator":      {Result: "signal", ExecMainCode: 2, ExecMainStatus: 9},
		"close error, then reset-failed by an operator": {Result: "exit-code", ExecMainCode: 1, ExecMainStatus: 1},
	} {
		t.Run(name, func(t *testing.T) {
			mf := newM5Fixture(t)
			sha := mf.mustPlan()
			mf.host.lab.helperClose = d
			_, err := mf.apply(sha)
			refusedHelperClose(t, err, d)
			if err := mf.host.Systemctl(context.Background(), "reset-failed", HelperUnit); err != nil {
				t.Fatal(err)
			}
			if got := mf.host.lab.details[HelperUnit]; got.Result != "success" || got.ExecMainStatus != d.ExecMainStatus {
				t.Fatalf("fake reset-failed %+v", got)
			}
			_, err = mf.apply(sha)
			refusedHelperClose(t, err, d)
		})
	}
	t.Run("crash after the close record keeps the clean form", func(t *testing.T) {
		mf := newM5Fixture(t)
		sha := mf.mustPlan()
		hit := false
		mf.env.Fault = func(p string) error {
			if p == stepHelperStop+":after-gone" && !hit {
				hit = true
				return errors.New("injected crash")
			}
			return nil
		}
		if _, err := mf.apply(sha); err == nil || !hit {
			t.Fatalf("crash not reached: %v", err)
		}
		mf.env.Fault = nil
		r, err := mf.apply(sha)
		if err != nil {
			t.Fatal(err)
		}
		if r.M5.HelperClose != "clean" {
			t.Fatalf("helper close %q", r.M5.HelperClose)
		}
	})
	t.Run("a close record of the old exit-1 form is refused", func(t *testing.T) {
		mf := newM5Fixture(t)
		sha := mf.mustPlan()
		hit := false
		mf.env.Fault = func(p string) error {
			if p == stepHelperStop+":after-gone" && !hit {
				hit = true
				return errors.New("injected crash")
			}
			return nil
		}
		if _, err := mf.apply(sha); err == nil || !hit {
			t.Fatalf("crash not reached: %v", err)
		}
		mf.env.Fault = nil
		raw, err := json.Marshal(stepRecord{sha, stepHelperStop, json.RawMessage(`"close_error_after_transition"`)})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(mf.env.path(mf.env.stepFile(stepHelperStop, "close")), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err = mf.apply(sha); err == nil || !strings.Contains(err.Error(), "helper close record is malformed") {
			t.Fatalf("old exit-1 close record accepted: %v", err)
		}
	})
	t.Run("close error without a transition", func(t *testing.T) {
		mf := newM5Fixture(t)
		zero := mf.spec.Transition
		zero.TransitionAttempts, zero.LifecycleCleanup, zero.LifecycleCollection, zero.Preparations = 0, 0, 0, 0
		mf.spec.Transition, mf.host.lab.transition = zero, zero
		mf.host.lab.helperClose = UnitDetail{Result: "exit-code", ExecMainCode: 1, ExecMainStatus: 1}
		_, err := mf.apply(mf.mustPlan())
		refusedHelperClose(t, err, mf.host.lab.helperClose)
	})
}

// refusedHelperClose: a refused helper close names the escalation, and names
// the helper's close error exactly when the helper exited with status 1 (also
// after reset-failed, which keeps the status).
func refusedHelperClose(t *testing.T, err error, d UnitDetail) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "unaccepted form") || !strings.Contains(err.Error(), "stop and escalate") {
		t.Fatalf("apply: %v", err)
	}
	if closeErr := d.ExecMainCode == 1 && d.ExecMainStatus == 1; strings.Contains(err.Error(), "close error, exit status 1") != closeErr {
		t.Fatalf("close error named %v for %+v: %v", !closeErr, d, err)
	}
}

// TestM5ApplyResumesAfterCrash: an interruption at every point of the lab
// filesystem steps resumes to the same receipt, never repeating an
// irreversible action (one unmount, one detach).
func TestM5ApplyResumesAfterCrash(t *testing.T) {
	ref := func() *Receipt {
		mf := newM5Fixture(t)
		r, err := mf.apply(mf.mustPlan())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}()
	for _, point := range []string{
		"lab-archive:after-file:service-agent/identity.json", "lab-archive:before-rename", "lab-unmount:before",
		"lab-unmount:after", "lab-detach:after", "lab-image:after-unlink",
		"lab-dirs:after-remove:IMAGE_DIR", "lab-dirs:after-remove:MOUNT_POINT",
		"anchor:before-rename:" + DataRoot + "/.recovery-" + CurrentM5.Name,
	} {
		t.Run(point, func(t *testing.T) {
			mf := newM5Fixture(t)
			sha := mf.mustPlan()
			point := strings.NewReplacer("IMAGE_DIR", mf.spec.ImageDir, "MOUNT_POINT", labMount()).Replace(point)
			hit := false
			mf.env.Fault = func(p string) error {
				if p == point && !hit {
					hit = true
					return errors.New("injected crash")
				}
				return nil
			}
			if _, err := mf.apply(sha); err == nil || !hit {
				t.Fatalf("crash at %s not reached: %v", point, err)
			}
			mf.env.Fault = nil
			r, err := mf.apply(sha)
			if err != nil {
				t.Fatal(err)
			}
			if mf.host.lab.unmounts != 1 || mf.host.lab.detaches != 1 {
				t.Fatalf("unmounts %d detaches %d", mf.host.lab.unmounts, mf.host.lab.detaches)
			}
			a, b := *r.M5, *ref.M5
			if a.LabArchive.Files != b.LabArchive.Files || a.LabArchive.Bytes != b.LabArchive.Bytes || !a.ImageRemoved || a.DataFreeAfter-a.DataFreeBefore != uint64(mf.spec.ImageBytes) {
				t.Fatalf("resumed receipt %+v differs from %+v", a, b)
			}
		})
	}
}

// TestM5LabStepsRefuse: apply-time refusals of the lab filesystem steps.
func TestM5LabStepsRefuse(t *testing.T) {
	t.Run("busy unmount stops and resumes", func(t *testing.T) {
		mf := newM5Fixture(t)
		sha := mf.mustPlan()
		mf.host.lab.busy = true
		if _, err := mf.apply(sha); err == nil || !strings.Contains(err.Error(), "busy") {
			t.Fatalf("apply: %v", err)
		}
		if ok, _ := exists(mf.env.path(labArchiveTarget())); !ok {
			t.Fatal("the archive must precede the unmount")
		}
		mf.host.lab.busy = false
		if _, err := mf.apply(sha); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("space not returned", func(t *testing.T) {
		mf := newM5Fixture(t)
		sha := mf.mustPlan()
		mf.host.lab.holder = true
		if _, err := mf.apply(sha); err == nil || !strings.Contains(err.Error(), "space back") {
			t.Fatalf("apply: %v", err)
		}
		if ok, _ := exists(mf.env.path(mf.spec.ImageDir)); !ok {
			t.Fatal("lab directories removed before the space returned")
		}
	})
	t.Run("loop re-attached to another file before the detach", func(t *testing.T) {
		mf := newM5Fixture(t)
		sha := mf.mustPlan()
		mf.env.Fault = func(p string) error {
			if p == "lab-unmount:before" {
				mf.host.lab.backing = DataRoot + "/other.img"
			}
			return nil
		}
		if _, err := mf.apply(sha); err == nil {
			t.Fatal("detach of a loop device backed by another file")
		}
		if mf.host.lab.detaches != 0 {
			t.Fatal("detached a foreign loop device")
		}
	})
	t.Run("lab filesystem changed after settling", func(t *testing.T) {
		mf := newM5Fixture(t)
		sha := mf.mustPlan()
		mf.env.Fault = func(p string) error {
			if p == "anchor:before-rename:"+DataRoot+"/.recovery-"+CurrentM5.Name {
				mf.file(labMount()+"/workspace/late.json", "{}", 0o600)
			}
			return nil
		}
		if _, err := mf.apply(sha); err == nil || !strings.Contains(err.Error(), "changed since the services settled") {
			t.Fatalf("apply: %v", err)
		}
		if mf.host.lab.unmounts != 0 {
			t.Fatal("unmounted a lab filesystem that changed")
		}
	})
	t.Run("G4 project reappears after plan", func(t *testing.T) {
		mf := newM5Fixture(t)
		sha := mf.mustPlan()
		mf.host.lab.projectRows = []string{"#46104 0 0 1824 00 [--------]"}
		if _, err := mf.apply(sha); err == nil || !strings.Contains(err.Error(), "project 46104") {
			t.Fatalf("apply: %v", err)
		}
		if len(mf.host.stops) != 0 {
			t.Fatal("a service was stopped before the guard refused")
		}
	})
	t.Run("lab filesystem mounted again after the unmount", func(t *testing.T) {
		mf := newM5Fixture(t)
		sha := mf.mustPlan()
		mf.env.Fault = func(p string) error {
			if p == "lab-detach:after" {
				mf.host.lab.mounted = true
			}
			return nil
		}
		if _, err := mf.apply(sha); err == nil || !strings.Contains(err.Error(), "mounted again") {
			t.Fatalf("apply: %v", err)
		}
		if ok, _ := exists(mf.env.path(mf.spec.Image)); !ok {
			t.Fatal("image removed while the lab filesystem was mounted again")
		}
	})
	t.Run("persistent mount record appears after the unmount", func(t *testing.T) {
		mf := newM5Fixture(t)
		sha := mf.mustPlan()
		mf.env.Fault = func(p string) error {
			if p == "lab-unmount:before" {
				mf.host.lab.persistent = []string{"/etc/fstab: " + mf.spec.Image + " /mnt xfs loop 0 0"}
			}
			return nil
		}
		if _, err := mf.apply(sha); err == nil || !strings.Contains(err.Error(), "persistent") {
			t.Fatalf("apply: %v", err)
		}
		if mf.host.lab.detaches != 0 {
			t.Fatal("detached with a persistent mount record naming the image")
		}
	})
	t.Run("loop device re-attached after the detach", func(t *testing.T) {
		mf := newM5Fixture(t)
		sha := mf.mustPlan()
		mf.env.Fault = func(p string) error {
			if p == "lab-detach:after" {
				mf.host.lab.attached = true
			}
			return nil
		}
		if _, err := mf.apply(sha); err == nil || !strings.Contains(err.Error(), "loop device") {
			t.Fatalf("apply: %v", err)
		}
		if ok, _ := exists(mf.env.path(mf.spec.Image)); !ok {
			t.Fatal("image removed while a loop device holds it")
		}
	})
	t.Run("image directory changed before its removal", func(t *testing.T) {
		mf := newM5Fixture(t)
		sha := mf.mustPlan()
		mf.env.Fault = func(p string) error {
			if p == "lab-image:after-unlink" {
				os.Chmod(mf.env.path(mf.spec.ImageDir), 0o755)
			}
			return nil
		}
		if _, err := mf.apply(sha); err == nil || !strings.Contains(err.Error(), "empty root 0700") {
			t.Fatalf("apply: %v", err)
		}
		if ok, _ := exists(mf.env.path(mf.spec.ImageDir)); !ok {
			t.Fatal("removed a changed lab directory")
		}
	})
	t.Run("transition rows change after plan", func(t *testing.T) {
		mf := newM5Fixture(t)
		sha := mf.mustPlan()
		mf.host.lab.transition.GrantsUnexpired = 1
		if _, err := mf.apply(sha); err == nil || !strings.Contains(err.Error(), "transition lifecycle state changed") {
			t.Fatalf("apply: %v", err)
		}
	})
	t.Run("manifest without the settled G4 record refused", func(t *testing.T) {
		mf := newM5Fixture(t)
		mf.mustPlan()
		var m Manifest
		mf.env.readPrivate(StateDir+"/"+manifestName, &m)
		if len(m.M5.FaultSettled) != 1 || m.M5.FaultSettled[0] != mf.spec.FaultState+"/"+mf.spec.FaultSettled[0].Checkpoint {
			t.Fatalf("plan bound settled records %v", m.M5.FaultSettled)
		}
		m.M5.FaultSettled = nil
		os.Remove(mf.env.path(StateDir + "/" + manifestName))
		mf.env.writeNew(StateDir+"/"+manifestName, &m)
		r, _ := mf.env.fileRecord(StateDir+"/"+manifestName, mf.env.rootOnly())
		if _, err := mf.apply(r.SHA256); err == nil || !strings.Contains(err.Error(), "manifest M5 binding differs") {
			t.Fatalf("apply: %v", err)
		}
	})
	t.Run("manifest moved to another lab mount id refused", func(t *testing.T) {
		// A manifest whose data-fs receipt and lab mount agree with each
		// other but not with W2's pinned mount ID 62.
		mf := newM5Fixture(t)
		mf.mustPlan()
		var m Manifest
		mf.env.readPrivate(StateDir+"/"+manifestName, &m)
		if m.M5.DataFS.MountID != mf.spec.LabMountID || m.M5.LabMount.MountID != mf.spec.LabMountID {
			t.Fatalf("plan bound mount %s/%s", m.M5.DataFS.MountID, m.M5.LabMount.MountID)
		}
		m.M5.DataFS.MountID, m.M5.LabMount.MountID = "63", "63"
		mf.host.lab.mountID = "63"
		os.Remove(mf.env.path(StateDir + "/" + manifestName))
		mf.env.writeNew(StateDir+"/"+manifestName, &m)
		r, _ := mf.env.fileRecord(StateDir+"/"+manifestName, mf.env.rootOnly())
		if _, err := mf.apply(r.SHA256); err == nil || !strings.Contains(err.Error(), "manifest M5 binding differs") {
			t.Fatalf("apply: %v", err)
		}
	})
	t.Run("apply while values are pending refused", func(t *testing.T) {
		// A manifest a pinned binary planned, applied by a binary whose
		// values are still pending: nothing runs, not even the state lock.
		mf := newM5Fixture(t)
		sha := mf.mustPlan()
		mf.spec.Pending = []PendingValue{{"M5.Transition", "W5 I-K", "test"}}
		if _, err := mf.apply(sha); err == nil || !strings.Contains(err.Error(), "still pending (M5.Transition)") {
			t.Fatalf("apply: %v", err)
		}
		if _, err := os.Stat(mf.env.path(StateDir + "/" + stepsDirName)); !os.IsNotExist(err) {
			t.Fatalf("apply created its steps directory: %v", err)
		}
	})
	t.Run("manifest of r3 refused", func(t *testing.T) {
		mf := newM5Fixture(t)
		sha := mf.mustPlan()
		var m Manifest
		mf.env.readPrivate(StateDir+"/"+manifestName, &m)
		m.M5 = nil
		os.Remove(mf.env.path(StateDir + "/" + manifestName))
		mf.env.writeNew(StateDir+"/"+manifestName, &m)
		r, _ := mf.env.fileRecord(StateDir+"/"+manifestName, mf.env.rootOnly())
		_ = sha
		if _, err := mf.apply(r.SHA256); err == nil || !strings.Contains(err.Error(), "revision differs") {
			t.Fatalf("apply: %v", err)
		}
	})
}

// TestM5JournalIsTheG3Sequence: the expected journal is the G3 tool's,
// checked against the frozen tool source line by line (every journal call in
// the order the commands run).
func TestM5JournalIsTheG3Sequence(t *testing.T) {
	useM5(t)
	lines := ExpectedJournal()
	// route-account has a /run/sshd line only when it created the directory
	// and a reload only when ssh.service was active: 6 lines in the W2‴
	// shape (inactive, /run/sshd found), 7 in the other two (the W2⁗ install
	// is the inactive, created shape: 70 lines).
	route := 6
	if selected.SSHActive || selected.runSSHDCreated() {
		route = 7
	}
	if selected != CurrentM5 && selected.Name != CurrentM5.Name || route != 7 || len(lines) != 63+route {
		t.Fatalf("%d lines (route-account %d)", len(lines), route)
	}
	counts := map[string]int{}
	for _, l := range lines {
		counts[l.Command]++
	}
	want := map[string]int{"data-fs": 15, "route-account": route, "cp-prepare": 27, "cp-start": 4, "node-prepare": 17}
	for k, v := range want {
		if counts[k] != v {
			t.Fatalf("%s: %d lines, want %d", k, counts[k], v)
		}
	}
	if lines[0].Target != InstallState || lines[5].Kind != "loop-device" || lines[5].Target != selected.M5.LoopDevice || selected.M5.LoopDevice != CurrentM5.M5.LoopDevice || lines[8].Kind != "mount" {
		t.Fatalf("data-fs order %+v", lines[:9])
	}
}

// useM5Found is useM5 in the W2‴ install's found-/run/sshd route-account
// shape: the shape stays r4's, although the bound W2⁗ install has the
// created one.
func useM5Found(t *testing.T) *M5Spec {
	t.Helper()
	s := useM5(t)
	selected.RunSSHDFound = true // selected is useM5's own copy
	Use(selected)
	return s
}

// TestM5PlanBindsTheFoundRunSSHDShape: the W2‴ install's route-account
// shape (ssh.service inactive, /run/sshd already present: run_sshd_created
// false, no /run/sshd journal line, no reload) plans only with a receipt and
// a journal that say exactly that. Each case changes one of them toward
// another shape, and plan refuses before writing a manifest.
func TestM5PlanBindsTheFoundRunSSHDShape(t *testing.T) {
	useM5Found(t)
	if selected.SSHActive || !selected.RunSSHDFound {
		t.Fatal("the bound installation is not the found-/run/sshd shape")
	}
	routeLine := func(edit func(lines []JournalLine, at int) []JournalLine) func(mf *m5Fixture) {
		return func(mf *m5Fixture) {
			lines := ExpectedJournal()
			at := -1
			for i, l := range lines {
				if l.Command == "route-account" {
					at = i
					break
				}
			}
			mf.writeJournal(edit(lines, at))
		}
	}
	insert := func(lines []JournalLine, i int, l JournalLine) []JournalLine {
		return append(lines[:i:i], append([]JournalLine{l}, lines[i:]...)...)
	}
	receipt := func(k string, v any) func(mf *m5Fixture) {
		return func(mf *m5Fixture) {
			mf.receipts["route-account"][k] = v
			mf.writeReceipt("route-account")
		}
	}
	for _, c := range []struct {
		name string
		edit func(mf *m5Fixture)
		want string
	}{
		{"receipt says run_sshd_created", receipt("run_sshd_created", true), "ssh handling"},
		{"receipt says reloaded", receipt("reloaded", true), "ssh handling"},
		{"receipt says ssh.service was active", receipt("ssh_service_was", "active"), "ssh handling"},
		{"receipt without run_sshd_created", func(mf *m5Fixture) {
			delete(mf.receipts["route-account"], "run_sshd_created")
			mf.writeReceipt("route-account")
		}, "ssh handling is incomplete"},
		{"receipt without reloaded", func(mf *m5Fixture) {
			delete(mf.receipts["route-account"], "reloaded")
			mf.writeReceipt("route-account")
		}, "ssh handling is incomplete"},
		{"journal has a /run/sshd line", routeLine(func(lines []JournalLine, at int) []JournalLine {
			return insert(lines, at, JournalLine{Command: "route-account", Kind: "directory", Target: RunSSHD})
		}), "journal"},
		{"journal has a reload", routeLine(func(lines []JournalLine, at int) []JournalLine {
			return insert(lines, at+5, JournalLine{Command: "route-account", Kind: "reload", Target: SSHUnit})
		}), "journal"},
		{"journal is W2″'s route-account", func(mf *m5Fixture) {
			orig := selected
			other := *orig
			other.RunSSHDFound = false
			selected = &other
			lines := ExpectedJournal()
			selected = orig
			mf.writeJournal(lines)
		}, "journal"},
	} {
		t.Run(c.name, func(t *testing.T) {
			mf := newM5FixtureWith(t, useM5Found)
			c.edit(mf)
			_, _, err := mf.planM5()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("plan: %v (want %q)", err, c.want)
			}
			if ok, _ := exists(mf.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("a refused plan wrote a manifest")
			}
		})
	}
	// The exact shape plans.
	mf := newM5FixtureWith(t, useM5Found)
	if r := mf.receipts["route-account"]; r["run_sshd_created"] != false || r["reloaded"] != false || r["ssh_service_was"] != "inactive" {
		t.Fatalf("fixture route-account receipt %v", r)
	}
	if _, _, err := mf.planM5(); err != nil {
		t.Fatal(err)
	}
}

// TestM5PlanBindsTheW2ppppRouteShape: the bound W2⁗ install's route-account
// shape is r4's inactive, created one (W2″'s: run_sshd_created true, a
// route-account "directory /run/sshd" journal line, no reload). It plans
// only with that receipt and journal; W2‴'s found-/run/sshd receipt or
// journal refuses before a manifest is written.
func TestM5PlanBindsTheW2ppppRouteShape(t *testing.T) {
	useM5(t)
	if selected.SSHActive || selected.RunSSHDFound || !selected.runSSHDCreated() {
		t.Fatal("the bound installation is not the inactive, created route-account shape")
	}
	for _, c := range []struct {
		name string
		edit func(mf *m5Fixture)
		want string
	}{
		{"receipt says run_sshd_created false (W2‴)", func(mf *m5Fixture) {
			mf.receipts["route-account"]["run_sshd_created"] = false
			mf.writeReceipt("route-account")
		}, "ssh handling"},
		{"receipt says reloaded", func(mf *m5Fixture) {
			mf.receipts["route-account"]["reloaded"] = true
			mf.writeReceipt("route-account")
		}, "ssh handling"},
		{"journal is W2‴'s route-account", func(mf *m5Fixture) {
			orig := selected
			other := *orig
			other.RunSSHDFound = true
			selected = &other
			lines := ExpectedJournal()
			selected = orig
			mf.writeJournal(lines)
		}, "journal"},
	} {
		t.Run(c.name, func(t *testing.T) {
			mf := newM5Fixture(t)
			c.edit(mf)
			if _, _, err := mf.planM5(); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("plan: %v (want %q)", err, c.want)
			}
			if ok, _ := exists(mf.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("a refused plan wrote a manifest")
			}
		})
	}
	mf := newM5Fixture(t)
	if r := mf.receipts["route-account"]; r["run_sshd_created"] != true || r["reloaded"] != false || r["ssh_service_was"] != "inactive" {
		t.Fatalf("fixture route-account receipt %v", r)
	}
	if _, _, err := mf.planM5(); err != nil {
		t.Fatal(err)
	}
}
