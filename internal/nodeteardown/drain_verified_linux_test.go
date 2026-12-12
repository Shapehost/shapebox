//go:build linux

package nodeteardown

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// R8 drill 2 finding P4 (design docs/design/teardown-inventory-request.md,
// option C): an enrolled node that qualified, or that ran and deleted a
// machine, is attributed without an inventory request when the drain
// verifier passes, every name is in the reader's table, each directory has
// its writer's shape and every owner is a completed delete (or its loss was
// accepted). The workspace is retained in place and never purgeable.

const (
	dvOwner   = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	dvDelete  = "d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0"
	dvQualA   = "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1"
	dvQualB   = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
	dvCapture = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"
	dvBootA   = "aaaaaaaa-0000-4000-8000-000000000001"
	dvBootB   = "bbbbbbbb-0000-4000-8000-000000000002"
)

var (
	dvCommand = strings.Repeat("c", 64)
	dvProfile = strings.Repeat("e", 64)
	dvStarted = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
)

// privateTempRoot points TMPDIR, for this test only, at a new root-owned 0700
// directory whose every ancestor is root-owned and not group or world
// writable. The production drain verifier (rootPath) refuses a workspace
// below such an ancestor, and the default TMPDIR (/tmp, 1777) is one. Call it
// before the fixture so t.TempDir lands there.
func privateTempRoot(t *testing.T) {
	t.Helper()
	requireRoot(t)
	for _, base := range []string{"/root", "/"} {
		if !trustedChain(base) {
			continue
		}
		dir, err := os.MkdirTemp(base, "shapebox-teardown-test-")
		if err != nil {
			continue
		}
		if err = os.Chmod(dir, 0700); err != nil {
			os.RemoveAll(dir)
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		t.Setenv("TMPDIR", dir)
		return
	}
	t.Fatal("no root-owned, non-writable base directory for the production drain verifier")
}

// trustedChain reports whether dir and every ancestor are root-owned
// directories without group or world write permission.
func trustedChain(dir string) bool {
	for p := dir; ; p = filepath.Dir(p) {
		var st syscall.Stat_t
		if syscall.Lstat(p, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 {
			return false
		}
		if p == "/" {
			return true
		}
	}
}

func dvJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func dvStopped(op string) hostruntime.PersistentStatus {
	stopped := dvStarted.Add(time.Hour)
	return hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", NetworkMode: "isolated_no_nic", OperationID: op, CommandSHA256: dvCommand, ProfileSHA256: dvProfile,
		State: "stopped", StartedAt: dvStarted, StoppedAt: &stopped, Evidence: hostruntime.Evidence{CleanupVerified: true}}
}

func dvReceipt(op string) hostruntime.DeleteReceipt {
	return hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: op, CommandSHA256: dvCommand, DeleteOperationID: dvDelete, ProfileSHA256: dvProfile,
		DeletedAt: dvStarted.Add(2 * time.Hour), RuntimeStopped: true, DisksRemoved: true}
}

// drillTwoWorkspace lays out what drill 2's node held after a machine was
// created, stopped and deleted, and the node qualified in two boots (A and
// B), neither of them the planning boot (fxBoot): the base profile, the
// owner's route, its cleanup-verified stop record and its completed delete
// pair (persistent-disks removed), the lane with two cleanup-verified
// qualification operations and an empty runs/, and a provenance capture.
func drillTwoWorkspace(f *fixture) {
	t := f.t
	t.Helper()
	gid := int(serviceinstall.GID)
	ws := laneWS
	f.mkdir(ws, 0700, 0, 0)
	f.write(ws+"/runtime-base-profile.json", []byte("{}"), 0600, 0, gid)
	f.mkdir(ws+"/fleet", 0700, 0, gid)
	f.write(ws+"/fleet/"+dvOwner+".json", dvJSON(t, map[string]string{"owner": dvOwner, "operation_id": dvOwner, "command_sha256": dvCommand}), 0600, 0, 0)
	owner := ws + "/fleet/" + dvOwner
	f.mkdir(owner, 0700, 0, gid)
	f.mkdir(owner+"/persistent", 0700, 0, 0)
	f.write(owner+"/persistent/"+dvOwner+".stopped.json", dvJSON(t, dvStopped(dvOwner)), 0600, 0, 0)
	f.mkdir(owner+"/persistent-deletions", 0700, 0, 0)
	r := dvJSON(t, dvReceipt(dvOwner))
	f.write(owner+"/persistent-deletions/"+dvOwner+".intent.json", r, 0600, 0, 0)
	f.write(owner+"/persistent-deletions/"+dvOwner+".receipt.json", r, 0600, 0, 0)
	f.mkdir(laneDir, 0700, 0, gid)
	f.mkdir(laneDir+"/operations", 0700, 0, gid)
	f.mkdir(laneDir+"/runs", 0700, 0, gid)
	for op, boot := range map[string]string{dvQualA: dvBootA, dvQualB: dvBootB} {
		receipt := hostruntime.Receipt{Version: 1, Scope: "linux_smoke_only", Ready: true, Success: true, OperationID: op, ProfileSHA256: dvProfile, StartedAt: dvStarted, CompletedAt: dvStarted.Add(time.Minute),
			HostGeneration: &hostruntime.HostGeneration{BootID: boot}, Evidence: hostruntime.Evidence{CleanupVerified: true}}
		f.write(laneDir+"/operations/"+op+".intent.json", []byte("{}"), 0600, 0, gid)
		f.write(laneDir+"/operations/"+op+".receipt.json", dvJSON(t, receipt), 0600, 0, gid)
	}
	f.mkdir(ws+"/qualification-provenance", 0700, 0, gid)
	f.write(ws+"/qualification-provenance/"+dvCapture+".capture.json", []byte("{}"), 0600, 0, 0)
}

// dvBuild plans with the enrolled decision record carrying workload, or
// with no decision when workload is "none".
func dvBuild(f *applyFixture, workload string) Plan {
	f.t.Helper()
	if workload == "none" {
		return f.fixture.mustBuild()
	}
	d := f.decision
	d.WorkloadTeardown = workload
	b, _ := json.Marshal(d)
	f.decisionSHA = FileSHA256(b)
	p, err := Build(context.Background(), f.env, f.input(&d))
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func dvAssertRetained(t *testing.T, p Plan, want string) {
	t.Helper()
	w, ok := objectOf(p, laneWS)
	if !p.Applicable || !ok || w.Attribution != AttributionDrainVerifiedRetained || w.Disposition != DispositionRetain || w.Class != ClassRuntime || !strings.Contains(w.Evidence, want) || !strings.Contains(w.Evidence, "tree sha256 ") {
		t.Fatalf("workspace not drain-verified retained (%q): %+v %+v", want, w, p.Unattributed)
	}
	for _, o := range p.Objects {
		if strings.HasPrefix(o.Path, laneWS) && PurgeMayRemove(o) {
			t.Fatal("purge may remove a drain-verified object", o)
		}
	}
	for _, a := range p.Actions {
		if strings.HasPrefix(a.Object, laneWS) || strings.HasPrefix(laneWS, a.Object+"/") {
			t.Fatal("teardown acts on the workspace", a)
		}
	}
	retained := false
	for _, r := range p.Retained {
		retained = retained || r.Object == laneWS && strings.Contains(r.Reason, "never purged")
	}
	if !retained {
		t.Fatal("workspace not listed as retained", p.Retained)
	}
}

// The drill 2 shape, with the production drain verifier: applicable with
// the typed_teardown_completed record, and the owner check already holds
// with no decision (plan-0). Records from two older boots are accepted: the
// rule reads no generation.
func TestPlanDrainVerifiedDrillTwoShape(t *testing.T) {
	privateTempRoot(t)
	f := newApplyFixture(t, applyOptions{workspace: true})
	f.env.Drain = serviceinstall.VerifyRuntimeWorkspaceDrained
	drillTwoWorkspace(f.fixture)
	p := dvBuild(f, WorkloadTeardownCompleted)
	dvAssertRetained(t, p, "owners 1 (completed deletes 1, loss accepted 0); qualification lane present; qualification provenance present")
	for _, dir := range []string{laneDir, laneWS + "/qualification-provenance"} {
		o, ok := objectOf(p, dir)
		st := f.stat(dir)
		if !ok || o.Attribution != AttributionDrainVerifiedRetained || o.Identity == nil || o.Identity.Inode != st.Ino || o.Disposition != DispositionRetain {
			t.Fatalf("%s not bound: %+v", dir, o)
		}
	}
	if p0 := dvBuild(f, "none"); hasUnattributed(p0, laneWS+"/fleet/"+dvOwner, ReasonOwnerNotDeleted) {
		t.Fatal("plan-0 refuses a completed delete", p0.Unattributed)
	}
	// The production verifier still decides first: a live runtime refuses.
	f.write(laneDir+"/runs/"+dvQualA, []byte("{}"), 0600, 0, int(serviceinstall.GID))
	if p := dvBuild(f, WorkloadTeardownCompleted); !hasUnattributed(p, laneWS, ReasonRuntimeNotDrained) {
		t.Fatal("non-empty runs not refused by the drain verifier", p.Unattributed)
	}
}

// P4a: an enrolled node that qualified but never ran a machine.
func TestPlanDrainVerifiedEnrolledLaneMatrix(t *testing.T) {
	gid := int(serviceinstall.GID)
	prov := laneWS + "/qualification-provenance"
	cases := map[string]struct {
		mutate func(f *applyFixture)
		object string
		reason string
	}{
		"qualified, no owner": {mutate: func(*applyFixture) {}},
		"empty lane":          {mutate: func(f *applyFixture) { os.RemoveAll(f.host(laneDir)); f.mkdir(laneDir, 0700, 0, gid) }},
		"no provenance":       {mutate: func(f *applyFixture) { os.RemoveAll(f.host(prov)) }},
		"unknown lane child":  {mutate: func(f *applyFixture) { f.mkdir(laneDir+"/extra", 0700, 0, gid) }, object: laneDir + "/extra", reason: ReasonRetainedShape},
		"runs not empty":      {mutate: func(f *applyFixture) { f.write(laneDir+"/runs/x", nil, 0600, 0, gid) }, object: laneDir + "/runs", reason: ReasonRetainedShape},
		"lane mode 0750":      {mutate: func(f *applyFixture) { os.Chmod(f.host(laneDir), 0750) }, object: laneDir, reason: ReasonRetainedShape},
		"lane foreign owner":  {mutate: func(f *applyFixture) { os.Chown(f.host(laneDir), int(serviceinstall.UID), gid) }, object: laneDir, reason: ReasonRetainedShape},
		"lane other group":    {mutate: func(f *applyFixture) { os.Chown(f.host(laneDir), 0, 1000) }, object: laneDir, reason: ReasonRetainedShape},
		"operations mode":     {mutate: func(f *applyFixture) { os.Chmod(f.host(laneDir+"/operations"), 0755) }, object: laneDir + "/operations", reason: ReasonRetainedShape},
		"record readable":     {mutate: func(f *applyFixture) { os.Chmod(f.host(laneDir+"/operations/"+dvQualA+".receipt.json"), 0644) }, object: laneDir + "/operations/" + dvQualA + ".receipt.json", reason: ReasonRetainedShape},
		"record foreign owner": {mutate: func(f *applyFixture) {
			os.Chown(f.host(laneDir+"/operations/"+dvQualA+".receipt.json"), int(serviceinstall.UID), gid)
		}, object: laneDir + "/operations/" + dvQualA + ".receipt.json", reason: ReasonRetainedShape},
		"record hard link": {mutate: func(f *applyFixture) {
			os.Link(f.host(laneDir+"/operations/"+dvQualA+".receipt.json"), f.host(fxData+"/runtime-other-link"))
		}, object: laneDir + "/operations/" + dvQualA + ".receipt.json", reason: ReasonRetainedShape},
		"subdirectory in operations": {mutate: func(f *applyFixture) { f.mkdir(laneDir+"/operations/x", 0700, 0, gid) }, object: laneDir + "/operations/x", reason: ReasonRetainedShape},
		"symlink in lane": {mutate: func(f *applyFixture) {
			os.Symlink("/etc/shadow", f.host(laneDir+"/operations/"+dvQualB+".link"))
		}, object: laneDir + "/operations/" + dvQualB + ".link", reason: ReasonSymlink},
		"provenance mode":         {mutate: func(f *applyFixture) { os.Chmod(f.host(prov), 0755) }, object: prov, reason: ReasonRetainedShape},
		"provenance subdirectory": {mutate: func(f *applyFixture) { f.mkdir(prov+"/"+dvCapture, 0700, 0, 0) }, object: prov + "/" + dvCapture, reason: ReasonRetainedShape},
		// A root child only the reader's content checks attribute keeps
		// inventory_request_required; with a request the reader decides it.
		"reader-only child": {mutate: func(f *applyFixture) { f.mkdir(laneWS+"/snapshot-exports", 0700, 0, 0) }, object: laneWS + "/snapshot-exports", reason: ReasonInventoryRequired},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newApplyFixture(t, applyOptions{workspace: true})
			drillTwoWorkspace(f.fixture)
			os.RemoveAll(f.host(laneWS + "/fleet/" + dvOwner))
			os.Remove(f.host(laneWS + "/fleet/" + dvOwner + ".json"))
			c.mutate(f)
			p := dvBuild(f, WorkloadTeardownCompleted)
			if c.reason == "" {
				dvAssertRetained(t, p, "owners 0 (completed deletes 0, loss accepted 0)")
				return
			}
			if p.Applicable || !hasUnattributed(p, c.object, c.reason) {
				t.Fatalf("want %s %s, got %+v", c.object, c.reason, p.Unattributed)
			}
			if _, ok := objectOf(p, laneWS); ok {
				t.Fatal("refused workspace still attributed")
			}
		})
	}
}

// P4b: the owner rule, crossed with the decision record's attestation.
func TestPlanDrainVerifiedOwnerMatrix(t *testing.T) {
	owner := laneWS + "/fleet/" + dvOwner
	dels := owner + "/persistent-deletions/"
	rewrite := func(f *applyFixture, edit func(*hostruntime.DeleteReceipt)) {
		r := dvReceipt(dvOwner)
		edit(&r)
		b := dvJSON(f.t, r)
		os.WriteFile(f.host(dels+dvOwner+".intent.json"), b, 0600)
		os.WriteFile(f.host(dels+dvOwner+".receipt.json"), b, 0600)
	}
	cases := map[string]struct {
		mutate  func(f *applyFixture)
		deleted bool
	}{
		"completed delete": {mutate: func(*applyFixture) {}, deleted: true},
		"retired route copy": {mutate: func(f *applyFixture) {
			f.mkdir(owner+"/"+hostruntime.FleetRetiredRouteFamily, 0700, 0, 0)
			os.Rename(f.host(laneWS+"/fleet/"+dvOwner+".json"), f.host(owner+"/"+hostruntime.FleetRetiredRouteFamily+"/"+dvOwner+".json"))
		}, deleted: true},
		"empty persistent-disks": {mutate: func(f *applyFixture) { f.mkdir(owner+"/persistent-disks", 0700, 0, 0) }, deleted: true},
		"stopped, not deleted": {mutate: func(f *applyFixture) {
			os.RemoveAll(f.host(owner + "/persistent-deletions"))
			f.mkdir(owner+"/persistent-disks", 0700, 0, 0)
			f.mkdir(owner+"/persistent-disks/"+dvOwner, 0700, 0, 0)
		}},
		"disks remain": {mutate: func(f *applyFixture) {
			f.mkdir(owner+"/persistent-disks", 0700, 0, 0)
			f.mkdir(owner+"/persistent-disks/"+dvOwner, 0700, 0, 0)
		}},
		"intent only": {mutate: func(f *applyFixture) { os.Remove(f.host(dels + dvOwner + ".receipt.json")) }},
		"empty deletions": {mutate: func(f *applyFixture) {
			os.Remove(f.host(dels + dvOwner + ".receipt.json"))
			os.Remove(f.host(dels + dvOwner + ".intent.json"))
		}},
		"torn receipt": {mutate: func(f *applyFixture) { os.WriteFile(f.host(dels+dvOwner+".receipt.json"), nil, 0600) }},
		"receipt differs": {mutate: func(f *applyFixture) {
			r := dvReceipt(dvOwner)
			r.DeletedAt = r.DeletedAt.Add(time.Second)
			os.WriteFile(f.host(dels+dvOwner+".receipt.json"), dvJSON(f.t, r), 0600)
		}},
		"non-canonical": {mutate: func(f *applyFixture) {
			b := append(dvJSON(f.t, dvReceipt(dvOwner)), '\n')
			os.WriteFile(f.host(dels+dvOwner+".intent.json"), b, 0600)
			os.WriteFile(f.host(dels+dvOwner+".receipt.json"), b, 0600)
		}},
		"invalid receipt": {mutate: func(f *applyFixture) { rewrite(f, func(r *hostruntime.DeleteReceipt) { r.DisksRemoved = false }) }},
		"other command": {mutate: func(f *applyFixture) {
			rewrite(f, func(r *hostruntime.DeleteReceipt) { r.CommandSHA256 = strings.Repeat("f", 64) })
		}},
		"other profile": {mutate: func(f *applyFixture) {
			rewrite(f, func(r *hostruntime.DeleteReceipt) { r.ProfileSHA256 = strings.Repeat("f", 64) })
		}},
		"deleted before stop": {mutate: func(f *applyFixture) {
			rewrite(f, func(r *hostruntime.DeleteReceipt) { r.DeletedAt = dvStarted.Add(time.Minute) })
		}},
		"head is another operation": {mutate: func(f *applyFixture) {
			other := "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1"
			r := dvReceipt(other)
			b := dvJSON(f.t, r)
			os.Remove(f.host(dels + dvOwner + ".intent.json"))
			os.Remove(f.host(dels + dvOwner + ".receipt.json"))
			f.write(dels+other+".intent.json", b, 0600, 0, 0)
			f.write(dels+other+".receipt.json", b, 0600, 0, 0)
			f.write(owner+"/persistent/"+other+".stopped.json", dvJSON(f.t, dvStopped(other)), 0600, 0, 0)
			f.write(laneWS+"/fleet/"+other+".json", dvJSON(f.t, map[string]string{"owner": dvOwner, "operation_id": other, "command_sha256": dvCommand}), 0600, 0, 0)
		}},
		"two pairs": {mutate: func(f *applyFixture) {
			b := dvJSON(f.t, dvReceipt(dvDelete))
			f.write(dels+dvDelete+".intent.json", b, 0600, 0, 0)
		}},
		"stop record missing": {mutate: func(f *applyFixture) { os.Remove(f.host(owner + "/persistent/" + dvOwner + ".stopped.json")) }},
		"receipt for another operation": {mutate: func(f *applyFixture) {
			rewrite(f, func(r *hostruntime.DeleteReceipt) { r.OriginalOperationID = "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1" })
		}},
		"stop of another operation": {mutate: func(f *applyFixture) {
			os.WriteFile(f.host(owner+"/persistent/"+dvOwner+".stopped.json"), dvJSON(f.t, dvStopped("e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1")), 0600)
		}},
		"route of another command": {mutate: func(f *applyFixture) {
			os.WriteFile(f.host(laneWS+"/fleet/"+dvOwner+".json"), dvJSON(f.t, map[string]string{"owner": dvOwner, "operation_id": dvOwner, "command_sha256": strings.Repeat("f", 64)}), 0600)
		}},
		"route of another operation": {mutate: func(f *applyFixture) {
			os.WriteFile(f.host(laneWS+"/fleet/"+dvOwner+".json"), dvJSON(f.t, map[string]string{"owner": dvOwner, "operation_id": "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1", "command_sha256": dvCommand}), 0600)
		}},
		"deletions other group": {mutate: func(f *applyFixture) { os.Chown(f.host(owner+"/persistent-deletions"), 0, 1000) }},
		"deletions owner group": {mutate: func(f *applyFixture) { os.Chown(f.host(owner+"/persistent-deletions"), 0, int(serviceinstall.GID)) }, deleted: true},
		"stop of another command": {mutate: func(f *applyFixture) {
			s := dvStopped(dvOwner)
			s.CommandSHA256 = strings.Repeat("f", 64)
			os.WriteFile(f.host(owner+"/persistent/"+dvOwner+".stopped.json"), dvJSON(f.t, s), 0600)
		}},
		"stop not cleanup-verified": {mutate: func(f *applyFixture) {
			s := dvStopped(dvOwner)
			s.Evidence.CleanupVerified = false
			os.WriteFile(f.host(owner+"/persistent/"+dvOwner+".stopped.json"), dvJSON(f.t, s), 0600)
		}},
		"route missing": {mutate: func(f *applyFixture) { os.Remove(f.host(laneWS + "/fleet/" + dvOwner + ".json")) }},
		"route other owner": {mutate: func(f *applyFixture) {
			os.WriteFile(f.host(laneWS+"/fleet/"+dvOwner+".json"), dvJSON(f.t, map[string]string{"owner": dvDelete, "operation_id": dvOwner, "command_sha256": dvCommand}), 0600)
		}},
		"record mode 0644": {mutate: func(f *applyFixture) { os.Chmod(f.host(dels+dvOwner+".receipt.json"), 0644) }},
		"record foreign owner": {mutate: func(f *applyFixture) {
			os.Chown(f.host(dels+dvOwner+".receipt.json"), int(serviceinstall.UID), int(serviceinstall.GID))
		}},
		"record hard link": {mutate: func(f *applyFixture) {
			os.Link(f.host(dels+dvOwner+".receipt.json"), f.host(fxData+"/runtime-other-link"))
		}},
		"deletions mode":    {mutate: func(f *applyFixture) { os.Chmod(f.host(owner+"/persistent-deletions"), 0750) }},
		"ordinary cleanup":  {mutate: func(f *applyFixture) { f.mkdir(owner+"/ordinary-resume-cleanups", 0700, 0, 0) }},
		"owner foreign uid": {mutate: func(f *applyFixture) { os.Chown(f.host(owner), int(serviceinstall.UID), int(serviceinstall.GID)) }},
	}
	for name, c := range cases {
		for _, workload := range []string{WorkloadTeardownCompleted, "none", WorkloadTeardownAcceptedLoss} {
			t.Run(name+"/"+workload, func(t *testing.T) {
				f := newApplyFixture(t, applyOptions{workspace: true})
				drillTwoWorkspace(f.fixture)
				c.mutate(f)
				p := dvBuild(f, workload)
				switch {
				case c.deleted:
					dvAssertRetained(t, p, "owners 1 (completed deletes 1, loss accepted 0)")
				case workload == WorkloadTeardownAcceptedLoss:
					dvAssertRetained(t, p, "owners 1 (completed deletes 0, loss accepted 1)")
				default:
					if p.Applicable || !hasUnattributed(p, owner, ReasonOwnerNotDeleted) {
						t.Fatalf("want %s %s, got %+v", owner, ReasonOwnerNotDeleted, p.Unattributed)
					}
				}
			})
		}
	}
}

// With a request, the reader decides a workspace with owners, and a root
// child only its content checks attribute; without owners or such a child
// the request is not needed and not read.
func TestPlanDrainVerifiedRequestStillRead(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(f *applyFixture)
		reads  bool
	}{
		"owner": {mutate: func(*applyFixture) {}, reads: true},
		"reader-only child": {mutate: func(f *applyFixture) {
			os.RemoveAll(f.host(laneWS + "/fleet/" + dvOwner))
			os.Remove(f.host(laneWS + "/fleet/" + dvOwner + ".json"))
			f.mkdir(laneWS+"/snapshot-exports", 0700, 0, 0)
		}, reads: true},
		"lane only": {mutate: func(f *applyFixture) {
			os.RemoveAll(f.host(laneWS + "/fleet/" + dvOwner))
			os.Remove(f.host(laneWS + "/fleet/" + dvOwner + ".json"))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newApplyFixture(t, applyOptions{workspace: true})
			drillTwoWorkspace(f.fixture)
			c.mutate(f)
			read := 0
			q := hostruntime.RecoveryInventoryRequest{FleetProfile: hostruntime.Profile{Workspace: laneWS}}
			f.env.InventoryRequest, f.env.InventoryRequestSHA256 = &q, strings.Repeat("c", 64)
			f.env.Inventory = func(context.Context, hostruntime.RecoveryInventoryRequest) (hostruntime.RecoveryGraph, error) {
				read++
				return hostruntime.RecoveryGraph{}, &hostruntime.RecoveryInventoryRefusal{Reason: "reader_said_no", Path: "x"}
			}
			p := dvBuild(f, WorkloadTeardownCompleted)
			if c.reads != (read == 1) {
				t.Fatal("reader calls", read)
			}
			if c.reads && !hasUnattributed(p, laneWS+"/x", "reader_said_no") {
				t.Fatal("reader refusal not kept", p.Unattributed)
			}
			if !c.reads {
				dvAssertRetained(t, p, "owners 0")
			}
		})
	}
}

// Apply on the drill 2 shape archives only the install objects, leaves the
// workspace byte-identical, retains it in the receipt, and leaves no path
// that would make a fresh service-apply refuse or replay.
func TestApplyDrainVerifiedDrillTwo(t *testing.T) {
	privateTempRoot(t)
	f := newApplyFixture(t, applyOptions{workspace: true})
	f.env.Drain = serviceinstall.VerifyRuntimeWorkspaceDrained
	drillTwoWorkspace(f.fixture)
	f.replan()
	dvAssertRetained(t, f.plan, "owners 1 (completed deletes 1, loss accepted 0)")
	before := outsideSnapshot(t, f.root, f.planned())
	ws := outsideSnapshot(t, f.host(laneWS), nil)
	r, err := f.apply()
	if err != nil || r.Status != StatusApplied {
		t.Fatal(r.Status, err)
	}
	f.assertApplied(r, before)
	if outsideSnapshot(t, f.host(laneWS), nil) != ws {
		t.Fatal("apply changed the workspace")
	}
	retained := false
	for _, x := range r.Receipt.Retained {
		retained = retained || x.Object == laneWS
	}
	if !retained {
		t.Fatal("receipt does not retain the workspace", r.Receipt.Retained)
	}
	for _, path := range serviceinstall.TeardownReinstallPaths(f.ip) {
		if _, err := os.Lstat(f.host(path)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("a fresh service-apply would refuse: path left", path)
		}
	}
	if _, err := Verify(context.Background(), f.env, mustRead(t, f.host(r.ReceiptPath))); err != nil {
		t.Fatal("verify", err)
	}
	// The retained workspace still passes the installer's drain verifier,
	// which a fresh service-apply runs before installing over it.
	profile := hostruntime.Profile{Workspace: f.host(laneWS)}
	if err := serviceinstall.VerifyRuntimeWorkspaceDrained(context.Background(), profile); err != nil {
		t.Fatal("retained workspace no longer drained", err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Any change to the workspace after review refuses apply with plan_changed,
// even one that keeps every shape (the tree digest), and changes nothing.
func TestApplyDrainVerifiedChanged(t *testing.T) {
	gid := int(serviceinstall.GID)
	dels := laneWS + "/fleet/" + dvOwner + "/persistent-deletions/"
	for name, mutate := range map[string]func(f *applyFixture){
		"qualification record added": func(f *applyFixture) {
			f.write(laneDir+"/operations/f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0.receipt.json", []byte("{}"), 0600, 0, gid)
		},
		"receipt rewritten with the same bytes": func(f *applyFixture) {
			b := mustRead(f.t, f.host(dels+dvOwner+".receipt.json"))
			os.WriteFile(f.host(dels+dvOwner+".receipt.json"), b, 0600)
		},
		"provenance chmod and back": func(f *applyFixture) {
			p := f.host(laneWS + "/qualification-provenance/" + dvCapture + ".capture.json")
			os.Chmod(p, 0400)
			os.Chmod(p, 0600)
		},
		"lane replaced": func(f *applyFixture) {
			os.Rename(f.host(laneDir), f.host("/var/lib/other/moved"))
			f.mkdir(laneDir, 0700, 0, gid)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newApplyFixture(t, applyOptions{workspace: true})
			drillTwoWorkspace(f.fixture)
			f.replan()
			time.Sleep(10 * time.Millisecond) // a distinct change time
			mutate(f)
			before := treeSnapshot(t, f.root)
			if _, err := Apply(context.Background(), f.env, f.applyInput()); refusal(err) != RefusalPlanChanged {
				t.Fatal(err)
			}
			if treeSnapshot(t, f.root) != before {
				t.Fatal("refused apply changed the tree")
			}
		})
	}
}

// The T6 rule in code: a drain-verified object is never purgeable, and a
// plan that would act on it (or on an ancestor) is refused by Decode.
func TestDrainVerifiedNeverPurged(t *testing.T) {
	for _, c := range []struct {
		o    Object
		want bool
	}{
		{Object{Disposition: DispositionArchive}, true},
		{Object{Disposition: DispositionRetain}, false},
		{Object{Disposition: DispositionArchive, Attribution: AttributionDrainVerifiedRetained}, false},
		{Object{Disposition: DispositionRetain, Attribution: AttributionDrainVerifiedRetained}, false},
	} {
		if PurgeMayRemove(c.o) != c.want {
			t.Fatal("PurgeMayRemove", c.o, c.want)
		}
	}
	f := newApplyFixture(t, applyOptions{workspace: true})
	drillTwoWorkspace(f.fixture)
	f.replan()
	reseal := func(edit func(p *Plan)) error {
		p := f.plan
		p.Objects = append([]Object(nil), f.plan.Objects...)
		p.Actions = append([]Action(nil), f.plan.Actions...)
		p.Retained = append([]Retained(nil), f.plan.Retained...)
		edit(&p)
		p.Digest = p.digest()
		b, err := json.MarshalIndent(p, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		_, err = Decode(append(b, '\n'))
		return err
	}
	if err := reseal(func(*Plan) {}); err != nil {
		t.Fatal("unchanged plan refused", err)
	}
	for name, edit := range map[string]func(p *Plan){
		"archive the workspace": func(p *Plan) {
			p.Actions = append(p.Actions, Action{Step: len(p.Actions) + 1, Kind: ActionArchive, Object: laneWS, Disposition: DispositionArchive})
		},
		"archive an ancestor": func(p *Plan) {
			p.Actions = append(p.Actions, Action{Step: len(p.Actions) + 1, Kind: ActionArchive, Object: fxData, Disposition: DispositionArchive})
		},
		"archive inside": func(p *Plan) {
			p.Actions = append(p.Actions, Action{Step: len(p.Actions) + 1, Kind: ActionArchive, Object: laneDir + "/operations", Disposition: DispositionArchive})
		},
		"disposition archive": func(p *Plan) {
			for i := range p.Objects {
				if p.Objects[i].Path == laneWS {
					p.Objects[i].Disposition = DispositionArchive
				}
			}
		},
		"not listed as retained": func(p *Plan) {
			var kept []Retained
			for _, r := range p.Retained {
				if r.Object != laneWS {
					kept = append(kept, r)
				}
			}
			p.Retained = kept
		},
	} {
		if err := reseal(edit); err == nil {
			t.Fatal("Decode accepted", name)
		}
	}
}
