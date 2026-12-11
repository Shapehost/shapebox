//go:build linux

package nodeteardown

import (
	"context"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// R8 fresh-install drill: a node install with a smoke profile failed at
// service-apply after the helper's first start had created the
// qualification lane directory; the node never enrolled. Before this rule
// the no-owner workspace branch refused that directory with
// inventory_request_required, and no input could make the plan applicable.

const (
	laneWS   = fxData + "/runtime"
	laneDir  = laneWS + "/qualification"
	laneOpID = "0123456789abcdef0123456789abcdef"
)

// helperFirstStart lays out what the helper's first start leaves in the
// workspace of a never-enrolled install: the fleet root, the base profile
// and the empty qualification lane, created by root with the helper unit's
// group (User=root, Group=61002).
func helperFirstStart(f *fixture) {
	gid := int(serviceinstall.GID)
	f.mkdir(laneWS, 0700, 0, 0)
	f.mkdir(laneWS+"/fleet", 0700, 0, gid)
	f.write(laneWS+"/runtime-base-profile.json", []byte("{}"), 0600, 0, gid)
	f.mkdir(laneDir, 0700, 0, gid)
}

func TestPlanNeverEnrolledQualificationLane(t *testing.T) {
	gid := int(serviceinstall.GID)
	cases := map[string]struct {
		mutate   func(f *fixture)
		enrolled bool
		object   string
		reason   string
	}{
		"helper first start": {mutate: func(*fixture) {}},
		"extra file": {mutate: func(f *fixture) {
			f.write(laneDir+"/stray", []byte("x"), 0600, 0, gid)
		}, object: laneDir, reason: ReasonQualificationLaneNotInitial},
		"empty hidden file": {mutate: func(f *fixture) {
			f.write(laneDir+"/.keep", nil, 0600, 0, gid)
		}, object: laneDir, reason: ReasonQualificationLaneNotInitial},
		"accepted qualification record": {mutate: func(f *fixture) {
			f.mkdir(laneDir+"/operations", 0700, 0, gid)
			f.write(laneDir+"/operations/"+laneOpID+".receipt.json", []byte("{}"), 0600, 0, gid)
		}, object: laneDir, reason: ReasonQualificationLaneNotInitial},
		"empty runs directory": {mutate: func(f *fixture) {
			f.mkdir(laneDir+"/runs", 0700, 0, gid)
		}, object: laneDir, reason: ReasonQualificationLaneNotInitial},
		// Two entries: the emptiness read must not treat a short read as empty.
		"two empty directories": {mutate: func(f *fixture) {
			f.mkdir(laneDir+"/operations", 0700, 0, gid)
			f.mkdir(laneDir+"/runs", 0700, 0, gid)
		}, object: laneDir, reason: ReasonQualificationLaneNotInitial},
		"foreign owner": {mutate: func(f *fixture) {
			os.Chown(f.host(laneDir), int(serviceinstall.UID), gid)
		}, object: laneDir, reason: ReasonQualificationLaneNotInitial},
		"root group": {mutate: func(f *fixture) {
			os.Chown(f.host(laneDir), 0, 0)
		}, object: laneDir, reason: ReasonQualificationLaneNotInitial},
		"other group": {mutate: func(f *fixture) {
			os.Chown(f.host(laneDir), 0, 1000)
		}, object: laneDir, reason: ReasonQualificationLaneNotInitial},
		"mode 0750": {mutate: func(f *fixture) {
			os.Chmod(f.host(laneDir), 0750)
		}, object: laneDir, reason: ReasonQualificationLaneNotInitial},
		"setgid": {mutate: func(f *fixture) {
			syscall.Chmod(f.host(laneDir), 02700)
		}, object: laneDir, reason: ReasonQualificationLaneNotInitial},
		"lane is a file": {mutate: func(f *fixture) {
			os.Remove(f.host(laneDir))
			f.write(laneDir, nil, 0600, 0, gid)
		}, object: laneDir, reason: ReasonQualificationLaneNotInitial},
		"lane symlink": {mutate: func(f *fixture) {
			os.Remove(f.host(laneDir))
			os.Symlink("/etc", f.host(laneDir))
		}, object: laneDir, reason: ReasonSymlink},
		"symlink inside": {mutate: func(f *fixture) {
			os.Symlink("/etc/shadow", f.host(laneDir+"/runs"))
		}, object: laneDir + "/runs", reason: ReasonSymlink},
		"fifo inside": {mutate: func(f *fixture) {
			syscall.Mkfifo(f.host(laneDir+"/runs"), 0600)
		}, object: laneDir + "/runs", reason: ReasonContentSpecial},
		// A sibling the first start does not create keeps its refusal.
		"provenance sibling": {mutate: func(f *fixture) {
			f.mkdir(laneWS+"/qualification-provenance", 0700, 0, gid)
		}, object: laneWS + "/qualification-provenance", reason: ReasonInventoryRequired},
		// An owner is attributed only as a completed machine delete (P4,
		// drain_verified_linux_test.go); a bare owner directory is not.
		"owner present": {mutate: func(f *fixture) {
			f.mkdir(laneWS+"/fleet/"+laneOpID, 0700, 0, gid)
		}, object: laneWS + "/fleet/" + laneOpID, reason: ReasonOwnerNotDeleted},
		// An enrolled node's lane is attributed by the drain-verified rule
		// (P4a), not by this one: see the enrolled branch below.
		"enrolled": {mutate: func(*fixture) {}, enrolled: true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, fixtureOptions{workspace: true})
			if c.enrolled {
				f.complete()
				f.enroll(fxNodeID)
			} else {
				f.intent()
			}
			helperFirstStart(f)
			c.mutate(f)
			p := f.mustBuild()
			if c.reason != "" {
				if p.Applicable || !hasUnattributed(p, c.object, c.reason) {
					t.Fatalf("want %s %s, got %+v", c.object, c.reason, p.Unattributed)
				}
				if _, ok := objectOf(p, laneDir); ok {
					t.Fatal("refused lane still attributed")
				}
				return
			}
			if c.enrolled {
				o, ok := objectOf(p, laneDir)
				if !p.Applicable || p.CP.Enrollment != EnrollmentEnrolled || !ok || o.Attribution != AttributionDrainVerifiedRetained {
					t.Fatalf("enrolled lane not drain-verified: %+v %+v", o, p.Unattributed)
				}
				return
			}
			if !p.Applicable || p.CP.Enrollment != EnrollmentNeverEnrolled {
				t.Fatalf("drill shape not applicable: %+v", p.Unattributed)
			}
			w, ok := objectOf(p, laneWS)
			if !ok || w.Class != ClassRuntime || w.Disposition != DispositionRetain {
				t.Fatalf("workspace not retained R: %+v", w)
			}
			o, ok := objectOf(p, laneDir)
			st := f.stat(laneDir)
			if !ok || o.Class != ClassRuntime || o.Disposition != DispositionRetain || o.State != "present" || o.Identity == nil ||
				o.Identity.Inode != st.Ino || o.Identity.Mode != 0700 || o.Identity.UID != 0 || o.Identity.GID != serviceinstall.GID {
				t.Fatalf("lane not bound: %+v", o)
			}
			for _, a := range p.Actions {
				if strings.HasPrefix(a.Object, laneWS) {
					t.Fatal("teardown acts on the workspace", a)
				}
			}
		})
	}
}

// The drill shape end to end: the plan binds the ticket cancellation,
// apply archives the install journal under its anchor and leaves the
// workspace (with the lane) exactly as it was, and verify accepts the
// receipt. A lane that changes after review refuses apply.
func TestApplyNeverEnrolledQualificationLane(t *testing.T) {
	f := newApplyFixture(t, applyOptions{intentOnly: true, workspace: true})
	helperFirstStart(f.fixture)
	f.replan()
	if f.plan.CP.Binding != BindingTicketCancellation {
		t.Fatal(f.plan.CP)
	}
	if _, ok := objectOf(f.plan, laneDir); !ok {
		t.Fatal("lane not in plan")
	}
	before := outsideSnapshot(t, f.root, f.planned())
	r, err := f.apply()
	if err != nil || r.Status != StatusApplied {
		t.Fatal(r.Status, err)
	}
	f.assertApplied(r, before)
	if len(r.Receipt.Archived) != 1 || r.Receipt.Archived[0].From != fxData+"/service-install" || len(r.Receipt.Anchors) != 1 {
		t.Fatalf("%+v %+v", r.Receipt.Archived, r.Receipt.Anchors)
	}
	retained := false
	for _, x := range r.Receipt.Retained {
		retained = retained || x.Object == laneWS
	}
	if !retained {
		t.Fatal("receipt does not retain the workspace", r.Receipt.Retained)
	}
}

func TestApplyNeverEnrolledQualificationLaneChanged(t *testing.T) {
	for name, mutate := range map[string]func(f *applyFixture){
		"record added": func(f *applyFixture) {
			f.write(laneDir+"/stray", []byte("x"), 0600, 0, int(serviceinstall.GID))
		},
		// Same shape, another inode: only the bound identity tells.
		"lane replaced": func(f *applyFixture) {
			os.Rename(f.host(laneDir), f.host("/var/lib/other/moved"))
			f.mkdir(laneDir, 0700, 0, int(serviceinstall.GID))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newApplyFixture(t, applyOptions{intentOnly: true, workspace: true})
			helperFirstStart(f.fixture)
			f.replan()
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

// A record for the enrolled shape never binds to a never-enrolled host.
func TestPlanNeverEnrolledQualificationLaneEnrolledDecision(t *testing.T) {
	f := newApplyFixture(t, applyOptions{intentOnly: true, workspace: true})
	helperFirstStart(f.fixture)
	f.decision.Enrollment, f.decision.NodeID, f.decision.WorkloadTeardown = EnrollmentEnrolled, fxNodeID, WorkloadTeardownCompleted
	f.decision.TicketID, f.decision.ReservedNodeID, f.decision.TicketCancellation = "", "", ""
	d := f.decision
	if _, err := Build(context.Background(), f.env, f.input(&d)); refusal(err) != RefusalDecisionMismatch {
		t.Fatal(err)
	}
}
