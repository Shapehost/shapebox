//go:build linux

package nodeteardown

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

const (
	fxBootB   = "11111111-89ab-cdef-0123-456789abcdef"
	fxFSUUIDB = "9f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
)

func refusalPath(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Path
	}
	return ""
}

// rebooted: the boot ID and the mount ID changed, the filesystem did not
// (the R8 drill: mount ID 59 at install, 48 after the reboot).
func rebooted(h *HostFacts) { h.BootID, h.MountID = fxBootB, "48" }

// The planner compares the install plan's snapshot, possibly of an earlier
// boot, with the live host (R8 drill P3).
func TestPlanHostIdentityAcrossReboot(t *testing.T) {
	for name, c := range map[string]struct {
		legacy       bool
		edit         func(*HostFacts)
		reason, path string
	}{
		"same boot, same mount":                {false, func(*HostFacts) {}, "", ""},
		"new boot, same filesystem, new mount": {false, rebooted, "", ""},
		"new boot, other filesystem UUID":      {false, func(h *HostFacts) { rebooted(h); h.FilesystemUUID = fxFSUUIDB }, RefusalHostChanged, installer.IdentityFilesystem},
		"same boot, other mount":               {false, func(h *HostFacts) { h.MountID = "48" }, RefusalHostChanged, installer.IdentityMount},
		"filesystem UUID unreadable":           {false, func(h *HostFacts) { rebooted(h); h.FilesystemUUID = "" }, RefusalObservationFailed, "host"},
		"other machine":                        {false, func(h *HostFacts) { h.MachineIDHash = strings.Repeat("e", 64) }, RefusalHostChanged, installer.IdentityMachine},
		// An install plan written before the UUID was recorded: the mount
		// ID still binds in every boot (fail closed; reinstall to fix).
		"legacy install plan, same mount":                 {true, func(*HostFacts) {}, "", ""},
		"legacy install plan, new boot, new mount":        {true, rebooted, RefusalHostChanged, installer.IdentityMount},
		"legacy install plan, new boot, same mount ID":    {true, func(h *HostFacts) { h.BootID = fxBootB }, "", ""},
		"legacy install plan, filesystem UUID unreadable": {true, func(h *HostFacts) { h.FilesystemUUID = "" }, RefusalObservationFailed, "host"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, fixtureOptions{})
			if c.legacy {
				p := f.ip
				p.Snapshot.BootID, p.Snapshot.FilesystemUUID = "", ""
				f.ip = serviceinstall.SealPlan(p)
				if err := serviceinstall.ValidatePlan(f.ip); err != nil {
					t.Fatal(err)
				}
			}
			f.intent()
			h := HostFacts{MachineIDHash: fxMachine, BootID: fxBoot, Hostname: "td-host", MountID: "42", FilesystemUUID: fxFSUUID}
			c.edit(&h)
			f.env.Facts = func(context.Context, serviceinstall.Plan) (HostFacts, error) { return h, nil }
			before := treeSnapshot(t, f.root)
			p, err := f.build()
			if refusalOf(err) != c.reason || refusalPath(err) != c.path {
				t.Fatalf("got %v, want %q (%s)", err, c.reason, c.path)
			}
			if treeSnapshot(t, f.root) != before {
				t.Fatal("the planner changed the tree")
			}
			if err == nil && (p.Host.BootID != h.BootID || p.Host.MountID != h.MountID || p.Host.FilesystemUUID != h.FilesystemUUID) {
				t.Fatalf("plan host %+v is not the live host %+v", p.Host, h)
			}
		})
	}
}

// Apply re-derives the plan: after a reboot the plan's boot and mount ID are
// no longer the host's, so a fresh apply refuses with plan_changed (plan
// again), not host_changed, and writes nothing.
func TestApplyAfterRebootNeedsNewPlan(t *testing.T) {
	f := newApplyFixture(t, applyOptions{})
	f.facts(rebooted)
	before := treeSnapshot(t, f.root)
	if _, err := f.apply(); refusal(err) != RefusalPlanChanged {
		t.Fatal(err)
	}
	if treeSnapshot(t, f.root) != before || len(f.calls) != 0 {
		t.Fatal("refused apply changed something", f.calls)
	}
	f.replan()
	before = outsideSnapshot(t, f.root, f.planned())
	r, err := f.apply()
	if err != nil || r.Status != StatusApplied || r.Receipt.Host.BootID != fxBootB || r.Receipt.Host.FilesystemUUID != fxFSUUID {
		t.Fatal(r.Status, err)
	}
	f.assertApplied(r, before)
}

// An apply interrupted by a crash and resumed after a reboot (the journal is
// committed, so the plan is not re-derived): the same filesystem resumes, a
// different one refuses before any step.
func TestApplyResumeAcrossReboot(t *testing.T) {
	points := faultPoints(t, applyOptions{})
	var point string
	for _, p := range points {
		if strings.HasPrefix(p, "step:") {
			point = p
			break
		}
	}
	if point == "" {
		t.Fatal("no step fault point", points)
	}
	for name, c := range map[string]struct {
		edit         func(*HostFacts)
		reason, path string
	}{
		"same filesystem":  {rebooted, "", ""},
		"other filesystem": {func(h *HostFacts) { rebooted(h); h.FilesystemUUID = fxFSUUIDB }, RefusalHostChanged, installer.IdentityFilesystem},
		"other hostname":   {func(h *HostFacts) { rebooted(h); h.Hostname = "td-other" }, RefusalHostChanged, "hostname"},
		"UUID unreadable":  {func(h *HostFacts) { rebooted(h); h.FilesystemUUID = "" }, RefusalObservationFailed, "host"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newApplyFixture(t, applyOptions{})
			before := outsideSnapshot(t, f.root, f.planned())
			f.env.Fault = func(p string) error {
				if p == point {
					return errCrash
				}
				return nil
			}
			if _, err := f.apply(); !errors.Is(err, errCrash) {
				t.Fatal("crash not reached", err)
			}
			f.env.Fault = nil
			f.facts(c.edit)
			calls := len(f.calls)
			r, err := f.apply()
			if c.reason == "" {
				if err != nil || r.Status != StatusApplied || r.Receipt.Host != f.plan.Host {
					t.Fatal(r.Status, err)
				}
				f.assertApplied(r, before)
				return
			}
			if refusal(err) != c.reason || refusalPath(err) != c.path || len(f.calls) != calls {
				t.Fatalf("got %v, want %q (%s); calls %v", err, c.reason, c.path, f.calls[calls:])
			}
		})
	}
}
