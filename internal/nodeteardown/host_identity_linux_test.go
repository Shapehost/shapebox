//go:build linux

package nodeteardown

import (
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
func rebooted(h *liveHost) { h.BootID, h.MountID = fxBootB, "48" }

// renumbered: rebooted, and the DATA device came back with another st_dev
// (INS-43: a dm, NVMe or SCSI minor assigned in another probe order).
func renumbered(h *liveHost) { rebooted(h); h.Renumbered = true }

// The planner compares the install plan's snapshot, possibly of an earlier
// boot, with the live host (R8 drill P3).
func TestPlanHostIdentityAcrossReboot(t *testing.T) {
	for name, c := range map[string]struct {
		legacy       bool
		edit         func(*liveHost)
		reason, path string
	}{
		"same boot, same mount":                {false, func(*liveHost) {}, "", ""},
		"new boot, same filesystem, new mount": {false, rebooted, "", ""},
		"new boot, other filesystem UUID":      {false, func(h *liveHost) { rebooted(h); h.FilesystemUUID = fxFSUUIDB }, RefusalHostChanged, installer.IdentityFilesystem},
		"same boot, other mount":               {false, func(h *liveHost) { h.MountID = "48" }, RefusalHostChanged, installer.IdentityMount},
		"filesystem UUID unreadable":           {false, func(h *liveHost) { rebooted(h); h.FilesystemUUID = "" }, RefusalObservationFailed, "host"},
		"other machine":                        {false, func(h *liveHost) { h.MachineIDHash = strings.Repeat("e", 64) }, RefusalHostChanged, installer.IdentityMachine},
		// A renumbered DATA device (INS-43 S1): st_dev binds only in the
		// boot the snapshot was taken in; across boots the UUID read on the
		// planner's DATA descriptor and the inode decide.
		"new boot, renumbered DATA device":             {false, renumbered, "", ""},
		"new boot, renumbered device, same mount ID":   {false, func(h *liveHost) { h.BootID, h.Renumbered = fxBootB, true }, "", ""},
		"same boot, renumbered DATA device":            {false, func(h *liveHost) { h.Renumbered = true }, RefusalHostChanged, installer.IdentityDevice},
		"new boot, renumbered device, other UUID":      {false, func(h *liveHost) { renumbered(h); h.FilesystemUUID = fxFSUUIDB }, RefusalHostChanged, installer.IdentityFilesystem},
		"new boot, renumbered device, UUID unreadable": {false, func(h *liveHost) { renumbered(h); h.FilesystemUUID = "" }, RefusalObservationFailed, "host"},
		// An install plan written before the UUID was recorded: the mount
		// ID and the device still bind in every boot (fail closed;
		// reinstall to fix).
		"legacy install plan, same mount":                  {true, func(*liveHost) {}, "", ""},
		"legacy install plan, new boot, new mount":         {true, rebooted, RefusalHostChanged, installer.IdentityMount},
		"legacy install plan, new boot, same mount ID":     {true, func(h *liveHost) { h.BootID = fxBootB }, "", ""},
		"legacy install plan, new boot, renumbered device": {true, func(h *liveHost) { h.BootID, h.Renumbered = fxBootB, true }, RefusalHostChanged, installer.IdentityDevice},
		"legacy install plan, filesystem UUID unreadable":  {true, func(h *liveHost) { h.FilesystemUUID = "" }, RefusalObservationFailed, "host"},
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
			var h liveHost
			f.live(func(l *liveHost) { c.edit(l); h = *l })
			before := treeSnapshot(t, f.root)
			p, err := f.build()
			if refusalOf(err) != c.reason || refusalPath(err) != c.path {
				t.Fatalf("got %v, want %q (%s)", err, c.reason, c.path)
			}
			if treeSnapshot(t, f.root) != before {
				t.Fatal("the planner changed the tree")
			}
			if err != nil {
				return
			}
			live := f.ip.Snapshot.DataDevice
			if h.Renumbered {
				live = renumberedDevice(live)
			}
			// The new plan binds the live host: this boot's device number.
			if p.Host.BootID != h.BootID || p.Host.MountID != h.MountID || p.Host.FilesystemUUID != h.FilesystemUUID || p.Host.DataDevice != live || p.Host.DataInode != f.ip.Snapshot.DataInode {
				t.Fatalf("plan host %+v is not the live host %+v (device %d)", p.Host, h, live)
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
		edit         func(*liveHost)
		reason, path string
	}{
		"same filesystem":  {rebooted, "", ""},
		"other filesystem": {func(h *liveHost) { rebooted(h); h.FilesystemUUID = fxFSUUIDB }, RefusalHostChanged, installer.IdentityFilesystem},
		"other hostname":   {func(h *liveHost) { rebooted(h); h.Hostname = "td-other" }, RefusalHostChanged, "hostname"},
		"UUID unreadable":  {func(h *liveHost) { rebooted(h); h.FilesystemUUID = "" }, RefusalObservationFailed, "host"},
		// INS-43 S1: the host check accepts a renumbered DATA device in
		// another boot and refuses it in the plan's boot. Only DATA's host
		// observation is renumbered here; the plan's object identities
		// (A5) still bind st_dev in every boot until step S2.
		"renumbered DATA device":             {renumbered, "", ""},
		"renumbered device, same boot":       {func(h *liveHost) { h.Renumbered = true }, RefusalHostChanged, installer.IdentityDevice},
		"renumbered device, other UUID":      {func(h *liveHost) { renumbered(h); h.FilesystemUUID = fxFSUUIDB }, RefusalHostChanged, installer.IdentityFilesystem},
		"renumbered device, UUID unreadable": {func(h *liveHost) { renumbered(h); h.FilesystemUUID = "" }, RefusalObservationFailed, "host"},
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

// INS-43 S1 is the host check only. A completed install whose records were
// written in an earlier boot under another DATA device number still binds
// st_dev in its complete.json directory records (A2): after the host check
// accepts the renumbered DATA in a new boot, the state directory is
// unattributed (identity_mismatch), so the plan is not applicable. In the
// recorded boot the host check refuses first (data_device). The recorded
// device is set before the install plan is sealed and before complete.json
// is written (the fixture's writer stat seam), never by editing a digested
// record. Step S2 gives these records the UUID. The control writes the
// records under the live numbers (only the install snapshot is from the
// other device number): the plan is then applicable, so the records' device
// is what refuses.
func TestPlanRenumberedDataStillBindsInstallRecords(t *testing.T) {
	for name, c := range map[string]struct {
		edit         func(*liveHost)
		liveRecords  bool
		reason, path string
		applicable   bool
	}{
		"live device, same boot":                   {func(*liveHost) {}, false, RefusalHostChanged, installer.IdentityDevice, false},
		"new boot, same filesystem":                {rebooted, false, "", "", false},
		"new boot, other filesystem":               {func(h *liveHost) { rebooted(h); h.FilesystemUUID = fxFSUUIDB }, false, RefusalHostChanged, installer.IdentityFilesystem, false},
		"new boot, records under the live numbers": {rebooted, true, "", "", true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, fixtureOptions{})
			p := f.ip
			p.Snapshot.DataDevice = renumberedDevice(p.Snapshot.DataDevice)
			f.ip = serviceinstall.SealPlan(p)
			if err := serviceinstall.ValidatePlan(f.ip); err != nil {
				t.Fatal(err)
			}
			if !c.liveRecords {
				f.recordDevice = renumberedDevice
			}
			f.complete()
			f.live(c.edit)
			plan, err := f.build()
			if refusalOf(err) != c.reason || refusalPath(err) != c.path {
				t.Fatalf("got %v, want %q (%s)", err, c.reason, c.path)
			}
			if err != nil {
				return
			}
			state := serviceinstall.TeardownLayoutOf(f.ip).State
			if plan.Applicable != c.applicable || hasUnattributed(plan, state, ReasonIdentityMismatch) == c.applicable {
				t.Fatalf("applicable %v, unattributed %+v", plan.Applicable, plan.Unattributed)
			}
		})
	}
}
