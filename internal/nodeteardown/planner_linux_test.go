//go:build linux

package nodeteardown

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

const cfg = serviceinstall.TeardownConfigRoot

// A fresh failed install: the intent is written and Apply stopped before
// its first directory. Everything planned is not_created; only the journal
// is archived; the ticket was never installed, so the CP step is ticket
// cancellation.
func TestPlanFreshFailedInstall(t *testing.T) {
	f := newFixture(t, fixtureOptions{})
	f.intent()
	p := f.mustBuild()
	if !p.Applicable || p.Install.Shape != ShapeIntentOnly || p.Install.CompleteSHA256 != "" || p.Install.IntentSHA256 == "" {
		t.Fatalf("fresh failed install: %+v %+v", p.Install, p.Unattributed)
	}
	for _, d := range serviceinstall.TeardownLayoutOf(f.ip).Directories {
		if o, ok := objectOf(p, d.Path); !ok || o.State != "not_created" || o.Class != ClassPlan {
			t.Fatal("planned directory not recorded not_created", d.Path, o)
		}
	}
	var archives []string
	for _, a := range p.Actions {
		if a.Kind == ActionArchive {
			archives = append(archives, a.Object)
		}
	}
	if strings.Join(archives, ",") != fxData+"/service-install" {
		t.Fatalf("archives %q", archives)
	}
	if p.CP.Enrollment != EnrollmentNeverEnrolled || p.CP.RequiredStep != "enrollment_ticket_cancel" || p.CP.Binding != BindingUnbound {
		t.Fatalf("cp %+v", p.CP)
	}
}

// A partially created install: directories and the first half of the files.
// Present files are P-attributed by bytes (pinned, plan-derived or re-derived
// from the pinned source), the ticket by identity alone.
func TestPlanPartiallyCreatedInstall(t *testing.T) {
	f := newFixture(t, fixtureOptions{})
	l := serviceinstall.TeardownLayoutOf(f.ip)
	f.intent()
	f.directories(len(l.Directories))
	f.files(len(l.Files))
	missing := l.Files[len(l.Files)-1].Path
	if err := os.Remove(f.host(missing)); err != nil {
		t.Fatal(err)
	}
	p := f.mustBuild()
	if !p.Applicable {
		t.Fatalf("partial install not applicable: %+v", p.Unattributed)
	}
	for _, file := range l.Files {
		o, ok := objectOf(p, file.Path)
		if !ok {
			t.Fatal("file not classified", file.Path)
		}
		if file.Path == missing {
			if o.State != "not_created" {
				t.Fatal("absent planned file not not_created", o)
			}
			continue
		}
		if o.Class != ClassPlan || o.State != "present" {
			t.Fatal("present file not P", o)
		}
		if file.Secret != o.Secret || (file.Secret && o.Identity.SHA256 != "") || (!file.Secret && o.Identity.SHA256 == "") {
			t.Fatal("secret handling", o)
		}
	}
	b, err := Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("ticket-secret-fixture")) || bytes.Contains(b, []byte(sha([]byte("ticket-secret-fixture")))) {
		t.Fatal("plan publishes the ticket or its hash")
	}
	if o, _ := objectOf(p, cfg+"/node.json"); !strings.Contains(o.Evidence, "pinned source") {
		t.Fatal("node.json not re-derived from its pinned source", o)
	}
}

// Derived files need their pinned source: without it they are unattributed.
func TestPlanDerivedFileWithoutSourceUnattributed(t *testing.T) {
	f := newFixture(t, fixtureOptions{})
	l := serviceinstall.TeardownLayoutOf(f.ip)
	f.intent()
	f.directories(len(l.Directories))
	f.files(len(l.Files))
	if err := os.Remove(f.host("/etc/source/node.json")); err != nil {
		t.Fatal(err)
	}
	p := f.mustBuild()
	if p.Applicable || !hasUnattributed(p, cfg+"/node.json", ReasonDerivedSourceMissing) {
		t.Fatalf("%+v", p.Unattributed)
	}
}

// A completed install: J attribution from complete.json, D content of
// service-agent, the enrolled node, enable links by plan, and §3.4 order.
func TestPlanCompletedInstall(t *testing.T) {
	f := newFixture(t, fixtureOptions{enable: true})
	f.complete()
	f.enroll(fxNodeID)
	f.mkdir(fxData+"/service-agent/commands", 0700, int(serviceinstall.UID), int(serviceinstall.GID))
	if err := os.Symlink("/etc/shadow", f.host(fxData+"/service-agent/commands/planted")); err != nil {
		t.Fatal(err)
	}
	p := f.mustBuild()
	if !p.Applicable || p.Install.Shape != ShapeComplete || p.Install.CompleteSHA256 == "" {
		t.Fatalf("completed install: %+v %+v", p.Install, p.Unattributed)
	}
	for _, file := range serviceinstall.TeardownLayoutOf(f.ip).Files {
		if o, _ := objectOf(p, file.Path); o.Class != ClassJournal {
			t.Fatal("recorded file not J", o)
		}
	}
	link, _ := objectOf(p, fxData+"/service-agent/commands/planted")
	if link.Class != ClassDirectory || link.Identity.Target != "/etc/shadow" || link.Identity.SHA256 != "" || link.ArchivedWith != fxData+"/service-agent" {
		t.Fatal("D symlink not recorded unfollowed", link)
	}
	if id, _ := objectOf(p, fxData+"/service-agent/identity.json"); id.Identity == nil || id.Identity.SHA256 != "" {
		t.Fatal("node identity hashed or missing", id)
	}
	if p.CP.Enrollment != EnrollmentEnrolled || p.CP.NodeID != fxNodeID {
		t.Fatalf("cp %+v", p.CP)
	}
	var kinds []string
	for _, a := range p.Actions {
		kinds = append(kinds, a.Kind+":"+a.Object)
	}
	want := []string{
		"unit_stop:unit:" + serviceinstall.NodeUnitName, "unit_stop:unit:" + serviceinstall.HelperUnitName,
		"reset_failed:unit:" + serviceinstall.NodeUnitName, "reset_failed:unit:" + serviceinstall.HelperUnitName,
		"verify_stopped:cgroup:" + serviceinstall.HelperUnitName,
		"archive:" + cfg, "archive:" + serviceinstall.TeardownUnitDir + "/" + serviceinstall.HelperUnitName,
		"archive:" + serviceinstall.TeardownWantsDir + "/" + serviceinstall.HelperUnitName,
		"archive:" + serviceinstall.TeardownWantsDir + "/" + serviceinstall.NodeUnitName,
		"archive:" + serviceinstall.TeardownUnitDir + "/" + serviceinstall.NodeUnitName,
		"archive:" + serviceinstall.TeardownReleaseRoot, "archive:" + fxData + "/service-agent",
		"archive:" + serviceinstall.TeardownMountTarget, "archive:" + fxData + "/service-install", "daemon_reload:systemd",
	}
	sort.Strings(want[5:13])
	if strings.Join(kinds, "\n") != strings.Join(want, "\n") {
		t.Fatalf("actions:\n%s\nwant:\n%s", strings.Join(kinds, "\n"), strings.Join(want, "\n"))
	}
	for i, a := range p.Actions {
		if a.Step != i+1 {
			t.Fatal("steps not contiguous")
		}
	}
	retained := map[string]bool{}
	for _, r := range p.Retained {
		retained[r.Object] = true
	}
	if !retained["account:shapebox:61002"] {
		t.Fatal("account not retained (Q3 default)")
	}
}

// A J record whose live identity or bytes differ is unattributed.
func TestPlanCompletedInstallDrift(t *testing.T) {
	f := newFixture(t, fixtureOptions{})
	f.complete()
	f.write(cfg+"/helper.json.tmp", []byte("{}"), 0600, 0, 0)
	if err := os.Rename(f.host(cfg+"/helper.json.tmp"), f.host(cfg+"/helper.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.host(cfg+"/server-ca.pem"), []byte("swapped"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.host(cfg + "/node-ca.pem")); err != nil {
		t.Fatal(err)
	}
	p := f.mustBuild()
	for _, want := range [][2]string{{cfg + "/helper.json", ReasonIdentityMismatch}, {cfg + "/server-ca.pem", ReasonContentMismatch}, {cfg + "/node-ca.pem", ReasonRecordedObjectMissing}} {
		if !hasUnattributed(p, want[0], want[1]) {
			t.Fatalf("missing %v in %+v", want, p.Unattributed)
		}
	}
	if p.Applicable {
		t.Fatal("drifted install applicable")
	}
}

// A tampered journal refuses the whole plan with a typed reason.
func TestPlanRefusesTamperedJournal(t *testing.T) {
	cases := map[string]struct {
		mutate func(f *fixture)
		reason string
	}{
		"extra journal file": {func(f *fixture) { f.write(fxData+"/service-install/notes", []byte("x"), 0600, 0, 0) }, RefusalJournalTampered},
		"foreign plan digest": {func(f *fixture) {
			os.WriteFile(f.host(fxData+"/service-install/intent.json"), []byte(`{"version":1,"plan_sha256":"`+strings.Repeat("b", 64)+`","uid":61002,"gid":61002}`), 0600)
		}, RefusalInstallPlanMismatch},
		"intent with unknown field": {func(f *fixture) {
			os.WriteFile(f.host(fxData+"/service-install/intent.json"), []byte(`{"version":1,"plan_sha256":"`+f.ip.Digest+`","uid":61002,"gid":61002,"files":[]}`), 0600)
		}, RefusalJournalTampered},
		"intent mode":          {func(f *fixture) { os.Chmod(f.host(fxData+"/service-install/intent.json"), 0644) }, RefusalJournalTampered},
		"intent foreign owner": {func(f *fixture) { os.Chown(f.host(fxData+"/service-install/intent.json"), 1234, 1234) }, RefusalJournalTampered},
		"intent symlink": {func(f *fixture) {
			os.Rename(f.host(fxData+"/service-install/intent.json"), f.host(fxData+"/real-intent"))
			os.Symlink(f.host(fxData+"/real-intent"), f.host(fxData+"/service-install/intent.json"))
		}, RefusalJournalTampered},
		"intent fifo": {func(f *fixture) {
			os.Remove(f.host(fxData + "/service-install/intent.json"))
			syscall.Mkfifo(f.host(fxData+"/service-install/intent.json"), 0600)
		}, RefusalJournalTampered},
		"journal symlink": {func(f *fixture) {
			os.Rename(f.host(fxData+"/service-install"), f.host(fxData+"/elsewhere"))
			os.Symlink(f.host(fxData+"/elsewhere"), f.host(fxData+"/service-install"))
		}, RefusalJournalTampered},
		"journal mode": {func(f *fixture) { os.Chmod(f.host(fxData+"/service-install"), 0755) }, RefusalJournalTampered},
		"complete with extra record": {func(f *fixture) {
			f.write(fxData+"/service-install/complete.json", []byte(`{"version":1,"plan_sha256":"`+f.ip.Digest+`","files":[],"state":{},"mount_target":{}}`), 0600, 0, 0)
		}, RefusalJournalTampered},
		"upgrade journal": {func(f *fixture) { f.mkdir(fxData+"/service-upgrade", 0700, 0, 0) }, RefusalUpgradeJournal},
		"no journal":      {func(f *fixture) { os.RemoveAll(f.host(fxData + "/service-install")) }, RefusalNoInstallation},
		"other host": {func(f *fixture) {
			f.live(func(h *liveHost) { h.MachineIDHash, h.Hostname = strings.Repeat("e", 64), "x" })
		}, RefusalHostChanged},
		"data foreign owner": {func(f *fixture) { os.Chown(f.host(fxData), 1234, 0) }, RefusalUnsafeDataDirectory},
		"data ancestor symlink": {func(f *fixture) {
			os.Rename(f.host("/var/lib"), f.host("/var/lib-real"))
			os.Symlink(f.host("/var/lib-real"), f.host("/var/lib"))
		}, RefusalUnsafeDataDirectory},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, fixtureOptions{})
			f.intent()
			c.mutate(f)
			before := treeSnapshot(t, f.root)
			if _, err := f.build(); refusalOf(err) != c.reason {
				t.Fatalf("got %v, want %s", err, c.reason)
			}
			if after := treeSnapshot(t, f.root); after != before {
				t.Fatal("refused planner changed the tree")
			}
		})
	}
	t.Run("extra file beside a valid complete.json", func(t *testing.T) {
		f := newFixture(t, fixtureOptions{})
		f.complete()
		f.write(fxData+"/service-install/notes", []byte("x"), 0600, 0, 0)
		if _, err := f.build(); refusalOf(err) != RefusalJournalTampered {
			t.Fatalf("got %v, want %s", err, RefusalJournalTampered)
		}
	})
}

// Every object the planner cannot attribute is listed by name, and the plan
// is not applicable (SEC-65 hostile cases included).
func TestPlanUnattributedObjects(t *testing.T) {
	cases := map[string]struct {
		mutate func(f *fixture)
		object string
		reason string
	}{
		"extra config file":        {func(f *fixture) { f.write(cfg+"/extra.json", []byte("{}"), 0600, 0, 0) }, cfg + "/extra.json", ReasonUnplannedPath},
		"extra release":            {func(f *fixture) { f.mkdir(serviceinstall.TeardownReleaseRoot+"/releases/other", 0755, 0, 0) }, serviceinstall.TeardownReleaseRoot + "/releases/other", ReasonUnplannedPath},
		"mount target child":       {func(f *fixture) { f.write(serviceinstall.TeardownMountTarget+"/x", nil, 0600, 0, 0) }, serviceinstall.TeardownMountTarget + "/x", ReasonUnplannedPath},
		"unknown DATA service dir": {func(f *fixture) { f.mkdir(fxData+"/service-foo", 0700, 0, 0) }, fxData + "/service-foo", ReasonUnplannedPath},
		"teardown journal":         {func(f *fixture) { f.mkdir(fxData+"/service-teardown", 0700, 0, 0) }, fxData + "/service-teardown", ReasonTeardownJournalPresent},
		"old tool anchor":          {func(f *fixture) { f.mkdir("/etc/.agents-cloud-recovery-d03", 0700, 0, 0) }, "/etc/.agents-cloud-recovery-d03", ReasonForeignAnchor},
		"old DATA anchor":          {func(f *fixture) { f.mkdir(fxData+"/.recovery-x", 0700, 0, 0) }, fxData + "/.recovery-x", ReasonForeignAnchor},
		"legacy path":              {func(f *fixture) { f.mkdir("/opt/shapebox-node", 0755, 0, 0) }, "/opt/shapebox-node", ReasonLegacyInstallationPath},
		"drop-in directory": {func(f *fixture) {
			f.mkdir(serviceinstall.TeardownUnitDir+"/"+serviceinstall.NodeUnitName+".d", 0755, 0, 0)
		}, serviceinstall.TeardownUnitDir + "/" + serviceinstall.NodeUnitName + ".d", ReasonForeignDropIn},
		"systemd drop-in": {func(f *fixture) {
			f.units[serviceinstall.HelperUnitName] = serviceinstall.ServiceState{LoadState: "loaded", FragmentPath: serviceinstall.TeardownUnitDir + "/" + serviceinstall.HelperUnitName, DropInPaths: "/run/systemd/system/x.conf"}
		}, "unit:" + serviceinstall.HelperUnitName, ReasonForeignDropIn},
		"overridden fragment": {func(f *fixture) {
			f.units[serviceinstall.NodeUnitName] = serviceinstall.ServiceState{LoadState: "loaded", FragmentPath: "/lib/systemd/system/" + serviceinstall.NodeUnitName}
		}, "unit:" + serviceinstall.NodeUnitName, ReasonForeignUnit},
		"unplanned network unit": {func(f *fixture) {
			f.write(serviceinstall.TeardownUnitDir+"/"+serviceinstall.NetworkUnitName, []byte("[Unit]\n"), 0644, 0, 0)
		}, serviceinstall.TeardownUnitDir + "/" + serviceinstall.NetworkUnitName, ReasonUnplannedPath},
		"unplanned enable link": {func(f *fixture) {
			os.Symlink(serviceinstall.TeardownUnitDir+"/"+serviceinstall.NodeUnitName, f.host(serviceinstall.TeardownWantsDir+"/"+serviceinstall.NodeUnitName))
		}, serviceinstall.TeardownWantsDir + "/" + serviceinstall.NodeUnitName, ReasonUnplannedEnableLink},
		"foreign enable link": {func(f *fixture) {
			os.Symlink("/tmp/evil.service", f.host(serviceinstall.TeardownWantsDir+"/"+serviceinstall.HelperUnitName))
		}, serviceinstall.TeardownWantsDir + "/" + serviceinstall.HelperUnitName, ReasonForeignEnableLink},
		"content mismatch":   {func(f *fixture) { os.WriteFile(f.host(cfg+"/server-ca.pem"), []byte("other"), 0600) }, cfg + "/server-ca.pem", ReasonContentMismatch},
		"foreign owner file": {func(f *fixture) { os.Chown(f.host(cfg+"/node-ca.pem"), 1234, 1234) }, cfg + "/node-ca.pem", ReasonIdentityMismatch},
		"wrong mode file":    {func(f *fixture) { os.Chmod(f.host(cfg+"/helper.json"), 0644) }, cfg + "/helper.json", ReasonIdentityMismatch},
		"hard link":          {func(f *fixture) { os.Link(f.host(cfg+"/helper.json"), f.host("/etc/source/copy")) }, cfg + "/helper.json", ReasonHardLink},
		"secret replaced by symlink": {func(f *fixture) {
			os.Remove(f.host(cfg + "/ticket"))
			os.Symlink("/etc/shadow", f.host(cfg+"/ticket"))
		}, cfg + "/ticket", ReasonSymlink},
		"secret fifo": {func(f *fixture) {
			os.Remove(f.host(cfg + "/ticket"))
			syscall.Mkfifo(f.host(cfg+"/ticket"), 0600)
		}, cfg + "/ticket", ReasonNonRegular},
		"secret foreign owner": {func(f *fixture) { os.Chown(f.host(cfg+"/ticket"), 1234, 0) }, cfg + "/ticket", ReasonIdentityMismatch},
		"secret foreign group": {func(f *fixture) { os.Chown(f.host(cfg+"/ticket"), 0, 1234) }, cfg + "/ticket", ReasonIdentityMismatch},
		"config root symlink": {func(f *fixture) {
			os.Rename(f.host(cfg), f.host("/etc/real-config"))
			os.Symlink(f.host("/etc/real-config"), f.host(cfg))
		}, cfg, ReasonSymlink},
		"files below symlinked root": {func(f *fixture) {
			os.Rename(f.host(cfg), f.host("/etc/real-config"))
			os.Symlink(f.host("/etc/real-config"), f.host(cfg))
		}, cfg + "/helper.json", ReasonUnsafeAncestor},
		"writable ancestor":            {func(f *fixture) { os.Chmod(f.host(serviceinstall.TeardownReleaseRoot+"/releases"), 0777) }, serviceinstall.TeardownReleaseRoot + "/releases", ReasonIdentityMismatch},
		"writable unit directory":      {func(f *fixture) { os.Chmod(f.host(serviceinstall.TeardownUnitDir), 0777) }, serviceinstall.TeardownUnitDir + "/" + serviceinstall.NodeUnitName, ReasonUnsafeAncestor},
		"foreign-owned unit directory": {func(f *fixture) { os.Chown(f.host(serviceinstall.TeardownUnitDir), 1234, 0) }, serviceinstall.TeardownUnitDir + "/" + serviceinstall.HelperUnitName, ReasonUnsafeAncestor},
		"service-owned directory below config root": {func(f *fixture) {
			f.mkdir(cfg+"/nested", 0700, int(serviceinstall.UID), int(serviceinstall.GID))
			f.write(cfg+"/nested/x", nil, 0600, 0, 0)
		}, cfg + "/nested", ReasonUnplannedPath},
		"state foreign owner": {func(f *fixture) { os.Chown(f.host(fxData+"/service-agent"), 1234, 1234) }, fxData + "/service-agent", ReasonIdentityMismatch},
		"state fifo content":  {func(f *fixture) { syscall.Mkfifo(f.host(fxData+"/service-agent/inbox"), 0600) }, fxData + "/service-agent/inbox", ReasonContentSpecial},
		"state mount":         {func(f *fixture) { f.mounts = []string{f.root + "/nothing", fxData + "/service-agent/mnt"} }, fxData + "/service-agent/mnt", ReasonContentMount},
		"hostile node id":     {func(f *fixture) { f.enroll("../../etc/passwd") }, fxData + "/service-agent/identity.json", ReasonNodeIdentityUnreadable},
		"node identity fifo":  {func(f *fixture) { syscall.Mkfifo(f.host(fxData+"/service-agent/identity.json"), 0600) }, fxData + "/service-agent/identity.json", ReasonNodeIdentityUnreadable},
		"kernel netns":        {func(f *fixture) { f.write("/run/netns/ac-persistent-x", nil, 0444, 0, 0) }, "netns:ac-persistent-x", ReasonKernelObject},
		"kernel cgroup": {func(f *fixture) {
			f.mkdir("/sys/cgroup/helper", 0755, 0, 0)
			f.mkdir("/sys/cgroup/helper/persistent", 0755, 0, 0)
			f.mkdir("/sys/cgroup/helper/persistent/op1", 0755, 0, 0)
		}, "cgroup:persistent/op1", ReasonKernelObject},
		"unplanned cgroup": {func(f *fixture) {
			f.mkdir("/sys/cgroup/helper", 0755, 0, 0)
			f.mkdir("/sys/cgroup/helper/rogue", 0755, 0, 0)
		}, "cgroup:rogue", ReasonUnplannedCgroup},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, fixtureOptions{})
			l := serviceinstall.TeardownLayoutOf(f.ip)
			f.intent()
			f.directories(len(l.Directories))
			f.files(len(l.Files))
			c.mutate(f)
			p := f.mustBuild()
			if p.Applicable || !hasUnattributed(p, c.object, c.reason) {
				t.Fatalf("want %s %s, got %+v", c.object, c.reason, p.Unattributed)
			}
			if _, err := Encode(p); err != nil {
				t.Fatal("unapplicable plan must still encode for review", err)
			}
		})
	}
}

// The same observations give byte-identical plans; a decoded plan
// re-encodes identically; a tampered or non-canonical plan is refused.
func TestPlanDeterminism(t *testing.T) {
	f := newFixture(t, fixtureOptions{enable: true})
	f.complete()
	f.enroll(fxNodeID)
	a, b := f.mustBuild(), f.mustBuild()
	ea, err := Encode(a)
	if err != nil {
		t.Fatal(err)
	}
	eb, _ := Encode(b)
	if !bytes.Equal(ea, eb) || FileSHA256(ea) != FileSHA256(eb) || a.Digest != b.Digest {
		t.Fatal("same inputs gave different plans")
	}
	// Unit active state is volatile (restart back-off) and not bound.
	s := f.units[serviceinstall.NodeUnitName]
	s.ActiveState, s.SubState = "activating", "auto-restart"
	f.units[serviceinstall.NodeUnitName] = s
	if c := f.mustBuild(); c.Digest != a.Digest {
		t.Fatal("restart back-off changed the digest")
	}
	got, err := Decode(ea)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := Encode(got); !bytes.Equal(again, ea) {
		t.Fatal("decode/encode not stable")
	}
	tampered := bytes.Replace(ea, []byte(fxNodeID), []byte("node-ffffffffffffffff"), 1)
	if _, err := Decode(tampered); err == nil {
		t.Fatal("decoded a plan whose digest does not match")
	}
	if _, err := Decode(bytes.Replace(ea, []byte("  "), []byte("   "), 1)); err == nil {
		t.Fatal("decoded a non-canonical plan")
	}
	if _, err := Decode(append(ea[:len(ea)-2], []byte(`,"extra":1}`+"\n")...)); err == nil {
		t.Fatal("decoded a plan with an unknown field")
	}
	// Different observations change the digest.
	f.write(cfg+"/extra", nil, 0600, 0, 0)
	if c := f.mustBuild(); c.Digest == a.Digest {
		t.Fatal("an extra object did not change the digest")
	}
}

// The planner writes only --output, exclusively, and never into the tree it
// observed.
func TestPlannerWritesOnlyOutput(t *testing.T) {
	f := newFixture(t, fixtureOptions{})
	f.complete()
	out := t.TempDir()
	before := treeSnapshot(t, f.root)
	p := f.mustBuild()
	b, err := Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	if after := treeSnapshot(t, f.root); after != before {
		t.Fatal("planner changed the observed tree")
	}
	path := filepath.Join(out, "plan.json")
	if err = WritePlanFile(path, b, ForbiddenOutputRoots(fxData)); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Lstat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal("plan file not private")
	}
	if WritePlanFile(path, b, nil) == nil {
		t.Fatal("overwrote an existing plan")
	}
	os.Symlink(filepath.Join(out, "target"), filepath.Join(out, "link.json"))
	if WritePlanFile(filepath.Join(out, "link.json"), b, nil) == nil {
		t.Fatal("wrote through a symlink")
	}
	if _, err := os.Lstat(filepath.Join(out, "target")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("symlink target created")
	}
	// A symlinked ancestor must not carry the file past the prefix check.
	inside := filepath.Join(out, "inside")
	if err = os.Mkdir(inside, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(inside, filepath.Join(out, "alias")); err != nil {
		t.Fatal(err)
	}
	if WritePlanFile(filepath.Join(out, "alias", "plan.json"), b, []string{inside}) != ErrOutputPath {
		t.Fatal("wrote through a symlinked ancestor")
	}
	if _, err := os.Lstat(filepath.Join(inside, "plan.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("plan created inside a forbidden tree through a symlinked ancestor")
	}
	for _, bad := range []string{fxData + "/plan.json", fxData, "/etc/shapebox-services/plan.json", "relative.json", "/a/../b"} {
		if WritePlanFile(bad, b, ForbiddenOutputRoots(fxData)) != ErrOutputPath {
			t.Fatal("accepted output path", bad)
		}
	}
}

// Forwarding: a complete current-boot transaction is rolled back through the
// product command; any other current-boot state is refused (Constraint 4).
func TestPlanForwarding(t *testing.T) {
	for name, c := range map[string]struct {
		records []string
		reason  string
	}{
		"complete":             {[]string{"intent.json", "complete.json"}, ""},
		"rolled back":          {[]string{"intent.json", "complete.json", "rollback.json", "rolled-back.json"}, ""},
		"intent only":          {[]string{"intent.json"}, ReasonForwardingOutside},
		"rollback interrupted": {[]string{"intent.json", "complete.json", "rollback.json"}, ReasonForwardingOutside},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, fixtureOptions{forwarding: true})
			f.complete()
			f.mkdir(fxData+"/service-network", 0700, 0, 0)
			f.mkdir(fxData+"/service-network/"+fxBoot, 0700, 0, 0)
			for _, r := range c.records {
				f.write(fxData+"/service-network/"+fxBoot+"/"+r, []byte("{}"), 0600, 0, 0)
			}
			p := f.mustBuild()
			rollback := false
			for _, a := range p.Actions {
				rollback = rollback || a.Kind == ActionForwardingRollback
			}
			if c.reason != "" {
				if !hasUnattributed(p, fxData+"/service-network/"+fxBoot, c.reason) {
					t.Fatalf("%+v", p.Unattributed)
				}
				return
			}
			if !p.Applicable || rollback != (name == "complete") {
				t.Fatalf("rollback %v %+v", rollback, p.Unattributed)
			}
		})
	}
}

// T2: workspace (R) attribution per family: accepted, typed, generic.
func TestPlanWorkspaceAttribution(t *testing.T) {
	ws := fxData + "/runtime"
	owner := strings.Repeat("a", 32)
	cases := map[string]struct {
		setup   func(f *fixture)
		object  string
		reason  string
		present bool
	}{
		"absent": {func(f *fixture) {}, "", "", false},
		"drained no owner": {func(f *fixture) {
			f.mkdir(ws+"/fleet", 0700, 0, 0)
			f.write(ws+"/runtime-base-profile.json", []byte("{}"), 0600, 0, 0)
		}, "", "", true},
		"not drained": {func(f *fixture) {
			f.env.Drain = func(context.Context, hostruntime.Profile) error { return serviceinstall.ErrUpgradeRuntimeNotDrained }
		}, ws, ReasonRuntimeNotDrained, true},
		"checkpoint dependency": {func(f *fixture) {
			f.env.Drain = func(context.Context, hostruntime.Profile) error { return serviceinstall.ErrUpgradeCheckpointDependency }
		}, ws, ReasonCheckpointDependency, true},
		"generic root context": {func(f *fixture) { f.mkdir(ws+"/mystery", 0700, 0, 0) }, ws + "/mystery", "unsupported_root_context", true},
		"typed root context":   {func(f *fixture) { f.mkdir(ws+"/publication-import-allocation", 0700, 0, 0) }, ws + "/publication-import-allocation", hostruntime.RecoveryRefusalSnapshotPublicationHistory, true},
		// The owner-bound restore references (CKP-06 R1) are admitted by
		// name, as the node-held class is.
		"restore reference root context": {func(f *fixture) { f.mkdir(ws+"/snapshot-restores", 0700, 0, 0) }, ws + "/snapshot-restores", ReasonInventoryRequired, true},
		// The node-held class (CKP-06 S1) is admitted by name to the
		// inventory's content checks, as qualification-provenance is: a
		// root without owners still needs the inventory.
		"deleted snapshot needs inventory": {func(f *fixture) { f.mkdir(ws+"/paired-snapshots", 0700, 0, 0) }, ws + "/paired-snapshots", ReasonInventoryRequired, true},
		"snapshot without machine deletion": {func(f *fixture) {
			f.mkdir(ws+"/paired-snapshots", 0700, 0, 0)
			f.mkdir(ws+"/fleet", 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner, 0700, 0, 0)
			f.env.InventoryRequest = &hostruntime.RecoveryInventoryRequest{NodeID: "other", FleetProfile: hostruntime.Profile{Workspace: ws}}
		}, ws + "/fleet/" + owner, ReasonOwnerNotDeleted, true},
		"snapshot with unbound identity": {func(f *fixture) {
			f.mkdir(ws+"/paired-snapshots", 0700, 0, 0)
			f.env.InventoryRequest = &hostruntime.RecoveryInventoryRequest{NodeID: "other", FleetProfile: hostruntime.Profile{Workspace: ws}}
			f.env.Inventory = func(context.Context, hostruntime.RecoveryInventoryRequest) (hostruntime.RecoveryGraph, error) {
				t.Fatal("unbound inventory called")
				return hostruntime.RecoveryGraph{}, nil
			}
		}, ws, ReasonInventoryRequestMismatch, true},
		"node-held root context": {func(f *fixture) { f.mkdir(ws+"/snapshot-exports", 0700, 0, 0) }, ws + "/snapshot-exports", ReasonInventoryRequired, true},
		"typed owner family": {func(f *fixture) {
			f.mkdir(ws+"/fleet", 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner, 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner+"/checkpoint-cold-recovery", 0700, 0, 0)
		}, ws + "/fleet/" + owner + "/checkpoint-cold-recovery", hostruntime.RecoveryRefusalColdRecoveryHistory, true},
		// A completed checkpoint delete (CKP-102, design CD1) is admitted
		// by name; before CD1 it was typed checkpoint_cleanup_history.
		// Without a request an owner is attributed only as a completed
		// machine delete (P4, drain_verified_linux_test.go), which this is
		// not.
		"checkpoint-deleted owner not deleted": {func(f *fixture) {
			f.mkdir(ws+"/fleet", 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner, 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner+"/checkpoint-deletions", 0700, 0, 0)
		}, ws + "/fleet/" + owner, ReasonOwnerNotDeleted, true},
		// A completed machine delete (CKP-99, CKP-06 D1) is admitted by
		// name; before D1 it was typed deleted_owner_history. An empty
		// persistent-deletions is an unfinished delete.
		"unfinished delete not deleted": {func(f *fixture) {
			f.mkdir(ws+"/fleet", 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner, 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner+"/persistent-deletions", 0700, 0, 0)
		}, ws + "/fleet/" + owner, ReasonOwnerNotDeleted, true},
		"generic owner family": {func(f *fixture) {
			f.mkdir(ws+"/fleet", 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner, 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner+"/bogus", 0700, 0, 0)
		}, ws + "/fleet/" + owner + "/bogus", "unsupported_family", true},
		"restore marker not deleted": {func(f *fixture) {
			f.mkdir(ws+"/fleet", 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner, 0700, 0, 0)
			f.write(ws+"/fleet/"+owner+"/restore.json", []byte("{}"), 0600, 0, 0)
		}, ws + "/fleet/" + owner, ReasonOwnerNotDeleted, true},
		// The checkpoint-network journal (CKP-06 N2) is admitted by name
		// to the inventory's content checks; before N2 it was typed
		// restricted_checkpoint_network_history.
		"checkpoint network journal not deleted": {func(f *fixture) {
			f.mkdir(ws+"/fleet", 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner, 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner+"/checkpoint-network", 0700, 0, 0)
		}, ws + "/fleet/" + owner, ReasonOwnerNotDeleted, true},
		"accepted family not deleted": {func(f *fixture) {
			f.mkdir(ws+"/fleet", 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner, 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner+"/persistent", 0700, 0, 0)
		}, ws + "/fleet/" + owner, ReasonOwnerNotDeleted, true},
		"inventory returns no valid graph": {func(f *fixture) {
			f.mkdir(ws+"/fleet", 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner, 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner+"/persistent", 0700, 0, 0)
			q := hostruntime.RecoveryInventoryRequest{FleetProfile: hostruntime.Profile{Workspace: ws}}
			f.env.InventoryRequest, f.env.InventoryRequestSHA256 = &q, strings.Repeat("c", 64)
			f.env.Inventory = func(context.Context, hostruntime.RecoveryInventoryRequest) (hostruntime.RecoveryGraph, error) {
				return hostruntime.RecoveryGraph{}, nil
			}
		}, ws, ReasonInventoryRefused, true},
		"inventory refuses": {func(f *fixture) {
			f.mkdir(ws+"/fleet", 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner, 0700, 0, 0)
			q := hostruntime.RecoveryInventoryRequest{FleetProfile: hostruntime.Profile{Workspace: ws}}
			f.env.InventoryRequest = &q
			f.env.Inventory = func(context.Context, hostruntime.RecoveryInventoryRequest) (hostruntime.RecoveryGraph, error) {
				return hostruntime.RecoveryGraph{}, &hostruntime.RecoveryInventoryRefusal{Reason: "unclaimed route", Path: "fleet/" + owner + ".json"}
			}
		}, ws + "/fleet/" + owner + ".json", "unclaimed route", true},
		"request for another workspace": {func(f *fixture) {
			f.mkdir(ws+"/fleet", 0700, 0, 0)
			f.mkdir(ws+"/fleet/"+owner, 0700, 0, 0)
			q := hostruntime.RecoveryInventoryRequest{FleetProfile: hostruntime.Profile{Workspace: "/elsewhere"}}
			f.env.InventoryRequest = &q
			f.env.Inventory = func(context.Context, hostruntime.RecoveryInventoryRequest) (hostruntime.RecoveryGraph, error) {
				return hostruntime.RecoveryGraph{}, nil
			}
		}, ws, ReasonInventoryRequestMismatch, true},
		"workspace symlink": {func(f *fixture) {
			f.mkdir(ws+"/fleet", 0700, 0, 0)
			os.Symlink("/etc", f.host(ws+"/fleet/"+owner))
		}, ws + "/fleet/" + owner, ReasonSymlink, true},
		"workspace fifo":     {func(f *fixture) { syscall.Mkfifo(f.host(ws+"/runtime-base-profile.json"), 0600) }, ws + "/runtime-base-profile.json", ReasonContentSpecial, true},
		"hostile fleet name": {func(f *fixture) { f.mkdir(ws+"/fleet", 0700, 0, 0); f.mkdir(ws+"/fleet/..x", 0700, 0, 0) }, ws + "/fleet/..x", "unknown fleet path", true},
		"profile drift":      {func(f *fixture) { os.WriteFile(f.host("/etc/source/smoke.json"), []byte("{}"), 0600) }, cfg + "/smoke-profile.json", ReasonWorkspaceProfile, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, fixtureOptions{workspace: true})
			f.intent()
			if c.present {
				f.mkdir(ws, 0700, 0, 0)
			}
			c.setup(f)
			p := f.mustBuild()
			if c.reason != "" {
				if p.Applicable || !hasUnattributed(p, c.object, c.reason) {
					t.Fatalf("want %s %s, got %+v", c.object, c.reason, p.Unattributed)
				}
				return
			}
			o, ok := objectOf(p, ws)
			if !p.Applicable || !ok || o.Class != ClassRuntime {
				t.Fatalf("workspace not R: %+v %+v", o, p.Unattributed)
			}
			if c.present != (o.Disposition == DispositionRetain) {
				t.Fatal("present workspace not retained (Q1)", o)
			}
		})
	}
}

// treeSnapshot lists every path below root with its type, mode, size and
// content hash, without following links.
func treeSnapshot(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, _ := d.Info()
		b.WriteString(p + " " + info.Mode().String())
		if info.Mode().IsRegular() {
			c, _ := os.ReadFile(p)
			b.WriteString(" " + sha(c))
		}
		b.WriteString("\n")
		return nil
	})
	return b.String()
}
