//go:build linux

package m3teardown

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/serviceinstall"
)

// The accept-loss route of w3pp-e4-cold (m5_cold_loss.go): the W3″ fixture
// after the reset, as for the attach route, but r4 never attaches, mounts,
// log-checks or archives the image; it removes it after the verified dump and
// the drop.

// newLossFixture is the post-reset fixture under the accept-loss route, with
// the loss decision recorded and the service plan's layout taken from the
// fixture's own installed files (the completion receipt the fixture wrote,
// now inside the image, with every file's mode; preflight.json derived from
// its node-prepare input).
func newLossFixture(t *testing.T) *coldFixture {
	t.Helper()
	cf := newColdFixture(t, true)
	if err := AcceptLoss(coldTestLoss); err != nil {
		t.Fatal(err)
	}
	var done struct {
		PlanDigest string `json:"plan_sha256"`
		Files      []struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	raw, err := os.ReadFile(cf.env.path(coldImageTree + "/service-install/complete.json"))
	if err != nil || json.Unmarshal(raw, &done) != nil {
		t.Fatal("fixture completion", err)
	}
	l := installLayout{Digest: done.PlanDigest, DataDir: labMount()}
	for _, f := range done.Files {
		st, err := os.Stat(cf.env.path(f.Path))
		if err != nil {
			t.Fatal(err)
		}
		tf := serviceinstall.TeardownFile{Path: f.Path, Mode: uint32(st.Mode().Perm()), SHA256: f.SHA256}
		switch f.Path {
		case ConfigRoot + "/ticket":
			tf.Secret = true
		case ConfigRoot + "/preflight.json":
			tf.SHA256, tf.Derived = "", true
		}
		l.Files = append(l.Files, tf)
	}
	pin := digest(mustRead(t, cf.env.path(InputEtc+"/preflight.json")))
	l.source = func(path string) (string, string, bool) {
		if path == ConfigRoot+"/preflight.json" {
			return InputEtc + "/preflight.json", pin, true
		}
		return "", "", false
	}
	derived := mustRead(t, cf.env.path(ConfigRoot+"/preflight.json"))
	l.derive = func(path string, src []byte) ([]byte, error) {
		if digest(src) != pin {
			return nil, errors.New("source pin changed")
		}
		return derived, nil
	}
	cf.layout = &l
	old := loadInstallLayout
	loadInstallLayout = func(b []byte) (installLayout, error) {
		if !bytes.Equal(b, mustRead(t, cf.env.path(servicePlanPath()))) {
			return installLayout{}, errors.New("not the fixture's plan bytes")
		}
		return *cf.layout, nil
	}
	t.Cleanup(func() { loadInstallLayout = old })
	return cf
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// requireUnchanged: nothing attached, mounted, removed or dropped.
func (cf *coldFixture) requireUnchanged(t *testing.T) {
	t.Helper()
	l := cf.host.lab
	if l.attaches != 0 || l.mounts != 0 || l.logReads != 0 || l.attached || l.mounted || l.unmounts != 0 || l.detaches != 0 {
		t.Fatalf("the accept-loss route attached (%d), mounted (%d), read the log (%d) or released something", l.attaches, l.mounts, l.logReads)
	}
	if ok, _ := exists(cf.env.path(m5().Image)); !ok {
		t.Fatal("the image was removed")
	}
	if !cf.host.catalog.DatabaseExists || cf.host.stops[CPUnit] != 0 {
		t.Fatal("the database was dropped or the CP stopped")
	}
	if got := treeDigest(t, cf.env.path(coldImageTree)); got != cf.tree {
		t.Fatal("the image's tree changed")
	}
}

// TestM5W3ppColdLossEndToEnd: plan binds the unattached image by stat, the
// statement and the decision digest; apply archives everything outside the
// image, dumps, records 09a as not archived, drops, then removes the image
// (no 09b or 09c), and nothing ever attached, mounted or read the image.
func TestM5W3ppColdLossEndToEnd(t *testing.T) {
	cf := newLossFixture(t)
	l := cf.host.lab
	sha, m := cf.mustPlanCold()
	if l.attaches != 0 || l.mounts != 0 || l.logReads != 0 || l.attached || l.mounted {
		t.Fatalf("plan attached %d, mounted %d, read the log %d", l.attaches, l.mounts, l.logReads)
	}
	c := m.M5.Cold
	if c == nil || c.Loss == nil || c.LoopDevice != "" || c.MountOptions != "" || c.Log != (LabLog{}) || !reflect.DeepEqual(c.Mount, LabMount{}) || !reflect.DeepEqual(m.M5.LabMount, LabMount{}) {
		t.Fatalf("cold binding %+v", c)
	}
	img, _, err := cf.env.stat(m5().Image)
	if err != nil {
		t.Fatal(err)
	}
	if c.Loss.Image != m5().Image || c.Loss.Stat != img || c.Loss.Stat != m.M5.Image || c.Loss.Stat.Inode == 0 || c.Loss.Stat.Size != m5().ImageBytes ||
		c.Loss.CtimeNs <= 0 || c.Loss.MtimeNs <= 0 || c.Loss.NotArchived != lossStatement() || c.Loss.DecisionSHA256 != coldTestLoss || !strings.Contains(c.Loss.NotArchived, "or a separate reviewed decision accepts losing it") {
		t.Fatalf("loss binding %+v", c.Loss)
	}
	if c.BootID != coldTestBoot || c.BootAcceptanceSHA256 != coldTestAcceptance || len(c.Units) != 3 || !sameJSON(c.Forwarding, l.coldFwd) || c.MountPoint.Mode != 0o700 {
		t.Fatalf("cold binding %+v", c)
	}
	if m.M5.RevokedSeen || m.M5.RevokedExit != RevokedExitCold || m.M5.Abandon == nil || m.M5.Abandon.Owner != "" || len(m.M5.Abandon.Specials) != 0 || len(m.M5.Abandon.InPlace) != 0 ||
		!reflect.DeepEqual(m.M5.Abandon.CP, expectedAbandonCP(cf.a)) || !reflect.DeepEqual(m.M5.LabFS, Inventory{".": c.MountPoint}) {
		t.Fatalf("manifest %+v / %+v", m.M5, m.M5.Abandon)
	}
	if l.residueReads != 1 || len(l.exceptSkips) != 0 || l.coldFwdReads != 1 || m.InstallPlanSHA256 != cf.layout.Digest {
		t.Fatalf("plan's residue checks %d, workspace drains %v, forwarding reads %d", l.residueReads, l.exceptSkips, l.coldFwdReads)
	}
	r, err := cf.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	if l.attaches != 0 || l.mounts != 0 || l.logReads != 0 || l.unmounts != 0 || l.detaches != 0 || l.residueReads != 2 || len(l.drainExcept) != 0 || l.coldFwdReads != 3 {
		t.Fatalf("apply attached %d mounted %d unmounted %d detached %d; residue %d drains %v forwarding %d", l.attaches, l.mounts, l.unmounts, l.detaches, l.residueReads, l.drainExcept, l.coldFwdReads)
	}
	for _, step := range []string{stepQuarantine, stepLabUnmount, stepLabDetach} {
		if ok, _ := exists(cf.env.path(cf.env.stepFile(step, "intent"))); ok {
			t.Fatalf("%s ran on the accept-loss route", step)
		}
	}
	if ok, _ := exists(cf.env.path(labArchiveTarget())); ok {
		t.Fatal("the image's contents were archived")
	}
	if r.M5 == nil || r.M5.Unmounted || r.M5.LoopDetached || !r.M5.ImageRemoved || !reflect.DeepEqual(r.M5.Cold, c) || r.M5.LabArchive.NotArchived != m5().Image ||
		r.M5.LabArchive.NotArchivedWhy != lossStatement() || r.M5.LabArchive.LossDecisionSHA256 != coldTestLoss || r.M5.LabArchive.Files != 0 || r.M5.RevokedMarker ||
		r.Database != DatabaseDrop || r.DatabasePresent || r.M5.HelperClose != helperCloseCold || r.M5.Abandon == nil || len(r.M5.Abandon.Moved) != 0 {
		t.Fatalf("receipt %+v", r.M5)
	}
	// Everything outside the image was archived as the shape archived it.
	for _, en := range m.Entries {
		if en.Present {
			if ok, _ := exists(cf.env.path(en.Target)); !ok {
				t.Fatalf("%s was not archived to %s", en.Source, en.Target)
			}
		}
	}
	for _, p := range []string{m5().Image, m5().ImageDir, labMount()} {
		if ok, _ := exists(cf.env.path(p)); ok {
			t.Fatalf("%s remains", p)
		}
	}
	if got := treeDigest(t, cf.env.path(coldImageTree)); got != cf.tree {
		t.Fatal("the image's tree was read or changed")
	}
	again, err := cf.apply(sha)
	if err != nil || !bytes.Equal(canonical(again.M5), canonical(r.M5)) {
		t.Fatal("re-run of a completed apply differs", err)
	}
}

// TestM5W3ppColdLossUnrelatedLoopOnReceiptDevice (review #816): the data-fs
// receipt's loop device was of the installation boot. On the run boot the
// kernel may have given that device number to another backing file; the
// accept-loss route never attaches, so only a device backed by the image
// refuses, through to the receipt (m5Finish), whose refusal would come after
// the image is gone.
func TestM5W3ppColdLossUnrelatedLoopOnReceiptDevice(t *testing.T) {
	cf := newLossFixture(t)
	l := cf.host.lab
	l.attached, l.device, l.backing = true, "", "/var/lib/snapd/snaps/core22_1380.snap"
	sha, _ := cf.mustPlanCold()
	r, err := cf.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	if !r.M5.ImageRemoved || r.M5.LoopDetached || l.detaches != 0 || !l.attached {
		t.Fatalf("receipt %+v; detaches %d", r.M5, l.detaches)
	}
}

// TestM5W3ppColdLossPlanRefuses: every plan refusal leaves lab02 unchanged
// (no attach, no mount, no manifest).
func TestM5W3ppColdLossPlanRefuses(t *testing.T) {
	cases := []struct {
		name string
		edit func(cf *coldFixture)
		want string
	}{
		{"no loss decision", func(cf *coldFixture) { lossDecisionSHA256 = "" }, "--loss-decision-sha256"},
		{"no accepted boot", func(cf *coldFixture) { acceptedBoot, acceptedBootSHA256 = "", "" }, "none was given"},
		{"a unit started", func(cf *coldFixture) {
			cf.host.lab.details[HelperUnit] = UnitDetail{Result: "success", ExecMainCode: 1, ExecMainPID: 4100, ExecMainStartMonotonic: 9}
		}, "not the never-started form"},
		{"a new row", func(cf *coldFixture) { cf.host.lab.abandon.Checkpoints[0].Suspended = true }, "open control-plane rows differ"},
		{"the node not revoked", func(cf *coldFixture) { cf.host.cp.Nodes[0].State, cf.host.cp.Nodes[0].Revoked = "Validating", false }, "node is not revoked"},
		{"a loop holds the image", func(cf *coldFixture) { cf.host.lab.extraLoops = []string{"/dev/loop9"} }, "removes the lab image unattached"},
		{"the image attached", func(cf *coldFixture) {
			l := cf.host.lab
			l.attached, l.backing, l.device = true, m5().Image, "/dev/loop5"
		}, "removes the lab image unattached"},
		{"something mounted below", func(cf *coldFixture) { cf.host.lab.nested = []string{labMount() + "/x"} }, "removes the lab image unattached"},
		{"an fstab line", func(cf *coldFixture) { cf.host.lab.persistent = []string{"/etc/fstab: x"} }, "removes the lab image unattached"},
		{"the mount point not empty", func(cf *coldFixture) { cf.file(labMount()+"/service-network", "x", 0o600) }, "not the empty root 0700 directory"},
		{"the mount point 0755", func(cf *coldFixture) { os.Chmod(cf.env.path(labMount()), 0o755) }, "not the empty root 0700 directory"},
		{"the data XFS read-only", func(cf *coldFixture) { cf.host.lab.dataOptions = []string{"ro"} }, "data XFS"},
		{"the image another size", func(cf *coldFixture) { os.Truncate(cf.env.path(m5().Image), m5().ImageBytes-1) }, "not the root 0600 image"},
		{"the image gone", func(cf *coldFixture) { os.Remove(cf.env.path(m5().Image)) }, "image directory holds other paths"},
		{"the forwarding check refuses", func(cf *coldFixture) {
			cf.host.lab.coldFwdErr = errors.New("recovery required: not the plan's recorded pre-preparation state")
		}, "pre-preparation"},
		{"the forwarding of another boot", func(cf *coldFixture) { cf.host.lab.coldFwd = coldForwardingJSON(BootID) }, "not of boot"},
		{"runtime residue", func(cf *coldFixture) { cf.host.lab.residueErr = errors.New("owned runtime namespace") }, "runtime residue verifier"},
		{"a managed namespace", func(cf *coldFixture) { cf.host.netns = []string{"ac-persistent-" + cf.a.Owner} }, "managed network namespace"},
		{"the plan digest", func(cf *coldFixture) { cf.layout.Digest = strings.Repeat("d", 64) }, "service plan is not the installation's"},
		{"the plan's data directory", func(cf *coldFixture) { cf.layout.DataDir = DataRoot }, "service plan is not the installation's"},
		{"an installed file drifted", func(cf *coldFixture) {
			os.Remove(cf.env.path(ConfigRoot + "/server-ca.pem"))
			cf.file(ConfigRoot+"/server-ca.pem", "another ca", 0o600)
		}, "not the bytes the service plan fixes"},
		{"a file's mode", func(cf *coldFixture) { os.Chmod(cf.env.path(ConfigRoot+"/server-ca.pem"), 0o640) }, "not the service plan's mode"},
		{"a planned file missing", func(cf *coldFixture) {
			cf.layout.Files = append(cf.layout.Files, serviceinstall.TeardownFile{Path: ConfigRoot + "/runtime-trust.json", Mode: 0o600, SHA256: strings.Repeat("a", 64)})
		}, "installed file is missing"},
		{"a plan file with no bytes", func(cf *coldFixture) { cf.layout.Files[0].SHA256 = "" }, "fixes no bytes"},
		{"a derived file's source pin", func(cf *coldFixture) {
			src := cf.layout.source
			cf.layout.source = func(p string) (string, string, bool) { s, _, ok := src(p); return s, strings.Repeat("0", 64), ok }
		}, "pinned source of"},
		{"a derived file drifted", func(cf *coldFixture) {
			os.Remove(cf.env.path(ConfigRoot + "/preflight.json"))
			cf.file(ConfigRoot+"/preflight.json", `{"artifacts":[]}`, 0o600)
		}, "not the bytes the service plan derives"},
		{"a derived file from elsewhere", func(cf *coldFixture) {
			cf.layout.source = func(string) (string, string, bool) { return "/etc/other/preflight.json", "", true }
		}, "has no pinned source"},
		{"the helper configuration", func(cf *coldFixture) {
			for i, f := range cf.layout.Files {
				if f.Path == HelperConfig {
					cf.layout.Files = append(cf.layout.Files[:i], cf.layout.Files[i+1:]...)
					break
				}
			}
		}, "helper configuration is not the one"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cf := newLossFixture(t)
			c.edit(cf)
			cf.tree = treeDigest(t, cf.env.path(coldImageTree))
			_, _, err := cf.planCold()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			l := cf.host.lab
			if l.attaches != 0 || l.mounts != 0 || l.logReads != 0 || l.unmounts != 0 || l.detaches != 0 {
				t.Fatal("a refused accept-loss plan attached, mounted or released something")
			}
			if ok, _ := exists(cf.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("a refused plan wrote a manifest")
			}
			if got := treeDigest(t, cf.env.path(coldImageTree)); got != cf.tree {
				t.Fatal("the image's tree changed")
			}
		})
	}
}

// TestM5W3ppColdLossApplyRefuses: apply drift, a changed image identity, the
// decision digest, and an unverified dump before the removal each refuse
// with lab02 unchanged by the refused step.
func TestM5W3ppColdLossApplyRefuses(t *testing.T) {
	replaceImage := func(cf *coldFixture) {
		// A re-created file may get the same inode number (overlayfs, XFS);
		// its ctime is new.
		time.Sleep(10 * time.Millisecond)
		os.Remove(cf.env.path(m5().Image))
		f, err := os.OpenFile(cf.env.path(m5().Image), os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			cf.t.Fatal(err)
		}
		f.Truncate(m5().ImageBytes)
		f.Close()
		os.Chmod(cf.env.path(m5().Image), 0o600)
	}
	for _, c := range []struct {
		name, want string
		edit       func(cf *coldFixture)
	}{
		{"the image replaced (another inode)", "not the planned inode", replaceImage},
		{"the image gone", "not the planned inode", func(cf *coldFixture) { os.Remove(cf.env.path(m5().Image)) }},
		{"the image's mode", "not the planned inode", func(cf *coldFixture) { os.Chmod(cf.env.path(m5().Image), 0o644) }},
		// A chmod there and back keeps every stat field but the ctime.
		{"the image's ctime", "not the planned inode", func(cf *coldFixture) {
			time.Sleep(10 * time.Millisecond)
			os.Chmod(cf.env.path(m5().Image), 0o644)
			os.Chmod(cf.env.path(m5().Image), 0o600)
		}},
		{"the image written", "not the planned inode", func(cf *coldFixture) {
			time.Sleep(10 * time.Millisecond)
			f, _ := os.OpenFile(cf.env.path(m5().Image), os.O_WRONLY, 0)
			f.WriteAt([]byte("x"), 0)
			f.Close()
		}},
		{"a loop attached", "a loop device holds the lab image", func(cf *coldFixture) {
			l := cf.host.lab
			l.attached, l.backing, l.device = true, m5().Image, "/dev/loop5"
		}},
		{"something mounted", "mounts nothing", func(cf *coldFixture) { cf.host.lab.mounted, cf.host.lab.mountID = true, "77" }},
		{"something mounted below", "persistent or nested mount", func(cf *coldFixture) { cf.host.lab.nested = []string{labMount() + "/x"} }},
		{"the mount point written", "the lab mount point changed since plan", func(cf *coldFixture) { cf.file(labMount()+"/x", "x", 0o600) }},
		{"a unit started", "not the never-started form", func(cf *coldFixture) {
			cf.host.lab.details[NetworkUnit] = UnitDetail{Result: "success", ExecMainCode: 1, ExecMainPID: 4201, ExecMainStartMonotonic: 4}
		}},
		{"the forwarding changed", "forwarding state changed since plan", func(cf *coldFixture) {
			cf.host.lab.coldFwd = json.RawMessage(`{"boot_id":"` + coldTestBoot + `","values":{"ip_forward":1}}`)
		}},
		{"a new row", "changed since plan", func(cf *coldFixture) { cf.host.lab.abandon.Checkpoints[0].Abort = true }},
		{"runtime residue at 03", "runtime residue verifier", func(cf *coldFixture) { cf.host.lab.residueErr = errors.New("owned runtime namespace") }},
		{"no loss decision", "--loss-decision-sha256", func(cf *coldFixture) { lossDecisionSHA256 = "" }},
		{"another loss decision", "manifest M5 binding differs", func(cf *coldFixture) { lossDecisionSHA256 = strings.Repeat("e", 64) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			cf := newLossFixture(t)
			sha, _ := cf.mustPlanCold()
			c.edit(cf)
			_, err := cf.apply(sha)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			if !cf.host.catalog.DatabaseExists || cf.host.stops[CPUnit] != 0 {
				t.Fatal("apply dropped the database or stopped the CP before refusing")
			}
			if c.name != "the image gone" {
				if ok, _ := exists(cf.env.path(m5().Image)); !ok {
					t.Fatal("apply removed the image before refusing")
				}
			}
		})
	}
	// A changed image identity after the dump, before the drop: refused at
	// the next guard, the database kept.
	t.Run("the image replaced after the dump", func(t *testing.T) {
		cf := newLossFixture(t)
		sha, _ := cf.mustPlanCold()
		cf.env.Fault = func(p string) error {
			if p == "dump:after-chmod" {
				replaceImage(cf)
			}
			return nil
		}
		if _, err := cf.apply(sha); err == nil || !strings.Contains(err.Error(), "not the planned inode") {
			t.Fatalf("got %v", err)
		}
		if !cf.host.catalog.DatabaseExists {
			t.Fatal("the database was dropped after the image changed")
		}
	})
	// The dump not verified at 09d: no 07 record, the dump on disk another
	// file, or no 08 record. The image stays.
	for name, tamper := range map[string]func(cf *coldFixture){
		"no 07 record": func(cf *coldFixture) { os.Remove(cf.env.path(cf.env.stepFile(stepDump, "done"))) },
		"the dump replaced": func(cf *coldFixture) {
			p := cf.env.path(StateDir + "/" + dumpName)
			os.Chmod(p, 0o600)
			os.WriteFile(p, []byte("not the dump"), 0o400)
			os.Chmod(p, 0o400)
		},
		// Review #816: the same size with other bytes (only the SHA-256
		// tells), and the verified bytes no longer root 0400.
		"the dump's bytes changed, same size": func(cf *coldFixture) {
			p := cf.env.path(StateDir + "/" + dumpName)
			b, err := os.ReadFile(p)
			if err != nil || len(b) == 0 {
				panic("the fixture's dump is unreadable or empty")
			}
			b[len(b)-1] ^= 0xff
			os.Chmod(p, 0o600)
			os.WriteFile(p, b, 0o400)
			os.Chmod(p, 0o400)
		},
		"the dump writable": func(cf *coldFixture) { os.Chmod(cf.env.path(StateDir+"/"+dumpName), 0o600) },
		"the dump gone":     func(cf *coldFixture) { os.Remove(cf.env.path(StateDir + "/" + dumpName)) },
		"no 08 record":      func(cf *coldFixture) { os.Remove(cf.env.path(cf.env.stepFile(stepDatabase, "done"))) },
	} {
		t.Run("09d: "+name, func(t *testing.T) {
			cf := newLossFixture(t)
			sha, _ := cf.mustPlanCold()
			cf.env.Fault = func(p string) error {
				if p == "lab-image:before" {
					tamper(cf)
				}
				return nil
			}
			_, err := cf.apply(sha)
			if err == nil || !strings.HasPrefix(err.Error(), stepLabImage+": ") {
				t.Fatalf("got %v, want a refusal at %s", err, stepLabImage)
			}
			if ok, _ := exists(cf.env.path(m5().Image)); !ok {
				t.Fatal("the image was removed without the verified dump")
			}
			if ok, _ := exists(cf.env.path(cf.env.stepFile(stepLabImage, "intent"))); ok {
				t.Fatal("09d wrote its intent without the verified dump")
			}
		})
	}
	t.Run("a tampered manifest", func(t *testing.T) {
		for name, edit := range map[string]func(m map[string]any){
			"the decision digest": func(m map[string]any) {
				m["cold"].(map[string]any)["accept_loss"].(map[string]any)["loss_decision_sha256"] = strings.Repeat("e", 64)
			},
			"no decision digest": func(m map[string]any) {
				delete(m["cold"].(map[string]any)["accept_loss"].(map[string]any), "loss_decision_sha256")
			},
			"the statement": func(m map[string]any) {
				m["cold"].(map[string]any)["accept_loss"].(map[string]any)["not_archived"] = "archived"
			},
			"the image inode": func(m map[string]any) {
				st := m["cold"].(map[string]any)["accept_loss"].(map[string]any)["image_stat"].(map[string]any)
				st["inode"] = st["inode"].(float64) + 1
			},
			"the image ctime": func(m map[string]any) {
				l := m["cold"].(map[string]any)["accept_loss"].(map[string]any)
				l["image_ctime_ns"] = l["image_ctime_ns"].(float64) + 1e9
			},
			"no loss binding": func(m map[string]any) { delete(m["cold"].(map[string]any), "accept_loss") },
			"a loop device":   func(m map[string]any) { m["cold"].(map[string]any)["loop_device"] = "/dev/loop5" },
			"the marker seen": func(m map[string]any) { m["revoked_marker"] = true },
			"an owner subtree": func(m map[string]any) {
				m["abandon"].(map[string]any)["owner_inventory_sha256"] = strings.Repeat("a", 64)
			},
			"a lab inventory": func(m map[string]any) { m["lab_fs"].(map[string]any)["x"] = map[string]any{"kind": "file"} },
		} {
			t.Run(name, func(t *testing.T) {
				cf := newLossFixture(t)
				cf.mustPlanCold()
				p := StateDir + "/" + manifestName
				var m map[string]any
				raw, err := os.ReadFile(cf.env.path(p))
				if err != nil || json.Unmarshal(raw, &m) != nil {
					t.Fatal(err)
				}
				edit(m["m5"].(map[string]any))
				out, _ := json.Marshal(m)
				if err = os.WriteFile(cf.env.path(p), out, 0o600); err != nil {
					t.Fatal(err)
				}
				// A bound ctime that is not the image's passes the binding's
				// shape check and refuses at 00's identity guard.
				want := "manifest M5 binding differs"
				if name == "the image ctime" {
					want = "00-workload-recheck: refusing: the lab image is not the planned inode"
				}
				if _, err = cf.apply(digest(out)); err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("got %v", err)
				}
				cf.requireUnchanged(t)
			})
		}
	})
	// After 09d's intent the guard no longer looks at the image (its unlink
	// may have happened); 09d itself re-checks the identity on a resume.
	t.Run("the image replaced after 09d's intent", func(t *testing.T) {
		cf := newLossFixture(t)
		sha, _ := cf.mustPlanCold()
		cf.env.Fault = func(p string) error {
			if p == "lab-image:after-intent" {
				replaceImage(cf)
				return errors.New("injected crash")
			}
			return nil
		}
		if _, err := cf.apply(sha); err == nil || !strings.Contains(err.Error(), "injected crash") {
			t.Fatalf("got %v", err)
		}
		cf.env.Fault = nil
		if _, err := cf.apply(sha); err == nil || !strings.HasPrefix(err.Error(), stepLabImage+": ") || !strings.Contains(err.Error(), "not the planned inode") {
			t.Fatalf("got %v", err)
		}
		if ok, _ := exists(cf.env.path(m5().Image)); !ok {
			t.Fatal("09d removed a replaced image on resume")
		}
	})
	// 09a on the accept-loss route refuses a lab-fs archive it did not make.
	t.Run("a lab archive in the data anchor", func(t *testing.T) {
		cf := newLossFixture(t)
		sha, _ := cf.mustPlanCold()
		cf.env.Fault = func(p string) error {
			if p == "anchor:before-rename:"+labDataAnchor() {
				cf.dir(labDataAnchor()+anchorCreating+"/"+labFSDir, 0o700)
			}
			return nil
		}
		if _, err := cf.apply(sha); err == nil || !strings.HasPrefix(err.Error(), stepLabArchive+": ") || !strings.Contains(err.Error(), "a lab filesystem archive exists") {
			t.Fatalf("got %v", err)
		}
		if !cf.host.catalog.DatabaseExists {
			t.Fatal("the database was dropped")
		}
	})
	t.Run("a crash before 09d resumes", func(t *testing.T) {
		cf := newLossFixture(t)
		sha, _ := cf.mustPlanCold()
		cf.env.Fault = func(p string) error {
			if p == "lab-image:after-unlink" {
				return errors.New("injected crash")
			}
			return nil
		}
		if _, err := cf.apply(sha); err == nil || !strings.Contains(err.Error(), "injected crash") {
			t.Fatalf("got %v", err)
		}
		cf.env.Fault = nil
		if _, err := cf.apply(sha); err != nil {
			t.Fatal(err)
		}
	})
}

// TestLoopReleaseWaitsForTheKernel: a loop device the kernel detaches only
// after losetup -d returned (the asynchronous autoclear) passes both release
// checks within the bounded wait; one that never goes still refuses.
func TestLoopReleaseWaitsForTheKernel(t *testing.T) {
	t.Run("09c: a delayed release", func(t *testing.T) {
		cf := newM5W3ppColdFixture(t)
		sha, _ := cf.mustPlanCold()
		cf.host.lab.releaseAfter = 5
		if _, err := cf.apply(sha); err != nil {
			t.Fatal(err)
		}
		if cf.host.lab.attached || cf.host.lab.releasePending != 0 {
			t.Fatal("the release did not complete")
		}
	})
	t.Run("09c: no release refuses", func(t *testing.T) {
		cf := newM5W3ppColdFixture(t)
		sha, _ := cf.mustPlanCold()
		cf.host.lab.detachKeeps = true
		_, err := cf.apply(sha)
		if err == nil || !strings.HasPrefix(err.Error(), stepLabDetach+": ") || !strings.Contains(err.Error(), "still holds the image") {
			t.Fatalf("got %v", err)
		}
		if ok, _ := exists(cf.env.path(m5().Image)); !ok {
			t.Fatal("the image was removed while a loop device held it")
		}
	})
	t.Run("plan's release: a delayed release", func(t *testing.T) {
		cf := newM5W3ppColdFixture(t)
		// MC-R r2's refusal: the log check, then the release.
		cf.host.lab.coldLog = &LabLog{Tail: "78163", Head: "78167", State: "DIRTY", Transactions: 2, SuperblockItems: 1, OtherItems: 1, FirstOther: "INO:"}
		cf.host.lab.releaseAfter = 5
		_, _, err := cf.planCold()
		if err == nil || !strings.Contains(err.Error(), "unreplayed changes beyond the superblock") {
			t.Fatalf("got %v", err)
		}
		if strings.Contains(err.Error(), "releasing the read-only lab attach failed") {
			t.Fatalf("a delayed kernel detach was judged a failed release: %v", err)
		}
		cf.requireReleased(t)
	})
	t.Run("plan's release: an immediate check would have failed", func(t *testing.T) {
		cf := newM5W3ppColdFixture(t)
		cf.host.lab.coldLog = &LabLog{Tail: "78163", Head: "78167", State: "DIRTY", Transactions: 2, SuperblockItems: 1, OtherItems: 1, FirstOther: "INO:"}
		cf.host.lab.releaseAfter = 5
		saved := loopReleaseWait
		loopReleaseWait = 0
		t.Cleanup(func() { loopReleaseWait = saved })
		_, _, err := cf.planCold()
		if err == nil || !strings.Contains(err.Error(), "loop devices still hold the image") {
			t.Fatalf("got %v; the fixture does not delay the release", err)
		}
	})
}

// TestAwaitLoopRelease: the wait is bounded, re-reads every poll, and
// returns at once when already released.
func TestAwaitLoopRelease(t *testing.T) {
	cf := newM5W3ppColdFixture(t)
	h := cf.host
	h.lab.attached, h.lab.backing, h.lab.device = true, m5().Image, "/dev/loop5"
	released := func(st LabFSState) bool { return len(st.LoopsForImage) == 0 }
	before := h.lab.labReads
	if _, ok, err := awaitLoopRelease(context.Background(), h, released); err != nil || ok {
		t.Fatalf("a held device released: %v %v", ok, err)
	}
	if h.lab.labReads-before < 3 {
		t.Fatalf("the wait read the stack %d times", h.lab.labReads-before)
	}
	h.lab.attached = false
	before = h.lab.labReads
	if _, ok, err := awaitLoopRelease(context.Background(), h, released); err != nil || !ok || h.lab.labReads-before != 1 {
		t.Fatalf("an released device: %v %v after %d reads", ok, err, h.lab.labReads-before)
	}
}
