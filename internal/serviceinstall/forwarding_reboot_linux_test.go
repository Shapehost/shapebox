//go:build linux

package serviceinstall

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestForwardingNotPreparedAfterReboot: the post-reboot form of the
// forwarding check (M5 r4 abandon mode w3pp-e4-cold). It passes exactly when
// the journal holds only the installation boot's completed preparation and
// the live snapshot of another boot is the recorded pre-preparation state in
// every IPv4 setting and interface name; every other state refuses and names
// what differs.
func TestForwardingNotPreparedAfterReboot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	const installBoot = "00000000-0000-0000-0000-000000000001"
	const coldBoot = "00000000-0000-0000-0000-0000000000c0"
	sha := strings.Repeat("a", 64)
	before := forwardingFixture()
	// The cold boot's live snapshot: the boot defaults, which equal the
	// installation's recorded pre-preparation state; another kernel release,
	// namespace identity and interface index are per-boot identities.
	live := func() ForwardingSnapshot {
		return rebootedBefore(before, ForwardingSnapshot{BootID: coldBoot, Kernel: "6.8.0-151-generic", Namespace: "net:[4026531840]", Interfaces: map[string]int{"eth0": 3}})
	}
	setup := func(t *testing.T) string {
		t.Helper()
		root, e := os.MkdirTemp("/run", "shapebox-reboot-forwarding-")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { os.RemoveAll(root) })
		if e = os.Chmod(root, 0o700); e != nil {
			t.Fatal(e)
		}
		dir := filepath.Join(root, installBoot)
		if e = os.Mkdir(dir, 0o700); e != nil {
			t.Fatal(e)
		}
		writeRebootJSON(t, filepath.Join(dir, "intent.json"), networkIntent{1, sha, before})
		writeRebootJSON(t, filepath.Join(dir, "complete.json"), networkCompletion{1, sha, forwardingTarget(before)})
		return root
	}
	t.Run("the boot defaults pass", func(t *testing.T) {
		root := setup(t)
		if e := verifyForwardingNotPreparedAfterReboot(root, sha, installBoot, live()); e != nil {
			t.Fatal(e)
		}
	})
	refuse := func(t *testing.T, root, want string, now ForwardingSnapshot) {
		t.Helper()
		e := verifyForwardingNotPreparedAfterReboot(root, sha, installBoot, now)
		if e == nil || !errors.Is(e, ErrRecoveryRequired) || !strings.Contains(e.Error(), want) {
			t.Fatalf("got %v, want a refusal naming %q", e, want)
		}
	}
	t.Run("still on the installation boot", func(t *testing.T) {
		root := setup(t)
		now := live()
		now.BootID = installBoot
		refuse(t, root, "still on the installation boot", now)
	})
	t.Run("forwarding prepared on this boot", func(t *testing.T) {
		root := setup(t)
		if e := os.Mkdir(filepath.Join(root, coldBoot), 0o700); e != nil {
			t.Fatal(e)
		}
		refuse(t, root, "ran on this boot", live())
	})
	t.Run("ip_forward on", func(t *testing.T) {
		now := live()
		now.Values["ip_forward"], now.Values["all/forwarding"] = 1, 1
		refuse(t, setup(t), "IPv4 setting all/forwarding=1 (record 0)", now)
	})
	t.Run("an interface forwarding", func(t *testing.T) {
		now := live()
		now.Values["eth0/forwarding"] = 1
		refuse(t, setup(t), "IPv4 setting eth0/forwarding=1 (record 0)", now)
	})
	t.Run("another setting", func(t *testing.T) {
		now := live()
		now.Values["all/rp_filter"] = 1
		refuse(t, setup(t), "all/rp_filter=1", now)
	})
	t.Run("an extra interface", func(t *testing.T) {
		now := live()
		now.Interfaces["acpo833f570589"] = 9
		now.Values["acpo833f570589/forwarding"], now.Values["acpo833f570589/accept_redirects"] = 0, 1
		refuse(t, setup(t), "interface acpo833f570589 (ifindex 9), which is not in the record", now)
	})
	t.Run("an interface gone", func(t *testing.T) {
		now := live()
		delete(now.Interfaces, "eth0")
		for k := range now.Values {
			if strings.HasPrefix(k, "eth0/") {
				delete(now.Values, k)
			}
		}
		refuse(t, setup(t), "interface eth0 (ifindex 2 in the record), which is gone", now)
	})
	t.Run("a rollback record", func(t *testing.T) {
		root := setup(t)
		writeRebootJSON(t, filepath.Join(root, installBoot, "rollback.json"), map[string]int{"version": 1})
		refuse(t, root, "not exactly intent.json and complete.json", live())
	})
	t.Run("no completion", func(t *testing.T) {
		root := setup(t)
		os.Remove(filepath.Join(root, installBoot, "complete.json"))
		refuse(t, root, "not exactly intent.json and complete.json", live())
	})
	t.Run("another configuration", func(t *testing.T) {
		root := setup(t)
		dir := filepath.Join(root, installBoot)
		os.Remove(filepath.Join(dir, "intent.json"))
		writeRebootJSON(t, filepath.Join(dir, "intent.json"), networkIntent{1, strings.Repeat("b", 64), before})
		refuse(t, root, "not one completed preparation", live())
	})
	t.Run("a completion that is not the target", func(t *testing.T) {
		root := setup(t)
		dir := filepath.Join(root, installBoot)
		os.Remove(filepath.Join(dir, "complete.json"))
		writeRebootJSON(t, filepath.Join(dir, "complete.json"), networkCompletion{1, sha, before})
		refuse(t, root, "not one completed preparation", live())
	})
	t.Run("an intent of another boot", func(t *testing.T) {
		root := setup(t)
		dir := filepath.Join(root, installBoot)
		other := before
		other.BootID = "00000000-0000-0000-0000-000000000002"
		os.Remove(filepath.Join(dir, "intent.json"))
		os.Remove(filepath.Join(dir, "complete.json"))
		writeRebootJSON(t, filepath.Join(dir, "intent.json"), networkIntent{1, sha, other})
		writeRebootJSON(t, filepath.Join(dir, "complete.json"), networkCompletion{1, sha, forwardingTarget(other)})
		refuse(t, root, "not one completed preparation", live())
	})
	t.Run("another journal entry", func(t *testing.T) {
		root := setup(t)
		if e := os.Mkdir(filepath.Join(root, "00000000-0000-0000-0000-000000000003"), 0o700); e != nil {
			t.Fatal(e)
		}
		refuse(t, root, "unexpected forwarding journal entry", live())
	})
	t.Run("no installation journal", func(t *testing.T) {
		root := setup(t)
		os.RemoveAll(filepath.Join(root, installBoot))
		refuse(t, root, "does not hold exactly the installation boot's forwarding journal", live())
	})
	t.Run("an unprotected journal", func(t *testing.T) {
		root := setup(t)
		os.Chmod(root, 0o755)
		if e := verifyForwardingNotPreparedAfterReboot(root, sha, installBoot, live()); e == nil {
			t.Fatal("a 0755 journal root passed")
		}
	})
	t.Run("an invalid installation boot", func(t *testing.T) {
		if e := verifyForwardingNotPreparedAfterReboot(setup(t), sha, "462f4777", live()); e == nil {
			t.Fatal("an invalid installation boot passed")
		}
	})
}

func writeRebootJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, _ := json.Marshal(v)
	if e := os.WriteFile(path, b, 0o600); e != nil {
		t.Fatal(e)
	}
}

// TestRebootedBeforeKeepsTheRecordedSettings: the comparison target takes
// only per-boot identities from the live snapshot, never a setting.
func TestRebootedBeforeKeepsTheRecordedSettings(t *testing.T) {
	before := forwardingFixture()
	now := forwardingTarget(before)
	now.BootID, now.Kernel, now.Namespace = "00000000-0000-0000-0000-0000000000c0", "6.8.0-151-generic", "net:[9]"
	now.Interfaces = map[string]int{"eth0": 7, "veth9": 8}
	got := rebootedBefore(before, now)
	if got.BootID != now.BootID || got.Kernel != now.Kernel || got.Namespace != now.Namespace || len(got.Interfaces) != 1 || got.Interfaces["eth0"] != 7 {
		t.Fatalf("identities %+v", got)
	}
	if got.Values["ip_forward"] != 0 || got.Values["eth0/forwarding"] != 0 || len(got.Values) != len(before.Values) {
		t.Fatalf("settings %+v", got.Values)
	}
	got.Values["ip_forward"] = 1
	if before.Values["ip_forward"] != 0 {
		t.Fatal("rebootedBefore aliases the record's settings")
	}
}

// TestRuntimeDrainedExceptHeldChecksTheRuntimeFirst: the post-reset drain's
// runtime half is the unmodified one (an owned namespace refuses before any
// workspace walk), and the held claim must be one exact operation ID.
func TestRuntimeDrainedExceptHeldChecksTheRuntimeFirst(t *testing.T) {
	skip := []string{"fleet/833f57058976630f998b5fa73aa01e71", "fleet/833f57058976630f998b5fa73aa01e71.json"}
	for _, held := range []string{"", "833f5705", strings.Repeat("A", 32), "../" + strings.Repeat("a", 29)} {
		if e := VerifyForwardingRuntimeDrainedExceptHeld(context.Background(), skip, held); !errors.Is(e, errAbandonedFleetPaths) {
			t.Fatalf("held %q passed", held)
		}
	}
	if os.Geteuid() != 0 {
		t.Skip("root required for the /run/netns fixture")
	}
	if e := os.MkdirAll("/run/netns", 0o755); e != nil {
		t.Fatal(e)
	}
	ns, e := os.CreateTemp("/run/netns", "ac-persistent-test-")
	if e != nil {
		t.Fatal(e)
	}
	ns.Close()
	defer os.Remove(ns.Name())
	e = VerifyForwardingRuntimeDrainedExceptHeld(context.Background(), skip, "833f57058976630f998b5fa73aa01e71")
	if e == nil || !strings.Contains(e.Error(), "owned runtime namespace") {
		t.Fatalf("an owned namespace: %v", e)
	}
	if e = forwardingRuntimeResidue(context.Background()); e == nil || !strings.Contains(e.Error(), "owned runtime namespace") {
		t.Fatalf("the residue half: %v", e)
	}
}

// TestForwardingNotPreparedFromPlan: the accept-loss form of the post-reboot
// check (M5 r4 w3pp-e4-cold, the forwarding journal inside the unmounted lab
// image). It passes exactly when the installed configuration binds the plan,
// the plan recorded the installation boot's pre-preparation state, no
// journal is visible, and the live snapshot of another boot is that state in
// every IPv4 setting and interface name.
func TestForwardingNotPreparedFromPlan(t *testing.T) {
	const installBoot = "00000000-0000-0000-0000-000000000001"
	const coldBoot = "00000000-0000-0000-0000-0000000000c0"
	sha := strings.Repeat("a", 64)
	before := forwardingFixture()
	live := func() ForwardingSnapshot {
		return rebootedBefore(before, ForwardingSnapshot{BootID: coldBoot, Kernel: "6.8.0-151-generic", Namespace: "net:[4026531840]", Interfaces: map[string]int{"eth0": 3}})
	}
	setup := func(t *testing.T) (networkConfig, Plan) {
		t.Helper()
		data := t.TempDir()
		p := Plan{Digest: sha, Forwarding: &ForwardingPlan{Before: before}}
		p.Config.Installer.DataDir = data
		return networkConfig{Version: 1, DataDir: data, PlanDigest: sha}, p
	}
	c, p := setup(t)
	if e := verifyForwardingNotPreparedFromPlan(c, p, installBoot, live()); e != nil {
		t.Fatal(e)
	}
	refuse := func(t *testing.T, c networkConfig, p Plan, now ForwardingSnapshot, want string) {
		t.Helper()
		e := verifyForwardingNotPreparedFromPlan(c, p, installBoot, now)
		if e == nil || !errors.Is(e, ErrRecoveryRequired) || !strings.Contains(e.Error(), want) {
			t.Fatalf("got %v, want a refusal naming %q", e, want)
		}
	}
	for name, c0 := range map[string]struct {
		edit func(c *networkConfig, p *Plan, now *ForwardingSnapshot)
		want string
	}{
		"still on the installation boot": {func(c *networkConfig, p *Plan, now *ForwardingSnapshot) { now.BootID = installBoot }, "still on the installation boot"},
		"another plan digest":            {func(c *networkConfig, p *Plan, now *ForwardingSnapshot) { c.PlanDigest = strings.Repeat("b", 64) }, "does not bind this plan"},
		"another data directory":         {func(c *networkConfig, p *Plan, now *ForwardingSnapshot) { c.DataDir = "/var/lib/other" }, "does not bind this plan"},
		"no forwarding in the plan":      {func(c *networkConfig, p *Plan, now *ForwardingSnapshot) { p.Forwarding = nil }, "records no owned forwarding"},
		"a before of another boot": {func(c *networkConfig, p *Plan, now *ForwardingSnapshot) {
			b := before
			b.BootID = "00000000-0000-0000-0000-000000000002"
			p.Forwarding = &ForwardingPlan{Before: b}
		}, "records no owned forwarding"},
		"an invalid before": {func(c *networkConfig, p *Plan, now *ForwardingSnapshot) {
			p.Forwarding = &ForwardingPlan{Before: ForwardingSnapshot{BootID: installBoot}}
		}, "records no owned forwarding"},
		"ip_forward on": {func(c *networkConfig, p *Plan, now *ForwardingSnapshot) {
			now.Values["ip_forward"], now.Values["all/forwarding"] = 1, 1
		}, "all/forwarding=1 (record 0)"},
		"another setting": {func(c *networkConfig, p *Plan, now *ForwardingSnapshot) { now.Values["all/rp_filter"] = 1 }, "all/rp_filter=1"},
		"an extra interface": {func(c *networkConfig, p *Plan, now *ForwardingSnapshot) {
			now.Interfaces["acpo833f570589"] = 9
			now.Values["acpo833f570589/forwarding"] = 0
		}, "interface acpo833f570589 (ifindex 9), which is not in the record"},
		"an invalid live snapshot": {func(c *networkConfig, p *Plan, now *ForwardingSnapshot) { now.Kernel = "5.15" }, "invalid installation boot or live forwarding snapshot"},
	} {
		t.Run(name, func(t *testing.T) {
			c, p := setup(t)
			now := live()
			c0.edit(&c, &p, &now)
			refuse(t, c, p, now, c0.want)
		})
	}
	t.Run("a visible journal", func(t *testing.T) {
		c, p := setup(t)
		if e := os.Mkdir(filepath.Join(c.DataDir, "service-network"), 0o700); e != nil {
			t.Fatal(e)
		}
		refuse(t, c, p, live(), "the forwarding journal is visible")
	})
	t.Run("an invalid installation boot", func(t *testing.T) {
		c, p := setup(t)
		if e := verifyForwardingNotPreparedFromPlan(c, p, "462f4777", live()); e == nil {
			t.Fatal("an invalid installation boot passed")
		}
	})
}

// TestReadTeardownPlanRefusesAnUnprotectedFile: the plan is read only from a
// root-protected path.
func TestReadTeardownPlanRefusesAnUnprotectedFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "plan.json")
	if e := os.WriteFile(p, []byte(`{}`), 0o666); e != nil {
		t.Fatal(e)
	}
	os.Chmod(p, 0o666)
	if _, e := readTeardownPlan(p); !errors.Is(e, errUnprotectedPath) {
		t.Fatalf("a world-writable plan: %v", e)
	}
	if _, e := readTeardownPlan("relative/plan.json"); e == nil {
		t.Fatal("a relative path was read")
	}
}

// A reboot can reproduce every observed setting. Even then the transaction
// must leave the journal and forwarding untouched, including on retry.
func TestForwardingRollbackRefusesPriorBoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	before := forwardingFixture()
	sha := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, marker, want string
		misplaced          bool
	}{
		{"completed", "", "no forwarding journal for current boot", false},
		{"interrupted rollback", "rollback.json", "no forwarding journal for current boot", false},
		{"old intent under current boot", "", "forwarding intent does not belong to current boot", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := os.MkdirTemp("/run", "shapebox-forwarding-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(data) })
			now := forwardingTarget(before)
			now.BootID = "00000000-0000-0000-0000-000000000002"
			boot := before.BootID
			if tc.misplaced {
				boot = now.BootID
			}
			dir := filepath.Join(data, "service-network", boot)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			writeRebootJSON(t, filepath.Join(dir, "intent.json"), networkIntent{1, sha, before})
			writeRebootJSON(t, filepath.Join(dir, "complete.json"), networkCompletion{1, sha, forwardingTarget(before)})
			if tc.marker != "" {
				writeRebootJSON(t, filepath.Join(dir, tc.marker), map[string]any{"version": 1, "config_sha256": sha})
			}
			snapshot := func() map[string]string {
				out := map[string]string{}
				err := filepath.WalkDir(data, func(path string, d os.DirEntry, err error) error {
					if err != nil {
						return err
					}
					if d.IsDir() {
						out[path] = "directory"
						return nil
					}
					b, err := os.ReadFile(path)
					out[path] = string(b)
					return err
				})
				if err != nil {
					t.Fatal(err)
				}
				return out
			}
			initial := snapshot()
			io := &fakeForwarding{s: now}
			for range 2 {
				err := forwardingJournalTransaction(t.Context(), networkConfig{DataDir: data}, sha, io, now, true, func() bool { return true })
				if !errors.Is(err, ErrRecoveryRequired) || !strings.Contains(err.Error(), tc.want+" "+now.BootID) {
					t.Fatalf("expected refusal naming current boot, got %v", err)
				}
				if len(io.writes) != 0 || !maps.Equal(initial, snapshot()) {
					t.Fatal("cross-boot recovery changed forwarding or its journal")
				}
			}
		})
	}
}
