//go:build linux

package m3teardown

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// publishedStoreEnv names a directory testdata/revs5-published-store/
// write-store.sh filled with REV_S5's (209328d6) own published K.1 -> K.2 ->
// K.3 transition-cleaned lineage: <dir>/root/fleet/<owner>/,
// <dir>/smoke-profile.json (the installed helper profile, workspace
// <dir>/root) and <dir>/revs5-own-verifiers.txt.
const publishedStoreEnv = "AGENTS_CLOUD_R4_S5_PUBLISHED_STORE"

// CKP-114/115. Compare a historical store with a current store from
// hostruntime.TestPublishedTransitionDrainWriter, both written at egid
// 61002. Pre-rename cgroup evidence cannot authorize a current drain.
// The current store must still pass plan, apply and the two tamper checks.
func TestR4DrainsOnPublishedStores(t *testing.T) {
	legacy, current := os.Getenv(publishedStoreEnv), os.Getenv("SHAPEBOX_R4_PUBLISHED_STORE")
	if legacy == "" && current == "" {
		t.Skip("requires the REV_S5 and current published store writers")
	}
	if _, err := os.Lstat("/.dockerenv"); err != nil || os.Geteuid() != 0 || !filepath.IsAbs(legacy) || !filepath.IsAbs(current) || legacy == current {
		t.Fatal("requires a disposable root container and two separate absolute store directories")
	}
	t.Run("pre-rename", func(t *testing.T) { checkR4PublishedStore(t, legacy, true) })
	t.Run("current", func(t *testing.T) { checkR4PublishedStore(t, current, false) })
}

func checkR4PublishedStore(t *testing.T, out string, legacy bool) {
	// ConfigRoot is the historical path. The current serviceinstall reader
	// treats a missing profile as a workspace with nothing to drain.
	// Pin the disposable fixture independently of any future product rename.
	const installed = "/etc/shapebox-services"
	for _, p := range []string{ConfigRoot, installed, LabRoot} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("refusing existing or inaccessible fixture path %s", p)
		}
	}
	if legacy {
		// The writer was REV_S5: its own verifiers refused the store it wrote
		// (W6's M.3 line), as egid 61002.
		own, err := os.ReadFile(filepath.Join(out, "revs5-own-verifiers.txt"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(own, []byte("egid=61002\n")) || !bytes.Contains(own, []byte("VerifyTransitionCleanedCheckpointHistory: refused: checkpoint store requires exact protected artifacts\n")) {
			t.Fatalf("the store was not written by REV_S5 at egid 61002 (its own verifier must refuse it):\n%s", own)
		}
	}
	// The lab02 shape: one fleet owner, transition-cleaned, no ordinary
	// resume cleanup, both pins published, exactly one typed, every store
	// file 0:61002, and K.3's one graceful-shutdown intent/request pair.
	owners, err := os.ReadDir(filepath.Join(out, "root", "fleet"))
	if err != nil || len(owners) != 1 {
		t.Fatal("fleet owners", len(owners), err)
	}
	ws := filepath.Join(out, "root", "fleet", owners[0].Name())
	if _, err = os.Lstat(filepath.Join(ws, "checkpoint-transition-deletions", "completed.json")); err != nil {
		t.Fatal("not a transition-cleaned owner", err)
	}
	if _, err = os.Lstat(filepath.Join(ws, "ordinary-resume-cleanups")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("an ordinary resume cleanup beside the transition cleanup", err)
	}
	store := filepath.Join(ws, "checkpoint-artifacts")
	names, err := os.ReadDir(store)
	if err != nil {
		t.Fatal(err)
	}
	typed, provenance := "", 0
	for _, n := range names {
		var st syscall.Stat_t
		if err = syscall.Lstat(filepath.Join(store, n.Name()), &st); err != nil {
			t.Fatal(err)
		}
		if st.Uid != 0 || st.Gid != 61002 {
			t.Fatalf("%s is %d:%d, want 0:61002 (the helper unit's Group=)", n.Name(), st.Uid, st.Gid)
		}
		switch {
		case strings.HasSuffix(n.Name(), ".provenance.json"):
			provenance++
		case strings.HasSuffix(n.Name(), ".collected.json"):
			raw, err := os.ReadFile(filepath.Join(store, n.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(raw, []byte(`"version":3`)) {
				if typed != "" {
					t.Fatal("two typed pins")
				}
				typed = strings.TrimSuffix(n.Name(), ".collected.json")
			}
		}
	}
	if typed == "" || provenance != 2 {
		t.Fatalf("store: typed pin %q, %d publication records; want a typed pin and 2", typed, provenance)
	}
	shutdown, err := os.ReadDir(filepath.Join(ws, "persistent-shutdown"))
	if err != nil {
		t.Fatal("no K.3 graceful-shutdown records", err)
	}
	var pair []string
	for _, e := range shutdown {
		pair = append(pair, e.Name())
	}
	sort.Strings(pair)
	if len(pair) != 2 || !strings.HasSuffix(pair[0], ".intent.json") || !strings.HasSuffix(pair[1], ".request.json") || strings.TrimSuffix(pair[0], ".intent.json") != strings.TrimSuffix(pair[1], ".request.json") {
		t.Fatalf("persistent-shutdown holds %v, want K.3's one intent/request pair", pair)
	}

	// Install the profile where the active drain adapters read it.
	profile, err := os.ReadFile(filepath.Join(out, "smoke-profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(profile, []byte(`"`+filepath.Join(out, "root")+`"`)) {
		t.Fatal("the profile does not name the store's workspace")
	}
	if err = os.Mkdir(installed, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(installed) })
	if err = os.WriteFile(installed+"/smoke-profile.json", profile, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	rh := linuxHost{}
	// historyOnly is the checkpoint-history verifier alone: it does not
	// read persistent-shutdown/ (the walk's VerifyCompletedShutdownHistory
	// does).
	const historyOnly = "VerifyTransitionCleanedCheckpointHistory"
	drains := func() map[string]error {
		d := map[string]error{}
		_, d[historyOnly] = hostruntime.VerifyTransitionCleanedCheckpointHistory(ctx, ws)
		d["the walk's shutdown check (VerifyCompletedShutdownHistory)"] = hostruntime.VerifyCompletedShutdownHistory(ctx, ws)
		d["r4 plan workspace drain (linuxHost.WorkspaceDrained)"] = rh.WorkspaceDrained(ctx)
		d["r4 step 03 runtime drain (linuxHost.RuntimeDrained)"] = rh.RuntimeDrained(ctx)
		d["network-recover's drain (serviceinstall.VerifyForwardingRuntimeDrained)"] = serviceinstall.VerifyForwardingRuntimeDrained(ctx)
		return d
	}
	wire := func(mf *m5Fixture) {
		mf.host.wsDrained = func() error { return rh.WorkspaceDrained(ctx) }
		mf.host.lab.runtimeDrained = func() error { return rh.RuntimeDrained(ctx) }
	}
	refusePlan := func(what string) {
		t.Helper()
		bad := newM5Fixture(t)
		wire(bad)
		if _, _, err := bad.planM5(); err == nil || !strings.Contains(err.Error(), "runtime workspace drain verifier refused") {
			t.Errorf("r4 plan over %s: %v", what, err)
		}
	}
	if legacy {
		checkPreRenameEnvelope(t, ws)
		for name, err := range drains() {
			if !errors.Is(err, hostruntime.ErrRecoveryRequired) {
				t.Errorf("%s did not refuse pre-rename checkpoint history: %v", name, err)
			}
		}
		refusePlan("pre-rename history")
		return
	}
	for name, err := range drains() {
		if err != nil {
			t.Errorf("%s refused the current published store at egid %d: %v", name, os.Getegid(), err)
		}
	}
	if t.Failed() {
		return
	}
	// r4 over it: plan passes the drain and binds the staged vmctl; apply
	// runs step 03 with it after the same drain.
	mf := newM5Fixture(t)
	wire(mf)
	sha, m, err := mf.planM5()
	if err != nil {
		t.Fatalf("r4 plan over the current published store: %v", err)
	}
	if m.M5.RecoverVMCTL == nil || m.M5.RecoverVMCTL.Path != StagedVMCTL {
		t.Fatal("the plan binds no staged vmctl")
	}
	if _, err = mf.apply(sha); err != nil {
		t.Fatalf("r4 apply over the current published store: %v", err)
	}
	if !reflect.DeepEqual(mf.host.recoverBin, []string{StagedVMCTL}) {
		t.Fatalf("step 03 executed %v", mf.host.recoverBin)
	}

	// Not vacuous. Each change refuses in every drain and in r4's plan;
	// restored, everything passes again.
	refuses := func(what string, exempt string, change, restore func()) {
		t.Helper()
		change()
		for name, err := range drains() {
			if err == nil && name != exempt {
				t.Errorf("%s accepted %s", name, what)
			}
		}
		refusePlan(what)
		restore()
		for name, err := range drains() {
			if err != nil {
				t.Fatalf("%s refused the restored store (%s): %v", name, what, err)
			}
		}
	}
	// rewrite puts raw back at path with its original owner (0:61002).
	rewrite := func(path string, raw []byte) func() {
		return func() {
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chown(path, 0, 61002); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The typed pin's publication record, not the canonical one (CKP-114).
	path := filepath.Join(store, typed+".provenance.json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	refuses("a non-canonical typed-pin publication record", "", rewrite(path, append(append([]byte(nil), original[:len(original)-1]...), ' ', '\n')), rewrite(path, original))
	// Half of K.3's graceful-shutdown pair (CKP-115): the request alone.
	intent := filepath.Join(ws, "persistent-shutdown", pair[0])
	intentRaw, err := os.ReadFile(intent)
	if err != nil {
		t.Fatal(err)
	}
	refuses("a shutdown request without its intent", historyOnly, func() {
		if err := os.Remove(intent); err != nil {
			t.Fatal(err)
		}
	}, rewrite(intent, intentRaw))
}

// Isolate the historical cgroup-name mismatch on a decoded copy. Leave
// the writer's actual bytes and every authenticated digest untouched.
func checkPreRenameEnvelope(t *testing.T, ws string) {
	raw, err := os.ReadFile(filepath.Join(ws, "checkpoint-transition-deletions", "completed.json"))
	if err != nil {
		t.Fatal(err)
	}
	var result hostruntime.TransitionCleanupResult
	if json.Unmarshal(raw, &result) != nil || len(result.Command.Transitions) != 1 {
		t.Fatal("missing REV_S5 transition")
	}
	e := result.Command.Transitions[0].Resume.Evidence
	for _, g := range []hostruntime.HostGeneration{e.Source.Root, e.Source.Qualification, e.Target.Root, e.Target.Qualification} {
		env := g.ResourceEnvelope
		if env == nil || env.Valid() {
			t.Fatal("expected historical service cgroups")
		}
		for i, c := range env.Cgroups {
			path := strings.Replace(c.Path, HelperUnit, "shapebox-helper.service", 1)
			env.Cgroups[i].Path = strings.Replace(path, NodeUnit, "shapebox-node.service", 1)
		}
		if !env.Valid() {
			t.Fatal("historical resource envelope differs beyond the service names")
		}
	}
}
