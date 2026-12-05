//go:build linux

package m3teardown

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"testing"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/serviceinstall"
)

// publishedStoreEnv names a directory testdata/revs5-published-store/
// write-store.sh filled with REV_S5's (209328d6) own published K.1 -> K.2 ->
// K.3 transition-cleaned lineage: <dir>/root/fleet/<owner>/,
// <dir>/smoke-profile.json (the installed helper profile, workspace
// <dir>/root) and <dir>/revs5-own-verifiers.txt.
const publishedStoreEnv = "AGENTS_CLOUD_R4_S5_PUBLISHED_STORE"

// TestR4DrainsPassOnPublishedREVS5Store (M5 W6 resume; CKP-114/115, #940):
// lab02's store is the one REV_S5's helper wrote: one fleet owner whose
// lineage ended in the typed K.3 transition cleanup, both pins published as
// the helper publishes them, the successor's K.3 graceful-shutdown
// intent/request pair, every store file 0:61002. W6's M.3 plan refused it.
//
// Over a store REV_S5's own code wrote in that shape (REV_S5's verifiers
// refuse it, which the writer records), this revision passes:
//   - hostruntime.VerifyTransitionCleanedCheckpointHistory;
//   - r4's plan drain, linuxHost.WorkspaceDrained (M.3);
//   - r4's step-03 drain, linuxHost.RuntimeDrained, which is
//     serviceinstall.VerifyForwardingRuntimeDrained: the
//     forwardingRuntimeDrained (-> drainedWorkspaceWalk ->
//     VerifyTransitionCleanedCheckpointHistory) that the staged vmctl's
//     `node network-recover` (RecoverIPv4Forwarding) runs, built from the
//     same merge;
//   - r4's Plan and Apply with those real drains wired in: plan binds the
//     staged vmctl, apply's step 03 executes only it.
//
// A non-canonical typed-pin publication record, or a removed half of the
// K.3 shutdown pair, refuses in each of them, so the pass is not vacuous.
//
// It installs the store's profile at the real ConfigRoot, so it runs only
// in a disposable container: root, the env set, and neither ConfigRoot nor
// LabRoot present.
func TestR4DrainsPassOnPublishedREVS5Store(t *testing.T) {
	out := os.Getenv(publishedStoreEnv)
	if out == "" {
		t.Skip(publishedStoreEnv + " unset (labci run with the REV_S5 writer only)")
	}
	if os.Geteuid() != 0 || !filepath.IsAbs(out) {
		t.Fatal("root and an absolute store directory required")
	}
	for _, p := range []string{ConfigRoot, LabRoot} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("refusing: %s exists (not a disposable container)", p)
		}
	}
	// The writer was REV_S5: its own verifiers refused the store it wrote
	// (W6's M.3 line), as egid 61002.
	own, err := os.ReadFile(filepath.Join(out, "revs5-own-verifiers.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(own, []byte("egid=61002\n")) || !bytes.Contains(own, []byte("VerifyTransitionCleanedCheckpointHistory: refused: checkpoint store requires exact protected artifacts\n")) {
		t.Fatalf("the store was not written by REV_S5 at egid 61002 (its own verifier must refuse it):\n%s", own)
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

	// Install the profile as service-apply does (root 0600 under ConfigRoot).
	profile, err := os.ReadFile(filepath.Join(out, "smoke-profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(profile, []byte(`"`+filepath.Join(out, "root")+`"`)) {
		t.Fatal("the profile does not name the store's workspace")
	}
	if err = os.Mkdir(ConfigRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(ConfigRoot) })
	if err = os.WriteFile(ConfigRoot+"/smoke-profile.json", profile, 0o600); err != nil {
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
	for name, err := range drains() {
		if err != nil {
			t.Errorf("%s refused the published REV_S5 store at egid %d: %v", name, os.Getegid(), err)
		}
	}
	if t.Failed() {
		return
	}
	wire := func(mf *m5Fixture) {
		mf.host.wsDrained = func() error { return rh.WorkspaceDrained(ctx) }
		mf.host.lab.runtimeDrained = func() error { return rh.RuntimeDrained(ctx) }
	}
	// r4 over it: plan passes the drain and binds the staged vmctl; apply
	// runs step 03 with it after the same drain.
	mf := newM5Fixture(t)
	wire(mf)
	sha, m, err := mf.planM5()
	if err != nil {
		t.Fatalf("r4 plan over the published REV_S5 store: %v", err)
	}
	if m.M5.RecoverVMCTL == nil || m.M5.RecoverVMCTL.Path != StagedVMCTL {
		t.Fatal("the plan binds no staged vmctl")
	}
	if _, err = mf.apply(sha); err != nil {
		t.Fatalf("r4 apply over the published REV_S5 store: %v", err)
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
		bad := newM5Fixture(t)
		wire(bad)
		if _, _, err := bad.planM5(); err == nil || !strings.Contains(err.Error(), "runtime workspace drain verifier refused") {
			t.Errorf("r4 plan over %s: %v", what, err)
		}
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
