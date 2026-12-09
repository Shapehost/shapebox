//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// CKP-114 (M5 W6 M.3): the installed helper publishes every capture through
// checkpoint.Store.Publish, so both pins of a transition-cleaned lineage keep
// <id>.provenance.json. The drain verifier read the typed pin's publication
// with the ordinary reader, which decodes the v3 transition receipt as an
// ordinary one and refuses it. Every earlier drain fixture was unpublished.

// helperServiceGID is the installed helper's Group= (serviceinstall units).
const helperServiceGID = 61002

// publishedDrainWorkspaceName is the workspace directory a writer moves its
// cleaned workspace to, inside the directory the parent names.
const publishedDrainWorkspaceName = "workspace"

// publishedDrainRootName is the installed workspace root the parent lays out
// beside it: <root>/fleet/<owner> is the moved workspace.
const publishedDrainRootName = "root"

// publishedDrainOwner is the fleet owner directory the lineage is moved to.
var publishedDrainOwner = strings.Repeat("7", 32)

// requireFixturePublished: the store's own publication reader reads m's
// record (written by writeFixturePublicationProvenance) as published.
func requireFixturePublished(t *testing.T, workspace string, m checkpoint.Manifest) {
	t.Helper()
	reader, e := checkpoint.OpenReader(filepath.Join(workspace, "checkpoint-artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	defer reader.Close()
	if found, e := reader.ReadPublicationMetadata(context.Background(), m.CheckpointID, m.SHA256()); e != nil || !found {
		t.Fatal("store does not read the fixture provenance as published", found, e)
	}
}

// TestPublishedTransitionDrainWriter is the writer subprocess of
// TestPublishedTransitionLifecycleDrain: it runs under the credentials the
// parent gives it (the helper's Group=61002, or 0), builds the K.1 -> K.2 ->
// K.3 lineage of TestTransitionSuccessorLifecycleThroughCleanup and moves the
// cleaned workspace (inodes unchanged) into AGENTS_CLOUD_PUBLISHED_DRAIN_OUT.
func TestPublishedTransitionDrainWriter(t *testing.T) {
	out := os.Getenv("AGENTS_CLOUD_PUBLISHED_DRAIN_OUT")
	if out == "" {
		t.Skip("writer subprocess of TestPublishedTransitionLifecycleDrain")
	}
	if !filepath.IsAbs(out) {
		t.Fatal("absolute output directory required")
	}
	c := transitionSuccessorChainFixture(t, m5G3ChainDiskMiB)
	// Both captures are published before K.1, as the helper's Suspend
	// publishes each one when it is taken: the chain fixture writes the
	// record Publish writes (writeFixturePublicationProvenance).
	requireFixturePublished(t, c.m.p.Workspace, c.r.Command.Manifest)
	requireFixturePublished(t, c.m.p.Workspace, c.resume.Manifest)
	if os.Getenv("AGENTS_CLOUD_PUBLISHED_DRAIN_MISSING") == "1" {
		missingRecordLineageRefused(t, c)
		return
	}
	transitionSuccessorLifecycleThroughCleanup(t, c)
	g, err := readCheckpointAccountingProjection(context.Background(), c.m.p)
	if err != nil {
		t.Fatal(err)
	}
	// A launched source start has its start record (the on-disk fixture
	// writes none). A source that is itself a resumed runtime (the transition
	// launch, the successor capture's source) has no persistent/ start record:
	// its resume result records it.
	for _, s := range g.suspended {
		id := s.Manifest.Source.StartOperationID
		_, resumed := g.resumed[id]
		_, transition := g.transitionResumed[id]
		if _, e := os.Lstat(filepath.Join(c.m.p.Workspace, "persistent", id+".started.json")); e == nil || resumed || transition {
			continue
		}
		writeTransitionDrainStarted(t, c.m, s)
	}
	// The installed consumer (shapebox node network-recover) loads the helper's
	// installed profile to find the workspace: the drain root the parent lays
	// out. Installed profiles are version 1 with absolute artifact paths; the
	// fixture's are relative (inspection does not open them).
	p := c.m.p
	p.Workspace = filepath.Join(out, publishedDrainRootName)
	p.Version = 1
	for i, a := range []*Artifact{&p.Firecracker, &p.Jailer, &p.Kernel, &p.RootFS, &p.DataDisk} {
		a.Path = "/opt/agents-cloud/fixture-artifacts/" + strconv.Itoa(i)
	}
	if p.Initrd != nil {
		initrd := *p.Initrd
		initrd.Path = "/opt/agents-cloud/fixture-artifacts/initrd"
		p.Initrd = &initrd
	}
	if err = os.MkdirAll(filepath.Join(p.Workspace, "fleet"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = validateInspectionProfile(p); err != nil {
		t.Fatal("fixture profile is not an installed profile", err)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(out, "smoke-profile.json"), append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(c.m.p.Workspace, filepath.Join(out, publishedDrainWorkspaceName)); err != nil {
		t.Fatal(err)
	}
}

// missingRecordLineageRefused (CKP-110 follow-up, owner decision 2026-12-04):
// a lineage whose successor capture lost its publication record cannot be
// built. K.1's resume is refused before the claim with the store's
// ErrRecoveryRequired; the workspace is unchanged and the record is never
// written back. A record-less lineage is therefore no drain input.
func missingRecordLineageRefused(t *testing.T, c transitionSuccessorChain) {
	t.Helper()
	record := filepath.Join(c.m.p.Workspace, "checkpoint-artifacts", c.resume.Manifest.CheckpointID+".provenance.json")
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	before := restoreTreeDigest(t, c.m.p.Workspace)
	c.suspendedLive()
	_, err := c.fleet.resume(context.Background(), c.resume, observeSuccessorCompatibility(c.resume))
	stage, _, _ := CheckpointResumeDiagnostic(err)
	if !errors.Is(err, checkpoint.ErrRecoveryRequired) || stage != "manager_ownership" {
		t.Fatalf("K.1 resume of a capture without its record: stage %q, %v; want manager_ownership, checkpoint.ErrRecoveryRequired", stage, err)
	}
	if _, err = os.Lstat(record); !os.IsNotExist(err) {
		t.Fatal("K.1 refusal backfilled the record", err)
	}
	if restoreTreeDigest(t, c.m.p.Workspace) != before {
		t.Fatal("K.1 refusal changed the workspace")
	}
}

// TestPublishedTransitionDrainVerify is the verifier subprocess: it runs
// VerifyTransitionCleanedCheckpointHistory over AGENTS_CLOUD_PUBLISHED_DRAIN_VERIFY
// under the credentials it was started with. A store written by another
// revision (REV_S5) is verified through this entry point too.
func TestPublishedTransitionDrainVerify(t *testing.T) {
	workspace := os.Getenv("AGENTS_CLOUD_PUBLISHED_DRAIN_VERIFY")
	if workspace == "" {
		t.Skip("verifier subprocess of TestPublishedTransitionLifecycleDrain")
	}
	if _, err := VerifyTransitionCleanedCheckpointHistory(context.Background(), workspace); err != nil {
		t.Fatalf("published transition-cleaned workspace refused at egid %d: %v", os.Getegid(), err)
	}
}

// runAs runs this test binary's test name under uid 0 and gid with no
// supplementary groups (the helper unit's User=root Group=61002 shape).
func runAs(t *testing.T, binary, name string, gid int, env ...string) (string, error) {
	t.Helper()
	command := exec.Command(binary, "-test.run", "^"+name+"$", "-test.v", "-test.count=1", "-test.timeout=20m")
	command.Env = append(os.Environ(), env...)
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 0, Gid: uint32(gid), Groups: []uint32{}}}
	output, err := command.CombinedOutput()
	if err == nil && !strings.Contains(string(output), "--- PASS: "+name) {
		err = fmt.Errorf("%s did not pass", name)
	}
	return string(output), err
}

// publishedTransitionWorkspace builds one lineage under the writer's gid and
// returns the drain root (holding fleet/<owner>) and the owner's workspace.
func publishedTransitionWorkspace(t *testing.T, gid int) (root, workspace, profile string) {
	t.Helper()
	out := t.TempDir()
	if err := os.Chmod(out, 0700); err != nil {
		t.Fatal(err)
	}
	output, err := runAs(t, os.Args[0], "TestPublishedTransitionDrainWriter", gid, "AGENTS_CLOUD_PUBLISHED_DRAIN_OUT="+out)
	if err != nil {
		t.Fatalf("writer at gid %d: %v\n%s", gid, err, output)
	}
	built := filepath.Join(out, publishedDrainWorkspaceName)
	store := filepath.Join(built, "checkpoint-artifacts")
	names, err := os.ReadDir(store)
	if err != nil {
		t.Fatal(err)
	}
	provenance := 0
	for _, entry := range names {
		var st syscall.Stat_t
		if err = syscall.Lstat(filepath.Join(store, entry.Name()), &st); err != nil {
			t.Fatal(err)
		}
		if st.Uid != 0 || int(st.Gid) != gid {
			t.Fatalf("%s is %d:%d, want 0:%d", entry.Name(), st.Uid, st.Gid, gid)
		}
		if strings.HasSuffix(entry.Name(), ".provenance.json") {
			provenance++
		}
	}
	if provenance != 2 {
		t.Fatalf("store holds %d publication records, want 2", provenance)
	}
	profile = filepath.Join(out, "smoke-profile.json")
	// The installed layout: <workspace>/fleet/<owner>. The verifiers do not
	// bind the owner directory's name (TestDrainFleetWithOrdinaryAndTransitionCleanedOwners).
	root = filepath.Join(out, publishedDrainRootName)
	if err = os.MkdirAll(filepath.Join(root, "fleet"), 0700); err != nil {
		t.Fatal(err)
	}
	workspace = filepath.Join(root, "fleet", publishedDrainOwner)
	if err = os.Rename(built, workspace); err != nil {
		t.Fatal(err)
	}
	return root, workspace, profile
}

// TestPublishedTransitionLifecycleDrain: a K.1 -> K.2 -> K.3 lineage whose
// captures are published as the installed helper publishes them, written with
// every store file 0:61002 (the helper unit) and 0:0, is terminal drain
// evidence for VerifyTransitionCleanedCheckpointHistory at either egid, and,
// with AGENTS_CLOUD_DRAIN_TEST_BINARY (a `go test -c` binary of
// internal/serviceinstall), for the service drain walk and for shapebox `node
// network-recover`'s forwardingRuntimeDrained (TestPublishedTransitionDrainFixture).
// The earlier fixtures' unpublished lineage is no control any more: since
// the CKP-110 follow-up (owner decision 2026-12-04) a capture without its
// record is refused, so writer-gid-61002-record-missing checks that such a
// lineage cannot be built.
func TestPublishedTransitionLifecycleDrain(t *testing.T) {
	requireRootOwnedNamespace(t)
	t.Run(fmt.Sprintf("writer-gid-%d-record-missing", helperServiceGID), func(t *testing.T) {
		out := t.TempDir()
		if err := os.Chmod(out, 0700); err != nil {
			t.Fatal(err)
		}
		output, err := runAs(t, os.Args[0], "TestPublishedTransitionDrainWriter", helperServiceGID, "AGENTS_CLOUD_PUBLISHED_DRAIN_OUT="+out, "AGENTS_CLOUD_PUBLISHED_DRAIN_MISSING=1")
		if err != nil {
			t.Fatalf("record-missing writer: %v\n%s", err, output)
		}
		if names, err := os.ReadDir(out); err != nil || len(names) != 0 {
			t.Fatal("a refused lineage left drain input", len(names), err)
		}
	})
	for _, gid := range []int{helperServiceGID, 0} {
		t.Run(fmt.Sprintf("writer-gid-%d-published-true", gid), func(t *testing.T) {
			root, workspace, profile := publishedTransitionWorkspace(t, gid)
			ctx := context.Background()
			// Every consumer is run and reported, so a refusal names each one.
			if _, err := VerifyTransitionCleanedCheckpointHistory(ctx, workspace); err != nil {
				t.Errorf("drain verifier at egid %d refused: %v", os.Getegid(), err)
			}
			for _, gid := range []int{helperServiceGID, 0} {
				if output, err := runAs(t, os.Args[0], "TestPublishedTransitionDrainVerify", gid, "AGENTS_CLOUD_PUBLISHED_DRAIN_VERIFY="+workspace); err != nil {
					t.Errorf("drain verifier subprocess at gid %d: %v\n%s", gid, err, output)
				}
			}
			typed, _ := transitionCleanedPins(t, workspace)
			if !t.Failed() {
				publishedTransitionDrainLookAlikes(t, workspace)
			}
			binary := os.Getenv("AGENTS_CLOUD_DRAIN_TEST_BINARY")
			if binary == "" {
				t.Log("AGENTS_CLOUD_DRAIN_TEST_BINARY unset: the service drain walk not run")
				return
			}
			if !filepath.IsAbs(binary) {
				t.Fatal("absolute drain test binary required")
			}
			for _, gid := range []int{helperServiceGID, 0} {
				output, err := runAs(t, binary, "TestPublishedTransitionDrainFixture", gid, "AGENTS_CLOUD_PUBLISHED_DRAIN_ROOT="+root, "AGENTS_CLOUD_PUBLISHED_DRAIN_PROFILE="+profile, "AGENTS_CLOUD_PUBLISHED_DRAIN_OWNER="+publishedDrainOwner, "AGENTS_CLOUD_PUBLISHED_DRAIN_TYPED="+typed)
				t.Logf("serviceinstall published drain fixture at gid %d:\n%s", gid, output)
				if err != nil {
					t.Errorf("serviceinstall published drain fixture at gid %d: %v", gid, err)
				}
			}
		})
	}
}

// publishedTransitionDrainLookAlikes: each pin's publication record is still
// checked after collection. A non-canonical record or the other pin's record
// under its name refuses, and the exact record passes again.
func publishedTransitionDrainLookAlikes(t *testing.T, workspace string) {
	t.Helper()
	ctx := context.Background()
	typed, ordinary := transitionCleanedPins(t, workspace)
	store := filepath.Join(workspace, "checkpoint-artifacts")
	refuse := func(name, path string, change []byte) {
		t.Helper()
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, change, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = VerifyTransitionCleanedCheckpointHistory(ctx, workspace); err == nil {
			t.Fatal("accepted", name)
		}
		if err = os.WriteFile(path, original, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = VerifyTransitionCleanedCheckpointHistory(ctx, workspace); err != nil {
			t.Fatal("restored", name, err)
		}
	}
	for _, id := range []string{typed, ordinary} {
		path := filepath.Join(store, id+".provenance.json")
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		// Not the canonical record Publish writes.
		refuse("non-canonical provenance of "+id, path, append(append([]byte(nil), original[:len(original)-1]...), ' ', '\n'))
		// The other pin's record under this pin's name.
		other := typed
		if id == typed {
			other = ordinary
		}
		swapped, err := os.ReadFile(filepath.Join(store, other+".provenance.json"))
		if err != nil {
			t.Fatal(err)
		}
		refuse("the other pin's provenance under "+id, path, swapped)
	}
	publishedTransitionDrainAcceptsMissingRecord(t, workspace, typed, ordinary)
}

// publishedTransitionDrainAcceptsMissingRecord pins the drain side of the
// CKP-110 follow-up (coordinator 2026-12-06: drains unchanged). The owner
// decision refuses a missing publication record on the strict store paths
// only. A pin that is already collected (payload gone) and has no record is
// still read as unpublished by the transition-cleaned drain, typed and
// ordinary alike, so teardown of a history collected before records existed
// is not held. The record is never written back by the drain.
func publishedTransitionDrainAcceptsMissingRecord(t *testing.T, workspace, typed, ordinary string) {
	t.Helper()
	ctx := context.Background()
	store := filepath.Join(workspace, "checkpoint-artifacts")
	aside := t.TempDir()
	for _, ids := range [][]string{{typed}, {ordinary}, {typed, ordinary}} {
		for _, id := range ids {
			if err := os.Rename(filepath.Join(store, id+".provenance.json"), filepath.Join(aside, id)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := VerifyTransitionCleanedCheckpointHistory(ctx, workspace); err != nil {
			t.Errorf("drain refused collected pins %v without a publication record: %v", ids, err)
		}
		for _, id := range ids {
			if _, err := os.Lstat(filepath.Join(store, id+".provenance.json")); !os.IsNotExist(err) {
				t.Fatalf("drain wrote back the record of %s: %v", id, err)
			}
			if err := os.Rename(filepath.Join(aside, id), filepath.Join(store, id+".provenance.json")); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := VerifyTransitionCleanedCheckpointHistory(ctx, workspace); err != nil {
			t.Fatal("restored records", ids, err)
		}
	}
}

// transitionCleanedPins names the cleaned lineage's two pins: the typed pin
// (the transition source capture, collected by CollectTransition) and the
// ordinary one (the successor capture).
func transitionCleanedPins(t *testing.T, workspace string) (typed, ordinary string) {
	t.Helper()
	raw, err := readCheckpointCleanupFile(filepath.Join(workspace, "checkpoint-transition-deletions", "completed.json"))
	if err != nil {
		t.Fatal(err)
	}
	var result TransitionCleanupResult
	if err = decode(raw, &result); err != nil || len(result.Command.Transitions) != 1 || len(result.Command.Checkpoints) != 2 {
		t.Fatal("cleanup result", err)
	}
	typed = result.Command.Transitions[0].Resume.Manifest.CheckpointID
	for _, pin := range result.Command.Checkpoints {
		if pin.CheckpointID != typed {
			ordinary = pin.CheckpointID
		}
	}
	if ordinary == "" {
		t.Fatal("no ordinary pin")
	}
	return typed, ordinary
}

// TestTransitionCleanedShutdownHistory (CKP-115): K.3's ordinary stop of the
// successor leaves its graceful-shutdown intent/request pair under
// persistent-shutdown/, which the drain walk verifies with
// VerifyCompletedShutdownHistory. That verifier took the owner's checkpoint
// history from VerifyCollectedCheckpointHistory only, which refuses every
// transition lineage. It now uses the transition-cleaned history for such an
// owner, and still refuses an incomplete or changed pair.
func TestTransitionCleanedShutdownHistory(t *testing.T) {
	requireRootOwnedNamespace(t)
	_, workspace, _ := publishedTransitionWorkspace(t, helperServiceGID)
	ctx := context.Background()
	dir := filepath.Join(workspace, "persistent-shutdown")
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatal("K.3 left no intent/request pair", len(entries), err)
	}
	if err = VerifyCompletedShutdownHistory(ctx, workspace); err != nil {
		t.Fatal("completed K.3 shutdown of a transition-cleaned owner refused", err)
	}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err = VerifyCompletedShutdownHistory(ctx, workspace); err == nil {
			t.Fatal("accepted a shutdown without", entry.Name())
		}
		changed := strings.Replace(string(original), `"version":1`, `"version":2`, 1)
		if err = os.WriteFile(path, []byte(changed), 0600); err != nil {
			t.Fatal(err)
		}
		if err = VerifyCompletedShutdownHistory(ctx, workspace); err == nil {
			t.Fatal("accepted a changed", entry.Name())
		}
		if err = os.WriteFile(path, original, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// The dispatch is exact: an ordinary resume cleanup beside the
	// transition cleanup is not a verified history.
	both := filepath.Join(workspace, "ordinary-resume-cleanups")
	if err = os.Mkdir(both, 0700); err != nil {
		t.Fatal(err)
	}
	if err = VerifyCompletedShutdownHistory(ctx, workspace); err == nil {
		t.Fatal("accepted an ordinary resume cleanup beside the transition cleanup")
	}
	if err = os.Remove(both); err != nil {
		t.Fatal(err)
	}
	if err = VerifyCompletedShutdownHistory(ctx, workspace); err != nil {
		t.Fatal("restored", err)
	}
}
