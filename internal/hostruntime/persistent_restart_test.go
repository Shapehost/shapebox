//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func restartFixture(t *testing.T) (*PersistentManager, restartRecord) {
	t.Helper()
	m := persistentFixture(t)
	m.p.UID = uint32(os.Geteuid())
	m.p.GID = uint32(os.Getegid())
	// The generic journal fixture has no guest-image artifacts. Provide distinct
	// pinned templates before writing history so the preservation test proves
	// retained guest changes survive rather than falling back to these bytes.
	templateDir := t.TempDir()
	for _, item := range []struct {
		name, value string
		artifact    *Artifact
	}{
		{"root.ext4", "immutable root template", &m.p.RootFS},
		{"data.ext4", "immutable data template", &m.p.DataDisk},
	} {
		path := filepath.Join(templateDir, item.name)
		if e := os.WriteFile(path, []byte(item.value), 0600); e != nil {
			t.Fatal(e)
		}
		sum := sha256.Sum256([]byte(item.value))
		*item.artifact = Artifact{Path: path, SHA256: hex.EncodeToString(sum[:])}
	}
	old := historyFixture(t, m, true)
	jail := filepath.Join(m.p.Workspace, "persistent-disks", testID, "jails", "firecracker", testID, "root")
	if e := os.MkdirAll(jail, 0700); e != nil {
		t.Fatal(e)
	}
	for name, value := range map[string]string{"root.ext4": "root contains persistent OS changes", "data.ext4": "data contains persistent customer changes"} {
		if e := os.WriteFile(filepath.Join(jail, name), []byte(value), 0600); e != nil {
			t.Fatal(e)
		}
	}
	root, data, e := sealRetainedPair(context.Background(), m.p, testID)
	if e != nil {
		t.Fatal(e)
	}
	r := restartRecord{Version: 1, Scope: "persistent_linux_restart", Spec: RestartSpec{OperationID: strings.Repeat("b", 32), CommandSHA256: strings.Repeat("c", 64), PreviousOperationID: testID, PreviousCommandSHA256: old.CommandSHA256, DiskOwnerOperationID: testID, Generation: 2}, ProfileSHA256: profileHash(m.p), Root: root, Data: data, PreparedAt: time.Now().UTC()}
	if e := writeRestartPhase(m.p.Workspace, r.Spec.OperationID+".intent.json", r); e != nil {
		t.Fatal(e)
	}
	return m, r
}
func copyCloneForTest(dst, src int) error {
	buf := make([]byte, 4096)
	var off int64
	for {
		n, e := unix.Pread(src, buf, off)
		if e != nil {
			return e
		}
		if n == 0 {
			return nil
		}
		written, e := unix.Pwrite(dst, buf[:n], off)
		if e != nil {
			return e
		}
		if written != n {
			return errors.New("short test copy")
		}
		off += int64(n)
	}
}
func restartPhaseForTest(t *testing.T, m *PersistentManager, id string) restartPhase {
	t.Helper()
	lineage, e := readRestartLineage(m.p.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	return lineage.Records[id]
}
func fakeStoppedRestart(t *testing.T, m *PersistentManager, r restartRecord) {
	t.Helper()
	if e := writeRestartPhase(m.p.Workspace, r.Spec.OperationID+".launch.json", r); e != nil {
		t.Fatal(e)
	}
	s := PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", NetworkMode: "isolated_no_nic", OperationID: r.Spec.OperationID, CommandSHA256: r.Spec.CommandSHA256, ProfileSHA256: r.ProfileSHA256, StartedAt: time.Now().UTC(), State: "starting"}
	dir := filepath.Join(m.p.Workspace, "persistent")
	if e := writeExclusive(dir, s.OperationID+".intent.json", s); e != nil {
		t.Fatal(e)
	}
	stopped := s.StartedAt.Add(time.Second)
	s.StoppedAt = &stopped
	s.State = "stopped"
	s.Evidence.CleanupVerified = true
	if e := writeExclusive(dir, s.OperationID+".stopped.json", s); e != nil {
		t.Fatal(e)
	}
}
func TestRestartHandoffPreservesBothRetainedImages(t *testing.T) {
	m, r := restartFixture(t)
	rootTemplate, e := os.ReadFile(m.p.RootFS.Path)
	if e != nil {
		t.Fatal(e)
	}
	dataTemplate, e := os.ReadFile(m.p.DataDisk.Path)
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	clone := func(dst, src int) error { calls++; return copyCloneForTest(dst, src) }
	if e := prepareRestartHandoffWithClone(context.Background(), m.p, restartPhaseForTest(t, m, r.Spec.OperationID), clone); e != nil {
		t.Fatal(e)
	}
	phase := restartPhaseForTest(t, m, r.Spec.OperationID)
	if !phase.Prepared || !phase.Committed || !phase.Retired || phase.Launch || calls != 2 {
		t.Fatal(phase, calls)
	}
	if e := persistentDeletedAbsent(m.p.Workspace, testID); e != nil {
		t.Fatal(e)
	}
	if e := verifyRestartPair(context.Background(), m.p, r.Spec.OperationID, r, false); e != nil {
		t.Fatal(e)
	}
	if raw, e := os.ReadFile(m.p.RootFS.Path); e != nil || string(raw) != string(rootTemplate) {
		t.Fatal("root template changed", e)
	}
	if raw, e := os.ReadFile(m.p.DataDisk.Path); e != nil || string(raw) != string(dataTemplate) {
		t.Fatal("data template changed", e)
	}
	// Replaying a retired but not launched handoff never reclones from a template.
	if e := prepareRestartHandoffWithClone(context.Background(), m.p, phase, func(int, int) error { t.Fatal("retired handoff recloned"); return nil }); e != nil {
		t.Fatal(e)
	}
}
func TestRestartPartialPairRebuildAndCommittedRetirementRecovery(t *testing.T) {
	for _, boundary := range []string{"partial-pair", "partial-retirement"} {
		t.Run(boundary, func(t *testing.T) {
			m, r := restartFixture(t)
			phase := restartPhaseForTest(t, m, r.Spec.OperationID)
			if boundary == "partial-pair" {
				calls := 0
				e := prepareRestartHandoffWithClone(context.Background(), m.p, phase, func(dst, src int) error {
					calls++
					if calls == 2 {
						return errors.New("crash during second clone")
					}
					return copyCloneForTest(dst, src)
				})
				if e == nil {
					t.Fatal("injected clone failure ignored")
				}
				if e := verifyRestartPair(context.Background(), m.p, testID, r, true); e != nil {
					t.Fatal("predecessor changed", e)
				}
			} else {
				if e := cloneRetainedPair(context.Background(), m.p, r, copyCloneForTest); e != nil {
					t.Fatal(e)
				}
				for _, name := range []string{r.Spec.OperationID + ".prepared.json", testID + ".successor.json"} {
					if e := writeRestartPhase(m.p.Workspace, name, r); e != nil {
						t.Fatal(e)
					}
				}
				oldRoot := filepath.Join(m.p.Workspace, "persistent-disks", testID, "jails", "firecracker", testID, "root", "root.ext4")
				if e := os.Remove(oldRoot); e != nil {
					t.Fatal(e)
				}
			}
			phase = restartPhaseForTest(t, m, r.Spec.OperationID)
			if e := prepareRestartHandoffWithClone(context.Background(), m.p, phase, copyCloneForTest); e != nil {
				t.Fatal(e)
			}
			if e := verifyRestartPair(context.Background(), m.p, r.Spec.OperationID, r, false); e != nil {
				t.Fatal(e)
			}
			if e := persistentDeletedAbsent(m.p.Workspace, testID); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestRestartFencesConsumedOwnerAndUncertainLaunch(t *testing.T) {
	m, r := restartFixture(t)
	if _, e := m.Delete(context.Background(), testID, r.Spec.PreviousCommandSHA256, strings.Repeat("d", 32)); !errors.Is(e, ErrProfileConflict) {
		t.Fatal("predecessor delete not fenced", e)
	}
	if _, e := m.Start(context.Background(), r.Spec.OperationID, r.Spec.CommandSHA256); !errors.Is(e, ErrProfileConflict) {
		t.Fatal("template start accepted for restart ID", e)
	}
	conflict := r.Spec
	conflict.CommandSHA256 = strings.Repeat("f", 64)
	if _, e := m.Restart(context.Background(), conflict); !errors.Is(e, ErrProfileConflict) {
		t.Fatal(e)
	}
	if e := prepareRestartHandoffWithClone(context.Background(), m.p, restartPhaseForTest(t, m, r.Spec.OperationID), copyCloneForTest); e != nil {
		t.Fatal(e)
	}
	if e := writeRestartPhase(m.p.Workspace, r.Spec.OperationID+".launch.json", r); e != nil {
		t.Fatal(e)
	}
	if _, e := m.Restart(context.Background(), r.Spec); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("uncertain launch was not fenced", e)
	}
	if old, e := m.Start(context.Background(), testID, r.Spec.PreviousCommandSHA256); e != nil || old.State != "stopped" {
		t.Fatal("old create resurrected", old, e)
	}
}
func TestRestartRejectsChangedOrLinkedRetainedSource(t *testing.T) {
	for _, change := range []string{"symlink", "same-bytes-new-inode", "hardlink"} {
		t.Run(change, func(t *testing.T) {
			m, r := restartFixture(t)
			path := filepath.Join(m.p.Workspace, "persistent-disks", testID, "jails", "firecracker", testID, "root", "root.ext4")
			raw, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			other := filepath.Join(t.TempDir(), "outside")
			if e := os.WriteFile(other, raw, 0600); e != nil {
				t.Fatal(e)
			}
			switch change {
			case "symlink":
				if e := os.Remove(path); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(other, path); e != nil {
					t.Fatal(e)
				}
			case "same-bytes-new-inode":
				if e := os.Rename(other, path); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e := os.Link(path, filepath.Join(t.TempDir(), "link")); e != nil {
					t.Fatal(e)
				}
			}
			if e := prepareRestartHandoffWithClone(context.Background(), m.p, restartPhaseForTest(t, m, r.Spec.OperationID), copyCloneForTest); e == nil {
				t.Fatal("unsafe source accepted")
			}
		})
	}
}
func TestRestartChainRetiresDiskBudgetAndDeletesCurrentOwner(t *testing.T) {
	m, r := restartFixture(t)
	if e := prepareRestartHandoffWithClone(context.Background(), m.p, restartPhaseForTest(t, m, r.Spec.OperationID), copyCloneForTest); e != nil {
		t.Fatal(e)
	}
	fakeStoppedRestart(t, m, r)
	root, data, e := sealRetainedPair(context.Background(), m.p, r.Spec.OperationID)
	if e != nil {
		t.Fatal(e)
	}
	next := restartRecord{Version: 1, Scope: r.Scope, ProfileSHA256: r.ProfileSHA256, Root: root, Data: data, PreparedAt: time.Now().UTC(), Spec: RestartSpec{OperationID: strings.Repeat("c", 32), CommandSHA256: strings.Repeat("d", 64), PreviousOperationID: r.Spec.OperationID, PreviousCommandSHA256: r.Spec.CommandSHA256, DiskOwnerOperationID: testID, Generation: 3}}
	if e := writeRestartPhase(m.p.Workspace, next.Spec.OperationID+".intent.json", next); e != nil {
		t.Fatal(e)
	}
	if e := prepareRestartHandoffWithClone(context.Background(), m.p, restartPhaseForTest(t, m, next.Spec.OperationID), copyCloneForTest); e != nil {
		t.Fatal(e)
	}
	fakeStoppedRestart(t, m, next)
	history, e := m.history()
	if e != nil {
		t.Fatal(e)
	}
	if count, e := m.retainedCount(history); e != nil || count != 1 {
		t.Fatal("historical generations consumed disk headroom", count, e)
	}
	if _, e := m.Delete(context.Background(), r.Spec.OperationID, r.Spec.CommandSHA256, strings.Repeat("e", 32)); !errors.Is(e, ErrProfileConflict) {
		t.Fatal("stale generation delete accepted", e)
	}
	receipt, e := m.Delete(context.Background(), next.Spec.OperationID, next.Spec.CommandSHA256, strings.Repeat("e", 32))
	if e != nil || !receipt.Valid() {
		t.Fatal(receipt, e)
	}
	if count, e := m.retainedCount(history); e != nil || count != 0 {
		t.Fatal(count, e)
	}
	for _, id := range []string{testID, r.Spec.OperationID, next.Spec.OperationID} {
		if e := persistentDeletedAbsent(m.p.Workspace, id); e != nil {
			t.Fatal(e)
		}
	}
	replay, e := m.Restart(context.Background(), next.Spec)
	if e != nil || replay.State != "stopped" {
		t.Fatal("deleted boot replay relaunched", replay, e)
	}
}

func TestRestartDeletionRejectsCorruptLineageBinding(t *testing.T) {
	for _, field := range []string{"parent-hash", "child-hash", "profile"} {
		t.Run(field, func(t *testing.T) {
			m, r := restartFixture(t)
			if e := prepareRestartHandoffWithClone(context.Background(), m.p, restartPhaseForTest(t, m, r.Spec.OperationID), copyCloneForTest); e != nil {
				t.Fatal(e)
			}
			fakeStoppedRestart(t, m, r)
			corrupted := r
			switch field {
			case "parent-hash":
				corrupted.Spec.PreviousCommandSHA256 = strings.Repeat("f", 64)
			case "child-hash":
				corrupted.Spec.CommandSHA256 = strings.Repeat("f", 64)
			case "profile":
				corrupted.ProfileSHA256 = strings.Repeat("f", 64)
			}
			raw, e := json.Marshal(corrupted)
			if e != nil {
				t.Fatal(e)
			}
			for _, name := range []string{r.Spec.OperationID + ".intent.json", r.Spec.OperationID + ".prepared.json", r.Spec.OperationID + ".launch.json", testID + ".successor.json", testID + ".retired.json"} {
				if e := os.WriteFile(filepath.Join(m.p.Workspace, "persistent-lineage", name), raw, 0600); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := m.Delete(context.Background(), r.Spec.OperationID, r.Spec.CommandSHA256, strings.Repeat("e", 32)); !errors.Is(e, ErrRecoveryRequired) {
				t.Fatal("corrupt lineage accepted", e)
			}
			if e := verifyRestartPair(context.Background(), m.p, r.Spec.OperationID, r, false); e != nil {
				t.Fatal("current disks changed before rejection", e)
			}
		})
	}
}

func TestRestartDisconnectDuringHandoff(t *testing.T) {
	m, r := restartFixture(t)
	request, disconnect := context.WithCancel(t.Context())
	defer disconnect()
	launch, _, release := persistentLaunchContexts(m.ctx, request)
	defer release()
	phase := restartPhaseForTest(t, m, r.Spec.OperationID)
	calls := 0
	clone := func(dst, src int) error {
		calls++
		if calls == 1 {
			disconnect()
		}
		return copyCloneForTest(dst, src)
	}
	if err := prepareRestartHandoffWithClone(launch, m.p, phase, clone); err != nil {
		t.Fatal(err)
	}
	if err := launchAdmissionError(request, launch); err != context.Canceled {
		t.Fatal("launch allowed after disconnect", err)
	}
	phase = restartPhaseForTest(t, m, r.Spec.OperationID)
	if calls != 2 || !phase.Retired || phase.Launch {
		t.Fatal("incomplete handoff or unexpected launch", calls, phase)
	}
	if err := prepareRestartHandoffWithClone(t.Context(), m.p, phase, func(int, int) error { t.Fatal("recloned after handoff"); return nil }); err != nil {
		t.Fatal(err)
	}
	if err := verifyRestartPair(t.Context(), m.p, r.Spec.OperationID, r, false); err != nil {
		t.Fatal(err)
	}

	// Reopen with no live manager state. Only the exact retry may reach
	// profile preflight. The fixture uses root-owned disks and UID zero,
	// which cannot pass production admission or launch a guest.
	before := transitionObservationTree(t, m.p.Workspace)
	root, data, err := sealRetainedPair(t.Context(), m.p, r.Spec.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"retry", "changed_command", "other_successor"} {
		t.Run(name, func(t *testing.T) {
			fresh := &PersistentManager{ctx: t.Context(), p: m.p}
			spec := r.Spec
			switch name {
			case "changed_command":
				spec.CommandSHA256 = strings.Repeat("f", 64)
			case "other_successor":
				spec.OperationID = strings.Repeat("d", 32)
			}
			got, err := fresh.Restart(t.Context(), spec)
			if name == "retry" {
				if err == nil || err.Error() != "version1 and reserved nonzero UID/GID required" {
					t.Fatal("exact retry did not reach fixture profile rejection", err)
				}
			} else if !errors.Is(err, ErrProfileConflict) {
				t.Fatal("changed restart identity escaped lineage checks", err)
			}
			if got.OperationID != "" || got.State != "" || fresh.session != nil || fresh.lock != nil {
				t.Fatal("restart retained live state or lock", got)
			}
			lock, err := persistentProfileLock(fresh.p)
			if err != nil {
				t.Fatal("could not reacquire workspace", err)
			}
			defer lock.Close()
			lineage, err := readRestartLineage(fresh.p.Workspace)
			if err != nil || len(lineage.Records) != 1 || lineage.Successors[testID] != r.Spec.OperationID {
				t.Fatal("restart changed successor", err)
			}
			next := lineage.Records[r.Spec.OperationID]
			if !next.Retired || next.Launch || !sameRestartRecord(next.Record, r) {
				t.Fatal("restart changed retired handoff")
			}
			history, err := fresh.historyLocked(lock, "")
			if err != nil || len(history) != 1 || history[testID].State != "stopped" {
				t.Fatal("unexpected successor runtime history", err)
			}
			gotRoot, gotData, err := sealRetainedPair(t.Context(), fresh.p, r.Spec.OperationID)
			if err != nil || gotRoot != root || gotData != data || transitionObservationTree(t, fresh.p.Workspace) != before {
				t.Fatal("restart changed retained disks or workspace", err)
			}
		})
	}
}
