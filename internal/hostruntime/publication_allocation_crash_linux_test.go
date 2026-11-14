//go:build linux

package hostruntime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func snapshotBytesHash(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

const allocationCrashChildEnv = "AGENTS_CLOUD_ALLOCATION_CRASH_CHILD"

type allocationCrashInput struct {
	Profile            Profile
	Spec               PublicationRestoreSpec
	Boundary           string
	DropLinkCapability bool
}

// This child intentionally never returns from the requested durable boundary.
// The parent kills the process, rather than simulating restart with an error.
func TestPublicationAllocationCrashChild(t *testing.T) {
	encoded := os.Getenv(allocationCrashChildEnv)
	if encoded == "" {
		t.Skip("subprocess entry point")
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var input allocationCrashInput
	if err = json.Unmarshal(raw, &input); err != nil {
		t.Fatal(err)
	}
	if input.DropLinkCapability {
		runtime.LockOSThread()
		var header unix.CapUserHeader
		header.Version = unix.LINUX_CAPABILITY_VERSION_3
		var caps [2]unix.CapUserData
		if err = unix.Capget(&header, &caps[0]); err != nil {
			t.Fatal(err)
		}
		bit := uint32(1) << uint(unix.CAP_DAC_READ_SEARCH)
		caps[0].Effective &^= bit
		caps[0].Permitted &^= bit
		caps[0].Inheritable &^= bit
		if err = unix.Capset(&header, &caps[0]); err != nil {
			t.Fatal(err)
		}
		// Capget pid=0 inspects this same locked OS thread used by allocation.
		var observed [2]unix.CapUserData
		if err = unix.Capget(&header, &observed[0]); err != nil {
			t.Fatal(err)
		}
		if observed[0].Effective&bit != 0 || observed[0].Permitted&bit != 0 {
			t.Fatal("link capability remains on allocation thread")
		}
		if err = allocatePublicationPair(context.Background(), input.Profile, input.Spec); err == nil {
			t.Fatal("allocation linked without required capability")
		}
		fmt.Fprintln(os.Stdout, "ALLOCATION_CAPABILITY_REJECTED")
		return
	}
	err = allocatePublicationPairWithHook(context.Background(), input.Profile, input.Spec, func(boundary string) error {
		if boundary == input.Boundary {
			fmt.Fprintln(os.Stdout, "ALLOCATION_BOUNDARY "+boundary)
			for {
				time.Sleep(time.Hour)
			}
		}
		return nil
	})
	t.Fatalf("allocation returned before requested crash boundary %s: %v", input.Boundary, err)
}

// This override is test-only: it selects the actual filesystem under test,
// never alters allocator behavior or production configuration.
func allocationCrashTemp(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned namespace required")
	}
	parent := os.Getenv("AGENTS_CLOUD_ALLOCATION_TEST_ROOT")
	var dir string
	if parent == "" {
		dir = snapshotProtectedTemp(t)
	} else {
		if !filepath.IsAbs(parent) || filepath.Clean(parent) != parent {
			t.Fatal("allocation test root must be absolute and clean")
		}
		if err := trusted(parent, true); err != nil {
			t.Fatal("untrusted allocation test root", err)
		}
		info, err := os.Lstat(parent)
		if err != nil || info.Mode().Perm() != 0700 {
			t.Fatal("allocation test root must be private0700", err)
		}
		dir, err = os.MkdirTemp(parent, "allocation-crash-test-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.RemoveAll(dir); err != nil {
				t.Error(err)
			}
		})
	}
	var fs unix.Statfs_t
	var st unix.Stat_t
	if err := unix.Statfs(dir, &fs); err != nil {
		t.Fatal(err)
	}
	if err := unix.Lstat(dir, &st); err != nil {
		t.Fatal(err)
	}
	t.Logf("allocation filesystem type=0x%x device=%d directory=%s", uint64(fs.Type), uint64(st.Dev), dir)
	return dir
}

func allocationCrashFixture(t *testing.T) (*PersistentFleet, *PersistentManager, PublicationRestoreSpec, []byte, []byte) {
	t.Helper()
	root := allocationCrashTemp(t)
	s := publicationTestSpec()
	a, b := bytes.Repeat([]byte{1}, 4096), bytes.Repeat([]byte{2}, 4096)
	s.Source.Snapshot.Root.SHA256 = snapshotBytesHash(a)
	s.Source.Snapshot.Data.SHA256 = snapshotBytesHash(b)
	s.Restore.ManifestSHA256 = s.Source.Snapshot.SHA256()
	p := Profile{Workspace: root}
	dir := filepath.Join(root, "fleet")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	mp := p
	mp.Workspace = filepath.Join(dir, s.Restore.OperationID)
	mp.UID = 12345
	mp.GID = 12345
	if err := os.Mkdir(mp.Workspace, 0700); err != nil {
		t.Fatal(err)
	}
	m := &PersistentManager{p: mp}
	f := &PersistentFleet{p: p, dir: dir, limits: FleetLimits{UIDBase: 12345, GIDBase: 12345}, managers: map[string]*PersistentManager{s.Restore.OperationID: m}}
	entry := fleetEntry{Version: 1, Owner: s.Restore.OperationID, OperationID: s.Restore.OperationID, CommandSHA256: s.Restore.CommandSHA256, ProfileSHA256: profileHash(p), RuntimeUID: mp.UID, RuntimeGID: mp.GID, NetworkMode: s.Restore.NetworkMode, RestoreManifestSHA256: s.Restore.ManifestSHA256}
	if err := writeExclusive(dir, s.Restore.OperationID+".json", entry); err != nil {
		t.Fatal(err)
	}
	if err := snapshotWrite(mp.Workspace, "publication-import.json", PublicationImportStatus{Version: 1, Spec: s, CommandSHA256: s.Restore.CommandSHA256, State: "receiving"}); err != nil {
		t.Fatal(err)
	}
	if err := snapshotWrite(mp.Workspace, "restore.json", snapshotRestoreRecord{Spec: s.Restore, Manifest: s.Source.Snapshot}); err != nil {
		t.Fatal(err)
	}
	return f, m, s, a, b
}
func killAllocationAt(t *testing.T, p Profile, s PublicationRestoreSpec, boundary string) {
	t.Helper()
	raw, err := json.Marshal(allocationCrashInput{Profile: p, Spec: s, Boundary: boundary})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPublicationAllocationCrashChild$", "-test.v")
	command.Env = append(os.Environ(), allocationCrashChildEnv+"="+base64.RawURLEncoding.EncodeToString(raw))
	var stderr bytes.Buffer
	command.Stderr = &stderr
	out, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if command.ProcessState == nil {
			command.Process.Kill()
			command.Wait()
		}
	})
	reached := make(chan bool, 1)
	go func() {
		scanner := bufio.NewScanner(out)
		for scanner.Scan() {
			if scanner.Text() == "ALLOCATION_BOUNDARY "+boundary {
				reached <- true
				return
			}
		}
		reached <- false
	}()
	select {
	case found := <-reached:
		if !found {
			command.Wait()
			t.Fatalf("child did not reach %s: %s", boundary, stderr.String())
		}
	case <-ctx.Done():
		t.Fatalf("child boundary timed out: %s", boundary)
	}
	if err = command.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = command.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("child was not killed: %v", err)
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("unexpected child termination: %v", err)
	}
}
func assertAllocationNamedAbsent(t *testing.T, p Profile, s PublicationRestoreSpec) {
	t.Helper()
	jail := filepath.Dir(importDiskPath(p, s, "root.ext4"))
	entries, err := os.ReadDir(jail)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatal("allocation left named entries before ownership/after cleanup", entries)
	}
	for _, role := range []string{"root.ext4", "data.ext4"} {
		if _, err := os.Lstat(importDiskPath(p, s, role)); !os.IsNotExist(err) {
			t.Fatalf("named orphan %s: %v", role, err)
		}
	}
}
func assertAllocationRestoresPair(t *testing.T, f *PersistentFleet, m *PersistentManager, s PublicationRestoreSpec, a, b []byte) {
	t.Helper()
	ctx := context.Background()
	if err := allocatePublicationPair(ctx, m.p, s); err != nil {
		t.Fatal("recover allocation", err)
	}
	if _, err := importOwnership(m.p, s); err != nil {
		t.Fatal("recovered pair has no exact ownership", err)
	}
	for index, name := range []string{"root.ext4", "data.ext4"} {
		var st unix.Stat_t
		if err := unix.Lstat(importDiskPath(m.p, s, name), &st); err != nil {
			t.Fatal(err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != m.p.UID || st.Gid != m.p.GID || st.Nlink != 1 || st.Size != 4096 {
			t.Fatal("recovered inode ownership differs", index, st)
		}
	}
	if err := f.WritePublicationRestoreChunk(ctx, s, "root", 0, a); err != nil {
		t.Fatal(err)
	}
	if err := f.WritePublicationRestoreChunk(ctx, s, "data", 0, b); err != nil {
		t.Fatal(err)
	}
	status, err := f.SealPublicationRestore(ctx, s)
	if err != nil || status.State != "prepared" {
		t.Fatal("recovered pair could not seal", status, err)
	}
}
func TestPublicationAllocationSIGKILLRecoveryBoundaries(t *testing.T) {
	boundaries := []string{"tmp-root-synced", "tmp-data-synced", "attempt-durable", "root-linked", "root-link-durable", "data-linked", "data-link-durable", "ownership-durable", "complete-durable"}
	for _, boundary := range boundaries {
		for _, action := range []string{"resume", "abort"} {
			t.Run(boundary+"/"+action, func(t *testing.T) {
				f, m, s, a, b := allocationCrashFixture(t)
				killAllocationAt(t, m.p, s, boundary)
				if strings.HasPrefix(boundary, "tmp-") || boundary == "attempt-durable" {
					assertAllocationNamedAbsent(t, m.p, s)
				}
				if action == "resume" {
					assertAllocationRestoresPair(t, f, m, s, a, b)
					return
				}
				abort := importTestAbort(s)
				receipt, err := f.AbortPublicationRestore(context.Background(), abort)
				if err != nil || !receipt.ValidFor(abort) {
					t.Fatal("crashed allocation abort", receipt, err)
				}
				assertAllocationNamedAbsent(t, m.p, s)
				again, err := f.AbortPublicationRestore(context.Background(), abort)
				if err != nil || !again.RemovedAt.Equal(receipt.RemovedAt) {
					t.Fatal("abort replay changed receipt", err)
				}
				if err = f.publicationImportFence(s); err == nil {
					t.Fatal("aborted allocation can restart")
				}
			})
		}
	}
}

func TestPublicationAllocationSIGKILLDuringRecovery(t *testing.T) {
	for _, boundary := range []string{"root-unlinked", "data-unlinked", "attempt-retired"} {
		t.Run(boundary, func(t *testing.T) {
			f, m, s, a, b := allocationCrashFixture(t)
			killAllocationAt(t, m.p, s, "root-link-durable")
			killAllocationAt(t, m.p, s, boundary)
			assertAllocationRestoresPair(t, f, m, s, a, b)
		})
	}
}
func TestPublicationAllocationRefusesSubstitutedOwnership(t *testing.T) {
	for _, mutation := range []string{"replacement", "symlink", "hardlink", "directory"} {
		t.Run(mutation, func(t *testing.T) {
			f, m, s, _, _ := allocationCrashFixture(t)
			killAllocationAt(t, m.p, s, "root-link-durable")
			path := importDiskPath(m.p, s, "root.ext4")
			retained := filepath.Join(m.p.Workspace, "retained-original")
			if mutation == "directory" {
				if err := os.Rename(filepath.Dir(path), retained); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				// Keep the replacement directory empty: rejection must come from
				// its changed inode, not merely an unexpected directory entry.
				path = filepath.Dir(path)
			} else if mutation == "hardlink" {
				if err := os.Link(path, retained); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Rename(path, retained); err != nil {
					t.Fatal(err)
				}
				if mutation == "symlink" {
					if err := os.Symlink(retained, path); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := os.WriteFile(path, bytes.Repeat([]byte{9}, 4096), 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.Chown(path, int(m.p.UID), int(m.p.GID)); err != nil {
						t.Fatal(err)
					}
				}
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if err = allocatePublicationPair(context.Background(), m.p, s); err == nil {
				t.Fatal("substituted ownership resumed")
			}
			if _, err = f.AbortPublicationRestore(context.Background(), importTestAbort(s)); err == nil {
				t.Fatal("substituted ownership cleaned")
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) {
				t.Fatal("unknown replacement was removed or changed", err)
			}
			if _, err = os.Lstat(retained); err != nil {
				t.Fatal("original evidence removed", err)
			}
		})
	}
}
func TestPublicationAllocationAttemptBudgetAndCanceledAdmission(t *testing.T) {
	_, m, s, _, _ := allocationCrashFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := allocatePublicationPair(ctx, m.p, s); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled allocation", err)
	}
	assertAllocationNamedAbsent(t, m.p, s)
	injected := errors.New("stop after durable intent")
	for attempt := 0; attempt < 16; attempt++ {
		err := allocatePublicationPairWithHook(context.Background(), m.p, s, func(point string) error {
			if point == "attempt-durable" {
				return injected
			}
			return nil
		})
		if !errors.Is(err, injected) {
			t.Fatal("attempt not durably admitted", attempt, err)
		}
		assertAllocationNamedAbsent(t, m.p, s)
	}
	if err := allocatePublicationPair(context.Background(), m.p, s); !errors.Is(err, ErrBusy) {
		t.Fatal("allocation attempt budget bypassed", err)
	}
	assertAllocationNamedAbsent(t, m.p, s)
	entries, err := os.ReadDir(filepath.Join(m.p.Workspace, "publication-import-allocation"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) > 32 {
		t.Fatal("failed attempts accumulated unbounded records", len(entries))
	}
}
func TestPublicationAllocationFailureBeforeOwnershipLeavesNoNamedOrphans(t *testing.T) {
	for _, failure := range []error{unix.EOPNOTSUPP, unix.EPERM} {
		t.Run(failure.Error(), func(t *testing.T) {
			_, m, s, _, _ := allocationCrashFixture(t)
			err := allocatePublicationPairWithHook(context.Background(), m.p, s, func(point string) error {
				if point == "tmp-data-synced" {
					return failure
				}
				return nil
			})
			if !errors.Is(err, failure) {
				t.Fatal(err)
			}
			assertAllocationNamedAbsent(t, m.p, s)
			if _, err = os.Stat(filepath.Join(m.p.Workspace, "publication-import-disks.json")); !os.IsNotExist(err) {
				t.Fatal("failure published ownership", err)
			}
		})
	}
}

func TestPublicationAllocationMissingLinkCapabilityFailsClosed(t *testing.T) {
	_, m, s, _, _ := allocationCrashFixture(t)
	raw, err := json.Marshal(allocationCrashInput{Profile: m.p, Spec: s, DropLinkCapability: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPublicationAllocationCrashChild$", "-test.v")
	child.Env = append(os.Environ(), allocationCrashChildEnv+"="+base64.RawURLEncoding.EncodeToString(raw))
	output, err := child.CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("ALLOCATION_CAPABILITY_REJECTED")) {
		t.Fatalf("capability failure not observed: %v\n%s", err, output)
	}
	assertAllocationNamedAbsent(t, m.p, s)
	if _, err = os.Stat(filepath.Join(m.p.Workspace, "publication-import-disks.json")); !os.IsNotExist(err) {
		t.Fatal("unsupported capability published ownership", err)
	}
}
