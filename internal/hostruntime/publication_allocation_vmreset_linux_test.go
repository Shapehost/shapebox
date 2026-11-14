//go:build linux

package hostruntime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const allocationResetPrefix = "AGENTS_CLOUD_ALLOCATION_RESET_"
const allocationResetParent = "/var/lib/agents-cloud/runs"
const allocationResetReadyParent = "/run/agents-cloud-allocation-reset"

var allocationResetName = regexp.MustCompile(`^allocation-reset-([0-9a-f]{12})$`)
var allocationResetBoundaries = map[string]bool{
	"tmp-root-synced": true, "tmp-data-synced": true, "attempt-durable": true,
	"root-linked": true, "root-link-durable": true, "data-linked": true, "data-link-durable": true,
	"ownership-durable": true, "complete-durable": true, "root-unlinked": true, "data-unlinked": true, "attempt-retired": true,
}

type allocationResetCheckpoint struct {
	Version   int                    `json:"version"`
	Directory string                 `json:"directory"`
	Profile   Profile                `json:"profile"`
	Spec      PublicationRestoreSpec `json:"spec"`
	Root      []byte                 `json:"root"`
	Data      []byte                 `json:"data"`
	Boundary  string                 `json:"boundary"`
	Recovery  string                 `json:"recovery"`
	BootID    string                 `json:"boot_id"`
	CreatedAt time.Time              `json:"created_at"`
}
type allocationResetReady struct {
	Version       int       `json:"version"`
	Directory     string    `json:"directory"`
	OperationID   string    `json:"operation_id"`
	CommandSHA256 string    `json:"command_sha256"`
	Boundary      string    `json:"boundary"`
	Recovery      string    `json:"recovery"`
	BootID        string    `json:"boot_id"`
	PID           int       `json:"pid"`
	ReadyAt       time.Time `json:"ready_at"`
}
type allocationResetReceipt struct {
	Version                 int                  `json:"version"`
	Scope                   string               `json:"scope"`
	Ready                   allocationResetReady `json:"ready"`
	RecoveryBootID          string               `json:"recovery_boot_id"`
	CompletedAt             time.Time            `json:"completed_at"`
	FilesystemType          int64                `json:"filesystem_type"`
	FilesystemDevice        uint64               `json:"filesystem_device"`
	PairVerified            bool                 `json:"pair_verified"`
	AbortVerified           bool                 `json:"abort_verified"`
	FixtureRemoved          bool                 `json:"fixture_removed"`
	PhysicalPowerLossTested bool                 `json:"physical_power_loss_tested"`
}

func allocationResetBootID() (string, error) {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(raw))
	if !bootIDPattern.MatchString(value) {
		return "", ErrInvalid
	}
	return value, nil
}
func allocationResetLabGuard() error {
	host, err := os.Hostname()
	if err != nil {
		return err
	}
	uuid, err := os.ReadFile("/sys/class/dmi/id/product_uuid")
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 || host != "agents-cloud-m0-01" || strings.ToLower(strings.TrimSpace(string(uuid))) != "7d884427-4524-4109-a73b-fc847229a72d" {
		return errors.New("allocation reset requires exact isolated lab VM")
	}
	return nil
}
func allocationResetPrivateDir(path string) error {
	if err := trusted(path, true); err != nil {
		return err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode().Perm() != 0700 {
		return ErrRecoveryRequired
	}
	return nil
}
func allocationResetWrite(path string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > 65536 {
		return ErrInvalid
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(raw)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return syncDir(filepath.Dir(path))
}
func allocationResetLoad(path string, value any) error {
	raw, err := readJournalMode(path, true)
	if err != nil {
		return err
	}
	if len(raw) > 65536 || decode(raw, value) != nil {
		return ErrRecoveryRequired
	}
	return nil
}
func allocationResetValidate(checkpoint allocationResetCheckpoint, dir, boundary, recovery string) error {
	if checkpoint.Version != 1 || checkpoint.Directory != dir || checkpoint.Boundary != boundary || checkpoint.Recovery != recovery || !allocationResetBoundaries[boundary] || (recovery != "resume" && recovery != "abort") || !checkpoint.Spec.Valid() || !bootIDPattern.MatchString(checkpoint.BootID) || checkpoint.CreatedAt.IsZero() {
		return ErrInvalid
	}
	expected := Profile{Workspace: filepath.Join(dir, "fixture", "fleet", checkpoint.Spec.Restore.OperationID), UID: 12345, GID: 12345}
	if !reflect.DeepEqual(checkpoint.Profile, expected) || len(checkpoint.Root) != 4096 || len(checkpoint.Data) != 4096 || checkpoint.Spec.Source.Snapshot.Root.Bytes != 4096 || checkpoint.Spec.Source.Snapshot.Data.Bytes != 4096 || checkpoint.Spec.Source.Snapshot.Root.SHA256 != snapshotBytesHash(checkpoint.Root) || checkpoint.Spec.Source.Snapshot.Data.SHA256 != snapshotBytesHash(checkpoint.Data) {
		return ErrRecoveryRequired
	}
	return nil
}
func allocationResetPrepare(t *testing.T, dir, boundary, recovery, boot string) {
	t.Helper()
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal("checkpoint directory must be new", err)
	}
	if err := syncDir(allocationResetParent); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "fixture")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	p := Profile{Workspace: root}
	s := publicationTestSpec()
	a, b := make([]byte, 4096), make([]byte, 4096)
	for i := range a {
		a[i] = 1
		b[i] = 2
	}
	s.Source.Snapshot.Root.SHA256 = snapshotBytesHash(a)
	s.Source.Snapshot.Data.SHA256 = snapshotBytesHash(b)
	s.Restore.ManifestSHA256 = s.Source.Snapshot.SHA256()
	fleetDir := filepath.Join(root, "fleet")
	if err := os.Mkdir(fleetDir, 0700); err != nil {
		t.Fatal(err)
	}
	mp := Profile{Workspace: filepath.Join(fleetDir, s.Restore.OperationID), UID: 12345, GID: 12345}
	if err := os.Mkdir(mp.Workspace, 0700); err != nil {
		t.Fatal(err)
	}
	entry := fleetEntry{Version: 1, Owner: s.Restore.OperationID, OperationID: s.Restore.OperationID, CommandSHA256: s.Restore.CommandSHA256, ProfileSHA256: profileHash(p), RuntimeUID: mp.UID, RuntimeGID: mp.GID, NetworkMode: s.Restore.NetworkMode, RestoreManifestSHA256: s.Restore.ManifestSHA256}
	if err := writeExclusive(fleetDir, s.Restore.OperationID+".json", entry); err != nil {
		t.Fatal(err)
	}
	if err := snapshotWrite(mp.Workspace, "publication-import.json", PublicationImportStatus{Version: 1, Spec: s, CommandSHA256: s.Restore.CommandSHA256, State: "receiving"}); err != nil {
		t.Fatal(err)
	}
	if err := snapshotWrite(mp.Workspace, "restore.json", snapshotRestoreRecord{Spec: s.Restore, Manifest: s.Source.Snapshot}); err != nil {
		t.Fatal(err)
	}
	checkpoint := allocationResetCheckpoint{Version: 1, Directory: dir, Profile: mp, Spec: s, Root: a, Data: b, Boundary: boundary, Recovery: recovery, BootID: boot, CreatedAt: time.Now().UTC()}
	if err := allocationResetValidate(checkpoint, dir, boundary, recovery); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{mp.Workspace, fleetDir, root, dir} {
		if err := syncDir(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := allocationResetWrite(filepath.Join(dir, "checkpoint.json"), checkpoint); err != nil {
		t.Fatal(err)
	}
	// Ready evidence must not fsync the test filesystem at the crash boundary.
	if err := os.Mkdir(allocationResetReadyParent, 0700); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	if err := allocationResetPrivateDir(allocationResetReadyParent); err != nil {
		t.Fatal(err)
	}
	var readyFS unix.Statfs_t
	if err := unix.Statfs(allocationResetReadyParent, &readyFS); err != nil || readyFS.Type != unix.TMPFS_MAGIC {
		t.Fatal("ready evidence must be on tmpfs", err)
	}
	readyPath := filepath.Join(allocationResetReadyParent, strings.TrimPrefix(filepath.Base(dir), "allocation-reset-")+".ready")
	if _, err := os.Lstat(readyPath); !os.IsNotExist(err) {
		t.Fatal("ready path must be unused", err)
	}
	if boundary == "root-unlinked" || boundary == "data-unlinked" || boundary == "attempt-retired" {
		injected := errors.New("precondition partial allocation")
		err := allocatePublicationPairWithHook(context.Background(), mp, s, func(point string) error {
			if point == "root-link-durable" {
				return injected
			}
			return nil
		})
		if !errors.Is(err, injected) {
			t.Fatal("partial allocation precondition", err)
		}
	}
	err := allocatePublicationPairWithHook(context.Background(), mp, s, func(point string) error {
		if point != boundary {
			return nil
		}
		ready := allocationResetReady{Version: 1, Directory: dir, OperationID: s.Restore.OperationID, CommandSHA256: s.Restore.CommandSHA256, Boundary: boundary, Recovery: recovery, BootID: boot, PID: os.Getpid(), ReadyAt: time.Now().UTC()}
		if err := allocationResetWrite(readyPath, ready); err != nil {
			return err
		}
		fmt.Printf("ALLOCATION_VM_RESET_READY pid=%d boundary=%s ready=%s\n", ready.PID, boundary, readyPath)
		for {
			time.Sleep(time.Hour)
		}
	})
	t.Fatalf("allocator returned before reset at %s: %v", boundary, err)
}
func allocationResetRecover(t *testing.T, dir, boundary, recovery, boot string) {
	t.Helper()
	if err := allocationResetPrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	var checkpoint allocationResetCheckpoint
	if err := allocationResetLoad(filepath.Join(dir, "checkpoint.json"), &checkpoint); err != nil {
		t.Fatal(err)
	}
	if err := allocationResetValidate(checkpoint, dir, boundary, recovery); err != nil {
		t.Fatal(err)
	}
	if checkpoint.BootID == boot {
		t.Fatal("guest boot ID did not change; this is not reset recovery")
	}
	raw, err := base64.RawURLEncoding.DecodeString(os.Getenv(allocationResetPrefix + "READY_B64"))
	if err != nil || len(raw) > 65536 {
		t.Fatal("invalid parent-captured ready evidence", err)
	}
	var ready allocationResetReady
	if decode(raw, &ready) != nil || ready.Version != 1 || ready.Directory != dir || ready.OperationID != checkpoint.Spec.Restore.OperationID || ready.CommandSHA256 != checkpoint.Spec.Restore.CommandSHA256 || ready.Boundary != boundary || ready.Recovery != recovery || ready.BootID != checkpoint.BootID || ready.PID <= 0 || ready.ReadyAt.Before(checkpoint.CreatedAt) || ready.ReadyAt.After(time.Now().UTC()) {
		t.Fatal("parent-captured readiness does not match checkpoint")
	}
	root := filepath.Join(dir, "fixture")
	fleetDir := filepath.Join(root, "fleet")
	for _, path := range []string{root, fleetDir, checkpoint.Profile.Workspace} {
		if err := allocationResetPrivateDir(path); err != nil {
			t.Fatal(err)
		}
	}
	var fs unix.Statfs_t
	var st unix.Stat_t
	if err = unix.Statfs(root, &fs); err != nil {
		t.Fatal(err)
	}
	if err = unix.Lstat(root, &st); err != nil {
		t.Fatal(err)
	}
	if fs.Type != 0x58465342 {
		t.Fatal("recovery fixture is not on expected lab XFS")
	}
	m := &PersistentManager{p: checkpoint.Profile}
	f := &PersistentFleet{p: Profile{Workspace: root}, dir: fleetDir, limits: FleetLimits{UIDBase: 12345, GIDBase: 12345}, managers: map[string]*PersistentManager{checkpoint.Spec.Restore.OperationID: m}}
	receipt := allocationResetReceipt{Version: 1, Scope: "isolated_vm_guest_kernel_reset", Ready: ready, RecoveryBootID: boot, FilesystemType: int64(fs.Type), FilesystemDevice: uint64(st.Dev)}
	if recovery == "resume" {
		assertAllocationRestoresPair(t, f, m, checkpoint.Spec, checkpoint.Root, checkpoint.Data)
		receipt.PairVerified = true
	} else {
		abort := importTestAbort(checkpoint.Spec)
		result, err := f.AbortPublicationRestore(context.Background(), abort)
		if err != nil || !result.ValidFor(abort) {
			t.Fatal("post-reset abort failed", err)
		}
		assertAllocationNamedAbsent(t, m.p, checkpoint.Spec)
		replay, err := f.AbortPublicationRestore(context.Background(), abort)
		if err != nil || !replay.RemovedAt.Equal(result.RemovedAt) {
			t.Fatal("post-reset abort replay changed", err)
		}
		receipt.AbortVerified = true
	}
	// No unknown paths are removed: the retained outer directory is fixed by the
	// guarded name, strict checkpoint, and all derived root-owned path checks.
	if err = os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Lstat(root); !os.IsNotExist(err) {
		t.Fatal("fixture cleanup not verified", err)
	}
	if err = syncDir(dir); err != nil {
		t.Fatal(err)
	}
	receipt.FixtureRemoved = true
	receipt.CompletedAt = time.Now().UTC()
	if err = allocationResetWrite(filepath.Join(dir, "receipt.json"), receipt); err != nil {
		t.Fatal(err)
	}
	output, _ := json.Marshal(receipt)
	fmt.Printf("ALLOCATION_VM_RESET_RECOVERED %s\n", output)
}

// Opt-in only. The parent orchestrator captures the tmpfs ready JSON and stdout
// marker, resets this exact VM, then supplies the captured JSON as READY_B64.
// No test-side action restarts a VM, stops services, or changes production policy.
func TestPublicationAllocationVMResetCheckpoint(t *testing.T) {
	action := os.Getenv(allocationResetPrefix + "ACTION")
	if action == "" {
		t.Skip("explicit isolated VM reset qualification only")
	}
	if action != "prepare" && action != "recover" {
		t.Fatal("invalid reset action")
	}
	if err := allocationResetLabGuard(); err != nil {
		t.Fatal(err)
	}
	dir := os.Getenv(allocationResetPrefix + "DIRECTORY")
	boundary := os.Getenv(allocationResetPrefix + "BOUNDARY")
	recovery := os.Getenv(allocationResetPrefix + "RECOVERY")
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || filepath.Dir(dir) != allocationResetParent || !allocationResetName.MatchString(filepath.Base(dir)) || !allocationResetBoundaries[boundary] || (recovery != "resume" && recovery != "abort") {
		t.Fatal("invalid reset checkpoint scope")
	}
	if err := trusted(allocationResetParent, true); err != nil {
		t.Fatal(err)
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(allocationResetParent, &fs); err != nil || fs.Type != 0x58465342 {
		t.Fatal("checkpoint root must be actual lab XFS", err)
	}
	boot, err := allocationResetBootID()
	if err != nil {
		t.Fatal(err)
	}
	if action == "prepare" {
		allocationResetPrepare(t, dir, boundary, recovery, boot)
	} else {
		allocationResetRecover(t, dir, boundary, recovery, boot)
	}
}
