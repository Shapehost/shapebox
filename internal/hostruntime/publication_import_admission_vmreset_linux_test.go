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
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const admissionResetPrefix = "AGENTS_CLOUD_ADMISSION_RESET_"
const admissionResetReadyParent = "/run/agents-cloud-admission-reset"

var admissionResetName = regexp.MustCompile(`^admission-reset-([0-9a-f]{12})$`)
var admissionResetBoundaries = map[string]bool{"route-only": true, "workspace-noimport": true, "import-norestore": true, "restore-noallocation": true}

func init() {
	for _, kind := range []string{"route", "import", "restore"} {
		for _, point := range []string{"record-synced", "record-linked", "record-durable"} {
			admissionResetBoundaries[kind+"/"+point] = true
		}
	}
}

func admissionResetRecord(p Profile, s PublicationRestoreSpec, l FleetLimits, kind string) (string, string, any, string) {
	dir := filepath.Join(p.Workspace, "fleet")
	work := filepath.Join(dir, s.Restore.OperationID)
	switch kind {
	case "route":
		return dir, s.Restore.OperationID + ".json", fleetEntry{Version: 1, Owner: s.Restore.OperationID, OperationID: s.Restore.OperationID, CommandSHA256: s.Restore.CommandSHA256, ProfileSHA256: profileHash(p), RuntimeUID: l.UIDBase, RuntimeGID: l.GIDBase, NetworkMode: s.Restore.NetworkMode, RuntimeProfile: cloneRuntimeProfile(s.Restore.RuntimeProfile), RuntimeProfileSHA256: profileRuntimeHash(s.Restore.RuntimeProfile), RestoreManifestSHA256: s.Restore.ManifestSHA256}, "route-only"
	case "import":
		return work, "publication-import.json", PublicationImportStatus{Version: 1, Spec: s, CommandSHA256: s.Restore.CommandSHA256, State: "receiving"}, "import-norestore"
	case "restore":
		return work, "restore.json", snapshotRestoreRecord{Spec: s.Restore, Manifest: s.Source.Snapshot}, "restore-noallocation"
	default:
		panic("invalid record kind")
	}
}

type admissionResetCheckpoint struct {
	Version     int                    `json:"version"`
	Directory   string                 `json:"directory"`
	ProfilePath string                 `json:"profile_path"`
	Profile     Profile                `json:"profile"`
	Spec        PublicationRestoreSpec `json:"spec"`
	Limits      FleetLimits            `json:"limits"`
	Boundary    string                 `json:"boundary"`
	Recovery    string                 `json:"recovery"`
	BootID      string                 `json:"boot_id"`
	CreatedAt   time.Time              `json:"created_at"`
}

func admissionResetInputs(t *testing.T, path, dir string) (Profile, PublicationRestoreSpec, FleetLimits) {
	t.Helper()
	p, e := LoadProfile(path)
	if e != nil {
		t.Fatal(e)
	}
	if p.Initrd == nil {
		t.Fatal("initrd profile required")
	}
	p.Workspace = filepath.Join(dir, "fixture")
	p.PersistentNetworkMode = "isolated_no_nic"
	p.RestrictedNetwork = false
	p.networkWorkspace = ""
	s := publicationTestSpec()
	c := &s.Source.Snapshot.Command
	c.InitrdSHA256 = profileInitrdHash(p)
	c.KernelSHA256 = p.Kernel.SHA256
	c.RootFSSHA256 = p.RootFS.SHA256
	c.DataDiskSHA256 = p.DataDisk.SHA256
	c.RuntimeProfile = cloneRuntimeProfile(p.RuntimeProfile)
	c.RuntimeProfileSHA256 = profileRuntimeHash(p.RuntimeProfile)
	s.Restore.RuntimeProfile = cloneRuntimeProfile(p.RuntimeProfile)
	s.Restore.ManifestSHA256 = s.Source.Snapshot.SHA256()
	shape := p.RuntimeShape()
	l := FleetLimits{UIDBase: 710000, GIDBase: 720000, VCPUs: 2 * shape.VCPUs, MemoryMiB: 2 * shape.MemoryBudgetMiB(), DiskMiB: 2 * shape.DiskBudgetMiB()}
	if !s.Valid() || !l.Valid() {
		t.Fatal("invalid fixture")
	}
	return p, s, l
}

// The binary, stable artifact profile and checkpoint must survive reboot. The
// parent captures tmpfs readiness before resetting only the guarded VM, then
// restores lab network prerequisites and keeps helper/node services stopped.
// This proves guest-kernel-reset recovery, not physical power-loss durability.
func TestPublicationAdmissionVMResetCheckpoint(t *testing.T) {
	action := os.Getenv(admissionResetPrefix + "ACTION")
	if action == "" {
		t.Skip("explicit lab VM reset only")
	}
	if action != "prepare" && action != "recover" {
		t.Fatal("invalid action")
	}
	if e := allocationResetLabGuard(); e != nil {
		t.Fatal(e)
	}
	dir := os.Getenv(admissionResetPrefix + "DIRECTORY")
	boundary := os.Getenv(admissionResetPrefix + "BOUNDARY")
	recovery := os.Getenv(admissionResetPrefix + "RECOVERY")
	path := os.Getenv(admissionResetPrefix + "PROFILE")
	if filepath.Clean(dir) != dir || filepath.Dir(dir) != allocationResetParent || !admissionResetName.MatchString(filepath.Base(dir)) || !admissionResetBoundaries[boundary] || (recovery != "resume" && recovery != "abort") || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == dir || strings.HasPrefix(path, dir+string(os.PathSeparator)) {
		t.Fatal("invalid scope")
	}
	if e := trusted(allocationResetParent, true); e != nil {
		t.Fatal(e)
	}
	var fs unix.Statfs_t
	if e := unix.Statfs(allocationResetParent, &fs); e != nil || fs.Type != 0x58465342 {
		t.Fatal("expected lab XFS", e)
	}
	boot, e := allocationResetBootID()
	if e != nil {
		t.Fatal(e)
	}
	p, s, l := admissionResetInputs(t, path, dir)
	cp := admissionResetCheckpoint{Version: 1, Directory: dir, ProfilePath: path, Profile: p, Spec: s, Limits: l, Boundary: boundary, Recovery: recovery, BootID: boot, CreatedAt: time.Now().UTC()}
	if action == "prepare" {
		if e = os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		if e = syncDir(allocationResetParent); e != nil {
			t.Fatal(e)
		}
		if e = os.Mkdir(p.Workspace, 0700); e != nil {
			t.Fatal(e)
		}
		if e = allocationResetWrite(filepath.Join(dir, "checkpoint.json"), cp); e != nil {
			t.Fatal(e)
		}
		if e = os.Mkdir(admissionResetReadyParent, 0700); e != nil && !os.IsExist(e) {
			t.Fatal(e)
		}
		if e = allocationResetPrivateDir(admissionResetReadyParent); e != nil {
			t.Fatal(e)
		}
		if e = unix.Statfs(admissionResetReadyParent, &fs); e != nil || fs.Type != unix.TMPFS_MAGIC {
			t.Fatal("readiness requires tmpfs", e)
		}
		readyPath := filepath.Join(admissionResetReadyParent, strings.TrimPrefix(filepath.Base(dir), "admission-reset-")+".ready")
		if _, e = os.Lstat(readyPath); !os.IsNotExist(e) {
			t.Fatal("ready already exists", e)
		}
		f := admissionOpenFleet(t, p, l)
		defer f.Close()
		pause := func(point string) error {
			expected := boundary
			if parts := strings.Split(boundary, "/"); len(parts) == 2 {
				expected = parts[1]
			}
			if point != expected {
				return nil
			}
			ready := allocationResetReady{Version: 1, Directory: dir, OperationID: s.Restore.OperationID, CommandSHA256: s.Restore.CommandSHA256, Boundary: boundary, Recovery: recovery, BootID: boot, PID: os.Getpid(), ReadyAt: time.Now().UTC()}
			if err := allocationResetWrite(readyPath, ready); err != nil {
				return err
			}
			fmt.Printf("ADMISSION_VM_RESET_READY pid=%d boundary=%s ready=%s\n", ready.PID, boundary, readyPath)
			for {
				time.Sleep(time.Hour)
			}
		}
		parts := strings.Split(boundary, "/")
		if len(parts) == 1 {
			_, e = f.beginPublicationRestore(context.Background(), s, pause)
		} else {
			targetDir, name, value, precondition := admissionResetRecord(p, s, l, parts[0])
			sentinel := errors.New("admission reset precondition")
			_, e = f.beginPublicationRestore(context.Background(), s, func(point string) error {
				if point == precondition {
					return sentinel
				}
				return nil
			})
			if !errors.Is(e, sentinel) {
				t.Fatal("precondition not reached", e)
			}
			target := filepath.Join(targetDir, name)
			captured, err := readJournalMode(target, true)
			if err != nil || !snapshotEqual(captured, value) {
				t.Fatal("unexpected precondition record", err)
			}
			if e = f.Close(); e != nil {
				t.Fatal(e)
			}
			if parts[0] == "route" {
				// Returning from the precondition runs releaseIdle, unlike a
				// crash inside Begin. Remove only its exact empty owner dir.
				owner := filepath.Join(targetDir, s.Restore.OperationID)
				if _, err := os.Lstat(owner); err == nil {
					if err = allocationResetPrivateDir(owner); err != nil {
						t.Fatal(err)
					}
					children, err := os.ReadDir(owner)
					if err != nil || len(children) != 0 {
						t.Fatal("unexpected route precondition workspace", err)
					}
					if err = unix.Rmdir(owner); err != nil {
						t.Fatal(err)
					}
					if err = syncDir(targetDir); err != nil {
						t.Fatal(err)
					}
				} else if !os.IsNotExist(err) {
					t.Fatal(err)
				}
			}
			if e = os.Remove(target); e != nil {
				t.Fatal(e)
			}
			if e = syncDir(targetDir); e != nil {
				t.Fatal(e)
			}
			e = publicationAtomicWrite(targetDir, name, value, pause)
		}
		t.Fatalf("returned before reset: %v", e)
	}
	if e = allocationResetPrivateDir(dir); e != nil {
		t.Fatal(e)
	}
	var saved admissionResetCheckpoint
	if e = allocationResetLoad(filepath.Join(dir, "checkpoint.json"), &saved); e != nil {
		t.Fatal(e)
	}
	if saved.Version != 1 || saved.Directory != dir || saved.ProfilePath != path || saved.Boundary != boundary || saved.Recovery != recovery || saved.CreatedAt.IsZero() || !bootIDPattern.MatchString(saved.BootID) || saved.BootID == boot || snapshotHash(saved.Profile) != snapshotHash(p) || snapshotHash(saved.Spec) != snapshotHash(s) || snapshotHash(saved.Limits) != snapshotHash(l) {
		t.Fatal("checkpoint mismatch or unchanged boot")
	}
	raw, e := base64.RawURLEncoding.DecodeString(os.Getenv(admissionResetPrefix + "READY_B64"))
	if e != nil || len(raw) > 65536 {
		t.Fatal("invalid readiness", e)
	}
	var ready allocationResetReady
	if decode(raw, &ready) != nil || ready.Version != 1 || ready.Directory != dir || ready.OperationID != s.Restore.OperationID || ready.CommandSHA256 != s.Restore.CommandSHA256 || ready.Boundary != boundary || ready.Recovery != recovery || ready.BootID != saved.BootID || ready.PID <= 0 || ready.ReadyAt.Before(saved.CreatedAt) || ready.ReadyAt.After(time.Now().UTC()) {
		t.Fatal("readiness mismatch")
	}
	if e = allocationResetPrivateDir(p.Workspace); e != nil {
		t.Fatal(e)
	}
	if parts := strings.Split(boundary, "/"); len(parts) == 2 {
		targetDir, name, value, _ := admissionResetRecord(p, s, l, parts[0])
		raw, err := readJournalMode(filepath.Join(targetDir, name), true)
		if err != nil && !os.IsNotExist(err) || err == nil && !snapshotEqual(raw, value) {
			t.Fatal("partial or foreign atomic record", err)
		}
		if parts[1] == "record-synced" && !os.IsNotExist(err) {
			t.Fatal("unlinked record appeared")
		}
		if parts[1] == "record-durable" && err != nil {
			t.Fatal("durable record lost", err)
		}
	}
	f := admissionOpenFleet(t, p, l)
	defer f.Close()
	entries, e := f.entries()
	if e != nil {
		t.Fatal(e)
	}
	routeAbsent := len(entries) == 0 && strings.HasPrefix(boundary, "route/")
	var original fleetEntry
	expectedCount := int64(1)
	if routeAbsent {
		expectedCount = 0
	} else {
		original = admissionAssertReservation(t, f, s, 1)
	}
	a, r, e := f.usage(entries)
	if e != nil || a != expectedCount || r != expectedCount {
		t.Fatal("interrupted charge", a, r, e)
	}
	if recovery == "resume" {
		for i := 0; i < 2; i++ {
			v, e := f.BeginPublicationRestore(context.Background(), s)
			if e != nil || !v.ValidFor(s) || v.State != "receiving" {
				t.Fatal("resume", v, e)
			}
		}
	} else {
		abort := importTestAbort(s)
		v, e := f.AbortPublicationRestore(context.Background(), abort)
		if e != nil || !v.ValidFor(abort) {
			t.Fatal("abort", v, e)
		}
		again, e := f.AbortPublicationRestore(context.Background(), abort)
		if e != nil || snapshotHash(v) != snapshotHash(again) {
			t.Fatal("abort replay", e)
		}
		if _, e = f.BeginPublicationRestore(context.Background(), s); e == nil {
			t.Fatal("aborted command admitted")
		}
	}
	retainedRoute := !routeAbsent || recovery == "resume"
	if retainedRoute {
		got := admissionAssertReservation(t, f, s, 1)
		if !routeAbsent && (got.RuntimeUID != original.RuntimeUID || got.RuntimeGID != original.RuntimeGID) {
			t.Fatal("identity changed")
		}
		original = got
	} else {
		after, err := f.entries()
		if err != nil || len(after) != 0 {
			t.Fatal("absent-route abort invented reservation", err)
		}
	}
	peer := admissionPeer(s)
	if _, e = f.BeginPublicationRestore(context.Background(), peer); e != nil {
		t.Fatal("peer", e)
	}
	entries, e = f.entries()
	count := 1
	expectedUID, expectedGID := l.UIDBase, l.GIDBase
	if retainedRoute {
		count = 2
		expectedUID = original.RuntimeUID + 1
		expectedGID = original.RuntimeGID + 1
	}
	if e != nil || len(entries) != count {
		t.Fatal("peer entries", e)
	}
	pv := entries[peer.Restore.OperationID]
	if pv.RuntimeUID != expectedUID || pv.RuntimeGID != expectedGID {
		t.Fatal("peer identity mismatch")
	}
	a, r, e = f.usage(entries)
	want := int64(2)
	if recovery == "abort" {
		want = 1
	}
	if e != nil || a != want || r != want {
		t.Fatal("accounting", a, r, e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	if e = os.RemoveAll(p.Workspace); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Lstat(p.Workspace); !os.IsNotExist(e) {
		t.Fatal("fixture remains", e)
	}
	if e = syncDir(dir); e != nil {
		t.Fatal(e)
	}
	receipt := map[string]any{"version": 1, "scope": "isolated_vm_guest_kernel_reset", "ready": ready, "recovery_boot_id": boot, "completed_at": time.Now().UTC(), "original_uid": original.RuntimeUID, "original_gid": original.RuntimeGID, "peer_uid": pv.RuntimeUID, "peer_gid": pv.RuntimeGID, "active": a, "retained": r, "fixture_removed": true, "physical_power_loss_tested": false}
	if e = allocationResetWrite(filepath.Join(dir, "receipt.json"), receipt); e != nil {
		t.Fatal(e)
	}
	out, _ := json.Marshal(receipt)
	fmt.Printf("ADMISSION_VM_RESET_RECOVERED %s\n", out)
}
