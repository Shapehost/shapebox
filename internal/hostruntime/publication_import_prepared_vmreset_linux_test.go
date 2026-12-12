//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const preparedResetPrefix = "SHAPEBOX_PREPARED_RESET_"
const preparedResetReadyParent = "/run/agents-cloud-prepared-reset"

var preparedResetName = regexp.MustCompile(`^prepared-reset-([0-9a-f]{12})$`)
var preparedResetBoundaries = map[string]bool{}

func init() {
	for _, kind := range []string{"restore", "import"} {
		for _, point := range []string{"record-synced", "record-linked", "record-durable"} {
			preparedResetBoundaries[kind+"/"+point] = true
		}
	}
}
func preparedResetRecord(s PublicationRestoreSpec, kind string) (string, any) {
	if kind == "restore" {
		return "restore-prepared.json", snapshotRestoreRecord{Spec: s.Restore, Manifest: s.Source.Snapshot}
	}
	if kind == "import" {
		return "publication-import-prepared.json", PublicationImportStatus{Version: 1, Spec: s, CommandSHA256: s.Restore.CommandSHA256, State: "prepared"}
	}
	panic("invalid prepared kind")
}

// The binary, stable artifact profile and checkpoint must survive reboot. The
// parent captures tmpfs readiness before resetting only the guarded VM, then
// restores lab network prerequisites and keeps helper/node services stopped.
// This proves guest-kernel-reset recovery, not physical power-loss durability.
func TestPublicationPreparedVMResetCheckpoint(t *testing.T) {
	action := os.Getenv(preparedResetPrefix + "ACTION")
	if action == "" {
		t.Skip("explicit lab VM reset only")
	}
	if action != "prepare" && action != "recover" {
		t.Fatal("invalid action")
	}
	if e := allocationResetLabGuard(); e != nil {
		t.Fatal(e)
	}
	dir := os.Getenv(preparedResetPrefix + "DIRECTORY")
	boundary := os.Getenv(preparedResetPrefix + "BOUNDARY")
	recovery := os.Getenv(preparedResetPrefix + "RECOVERY")
	path := os.Getenv(preparedResetPrefix + "PROFILE")
	if filepath.Clean(dir) != dir || filepath.Dir(dir) != allocationResetParent || !preparedResetName.MatchString(filepath.Base(dir)) || !preparedResetBoundaries[boundary] || (recovery != "resume" && recovery != "abort") || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == dir || strings.HasPrefix(path, dir+string(os.PathSeparator)) {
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
	rootBytes, dataBytes := bytes.Repeat([]byte{1}, 4096), bytes.Repeat([]byte{2}, 4096)
	s.Source.Snapshot.Root.SHA256 = snapshotBytesHash(rootBytes)
	s.Source.Snapshot.Data.SHA256 = snapshotBytesHash(dataBytes)
	s.Restore.ManifestSHA256 = s.Source.Snapshot.SHA256()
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
		if e = os.Mkdir(preparedResetReadyParent, 0700); e != nil && !os.IsExist(e) {
			t.Fatal(e)
		}
		if e = allocationResetPrivateDir(preparedResetReadyParent); e != nil {
			t.Fatal(e)
		}
		if e = unix.Statfs(preparedResetReadyParent, &fs); e != nil || fs.Type != unix.TMPFS_MAGIC {
			t.Fatal("readiness requires tmpfs", e)
		}
		readyPath := filepath.Join(preparedResetReadyParent, strings.TrimPrefix(filepath.Base(dir), "prepared-reset-")+".ready")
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
			fmt.Printf("PREPARED_VM_RESET_READY pid=%d boundary=%s ready=%s\n", ready.PID, boundary, readyPath)
			for {
				time.Sleep(time.Hour)
			}
		}
		if _, e = f.BeginPublicationRestore(context.Background(), s); e != nil {
			t.Fatal(e)
		}
		for role, data := range map[string][]byte{"root": rootBytes, "data": dataBytes} {
			if e = f.WritePublicationRestoreChunk(context.Background(), s, role, 0, data); e != nil {
				t.Fatal(e)
			}
		}
		parts := strings.Split(boundary, "/")
		target, expected := preparedResetRecord(s, parts[0])
		work := filepath.Join(p.Workspace, "fleet", s.Restore.OperationID)
		_, e = f.sealPublicationRestore(context.Background(), s, func(d *os.File, n string, v any) error {
			if d.Name() != work {
				t.Fatal("unexpected Seal workspace")
			}
			kind := "restore"
			if n == "publication-import-prepared.json" {
				kind = "import"
			}
			expectedName, expectedValue := preparedResetRecord(s, kind)
			if n != expectedName || snapshotHash(v) != snapshotHash(expectedValue) {
				t.Fatal("unexpected Seal record")
			}
			if n == target {
				if snapshotHash(v) != snapshotHash(expected) {
					t.Fatal("wrong target value")
				}
				return publicationAtomicWriteAt(d, n, v, pause)
			}
			return publicationAdmissionWriteAt(d, n, v)
		})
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
	raw, e := base64.RawURLEncoding.DecodeString(os.Getenv(preparedResetPrefix + "READY_B64"))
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
	work := filepath.Join(p.Workspace, "fleet", s.Restore.OperationID)
	surviving := map[string]bool{}
	for _, kind := range []string{"restore", "import"} {
		n, v := preparedResetRecord(s, kind)
		raw, err := readJournalMode(filepath.Join(work, n), true)
		if err != nil && !os.IsNotExist(err) || err == nil && !snapshotEqual(raw, v) {
			t.Fatal("invalid prepared evidence", err)
		}
		surviving[kind] = err == nil
	}
	parts := strings.Split(boundary, "/")
	if len(parts) == 2 {
		present := surviving[parts[0]]
		if parts[1] == "record-synced" && present || parts[1] == "record-durable" && !present {
			t.Fatal("prepared atomic boundary mismatch")
		}
		if parts[0] == "restore" && surviving["import"] || parts[0] == "import" && !surviving["restore"] {
			t.Fatal("wrong companion receipt")
		}
	}

	f := admissionOpenFleet(t, p, l)
	defer f.Close()
	original := admissionAssertReservation(t, f, s, 1)
	entries, e := f.entries()
	if e != nil {
		t.Fatal(e)
	}
	a, r, e := f.usage(entries)
	if e != nil || a != 1 || r != 1 {
		t.Fatal("lost prepared charge", a, r, e)
	}
	if surviving["restore"] {
		if e = f.WritePublicationRestoreChunk(context.Background(), s, "root", 0, rootBytes); e == nil {
			t.Fatal("prepared write fence lost")
		}
	}
	if recovery == "resume" {
		for i := 0; i < 2; i++ {
			v, e := f.SealPublicationRestore(context.Background(), s)
			if e != nil || !v.ValidFor(s) || v.State != "prepared" {
				t.Fatal("resume", v, e)
			}
		}
		// A surviving prepared receipt makes public Seal an exact replay.
		// Independently verify durable pair bytes through the actual manager.
		manager, err := f.publicationImportManager(s)
		if err != nil {
			t.Fatal(err)
		}
		if err = sealPublicationPairOf(context.Background(), manager.p, s); err != nil {
			t.Fatal("post-reset pair integrity", err)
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
	got := admissionAssertReservation(t, f, s, 1)
	if got.RuntimeUID != original.RuntimeUID || got.RuntimeGID != original.RuntimeGID {
		t.Fatal("identity changed")
	}
	peer := admissionPeer(s)
	if _, e = f.BeginPublicationRestore(context.Background(), peer); e != nil {
		t.Fatal("peer", e)
	}
	entries, e = f.entries()
	if e != nil || len(entries) != 2 {
		t.Fatal("peer entries", e)
	}
	pv := entries[peer.Restore.OperationID]
	if pv.RuntimeUID != original.RuntimeUID+1 || pv.RuntimeGID != original.RuntimeGID+1 {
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
	fmt.Printf("PREPARED_VM_RESET_RECOVERED %s\n", out)
}
