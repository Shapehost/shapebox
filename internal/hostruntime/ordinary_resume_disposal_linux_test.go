//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ordinaryDisposalDiskFixture(t *testing.T, prepareSources ...func(*PersistentFleet, OrdinaryResumeRecoveryCommand)) (*PersistentFleet, OrdinaryResumeDisposalCommand) {
	t.Helper()
	f, c, public := ordinaryRecoveryDiskFixture(t)
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	seen := map[string]bool{}
	for _, id := range []string{c.Resume.Manifest.Source.StartOperationID, c.Resume.Manifest.Source.DiskOwnerOperationID} {
		if seen[id] {
			continue
		}
		seen[id] = true
		if _, err := os.Stat(filepath.Join(m.p.Workspace, "persistent-disks", id)); err == nil {
			continue
		}
		p := c.Prepared
		p.OperationID = id
		p.CommandSHA256 = c.Resume.Manifest.Source.StartCommandSHA256
		p = transitionCleanupRuntimeTree(t, m.p, p, c.Resume.Manifest, false)
		raw, _ := json.Marshal(p)
		if err := os.WriteFile(filepath.Join(m.p.Workspace, "persistent-ownership", id+".prepared.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	jail := filepath.Join(m.p.Workspace, "persistent-disks", c.Resume.Identity.OperationID, "jails", "firecracker", c.Resume.Identity.OperationID, "root")
	for _, dir := range []string{"dev", "dev/net", "run"} {
		if err := os.MkdirAll(filepath.Join(jail, dir), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(filepath.Join(jail, dir), int(m.p.UID), int(m.p.GID)); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := unix.Open(jail, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	for _, name := range []string{"api.socket", "vsock.sock"} {
		socket, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		err = unix.Bind(socket, &unix.SockaddrUnix{Name: fmt.Sprintf("/proc/self/fd/%d/%s", fd, name)})
		unix.Close(socket)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.Chmod(filepath.Join(jail, name), 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.Chown(filepath.Join(jail, name), int(m.p.UID), int(m.p.GID)); err != nil {
			t.Fatal(err)
		}
	}
	// These are inert nodev test nodes with the observed launched-jail schema.
	// O_PATH inspection must never open the device endpoints, including userfaultfd.
	for _, item := range []struct {
		name         string
		major, minor uint32
	}{{"dev/kvm", 10, 232}, {"dev/net/tun", 10, 200}, {"dev/urandom", 1, 9}, {"dev/userfaultfd", 10, 257}} {
		if err = unix.Mknodat(fd, item.name, unix.S_IFCHR|0600, int(unix.Mkdev(item.major, item.minor))); err != nil {
			t.Fatal("inert device fixture requires MKNOD", err)
		}
		if err = os.Chown(filepath.Join(jail, item.name), int(m.p.UID), int(m.p.GID)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"firecracker", "firecracker.pid", "initrd", "vmlinux"} {
		if err = os.WriteFile(filepath.Join(jail, name), []byte("fixture "+name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = os.Chown(jail, int(m.p.UID), int(m.p.GID)); err != nil {
		t.Fatal(err)
	}
	for _, prepare := range prepareSources {
		prepare(f, c)
	}
	e := prepareOrdinaryDisk(t, f, c, public)
	r, err := f.ExecuteOrdinaryResumeRecovery(context.Background(), e)
	if err != nil {
		t.Fatal("terminal fixture", err)
	}
	command := OrdinaryResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("8", 32), Recovery: r, HelperSHA256: c.RecoveryHelperSHA256, IssuedAt: time.Now().UTC()}
	if !command.Valid() {
		t.Fatal("disposal fixture invalid")
	}
	return f, command
}
func prepareOrdinaryDisposalDisk(t *testing.T, f *PersistentFleet, c OrdinaryResumeDisposalCommand, repair ...OrdinaryResumeDisposalRepair) OrdinaryResumeDisposalExecution {
	t.Helper()
	now := time.Now().UTC()
	q := OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	if len(repair) > 0 {
		q.Repair = repair[0]
	}
	p, err := f.PrepareOrdinaryResumeDisposal(context.Background(), q)
	if err != nil {
		t.Fatal("disposal prepare", err)
	}
	return OrdinaryResumeDisposalExecution{Command: c, Preparation: p}
}
func TestOrdinaryDisposalActualLaunchedShape(t *testing.T) {
	f, c := ordinaryDisposalDiskFixture(t)
	m := f.managers[c.Recovery.Command.Resume.Manifest.Source.DiskOwnerOperationID]
	before, err := readCheckpointProjection(context.Background(), m.p)
	if err != nil {
		t.Fatal(err)
	}
	e := prepareOrdinaryDisposalDisk(t, f, c)
	r, err := f.ExecuteOrdinaryResumeDisposal(context.Background(), e)
	if err != nil || !e.AcceptsResult(r) {
		t.Fatal("disposal execute", err)
	}
	replay, found, err := f.LookupOrdinaryResumeDisposal(context.Background(), c)
	if err != nil || !found || replay.SHA256() != r.SHA256() {
		t.Fatal("disposal lookup", found, err)
	}
	after, err := readCheckpointProjection(context.Background(), m.p)
	if err != nil || !after.active || before.diskMiB-after.diskMiB != c.CopyBudgetMiB() {
		t.Fatal("copy accounting", before.diskMiB, after.diskMiB, err)
	}
	if _, err = os.Stat(filepath.Join(m.p.Workspace, "persistent-disks", c.Recovery.Command.Resume.Manifest.Source.StartOperationID)); err != nil {
		t.Fatal("source removed", err)
	}
	if _, err = os.Stat(filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Recovery.Command.Resume.Manifest.CheckpointID)); err != nil {
		t.Fatal("checkpoint removed", err)
	}
}

func TestOrdinaryDisposalInterruptedRepair(t *testing.T) {
	for _, point := range []string{"execution_intent_published", "intent_published", "quarantine_renamed", "after_unlink_device", "after_unlink_root", "objects_absent", "receipt_published"} {
		t.Run(point, func(t *testing.T) {
			f, c := ordinaryDisposalDiskFixture(t)
			e := prepareOrdinaryDisposalDisk(t, f, c)
			id := c.Recovery.Command.Resume.Identity.OperationID
			boundary := point
			if point == "after_unlink_device" {
				boundary = "after_unlink_" + filepath.Join("jails", "firecracker", id, "root", "dev/userfaultfd")
			}
			if point == "after_unlink_root" {
				boundary = "after_unlink_" + filepath.Join("jails", "firecracker", id, "root", "root.ext4")
			}
			_, err := f.executeOrdinaryResumeDisposal(context.Background(), e, func(p string) error {
				if p == boundary {
					return ErrRecoveryRequired
				}
				return nil
			})
			if err == nil {
				t.Fatal("interruption not reached")
			}
			result, found, err := f.LookupOrdinaryResumeDisposal(context.Background(), c)
			if err != nil {
				t.Fatal("interrupted lookup", err)
			}
			if point == "receipt_published" {
				if !found || !e.AcceptsResult(result) {
					t.Fatal("committed receipt lost")
				}
				return
			}
			if found {
				t.Fatal("partial unlink claimed completion")
			}
			progress, err := f.InspectOrdinaryResumeDisposal(context.Background(), c)
			if err != nil || !progress.ExecutionPresent || progress.LastExecutionSHA256 != e.SHA256() {
				t.Fatal("protected progress", err)
			}
			now := time.Now().UTC()
			q := OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			if _, err := f.PrepareOrdinaryResumeDisposal(context.Background(), q); err == nil {
				t.Fatal("implicit retry accepted")
			}
			retry := prepareOrdinaryDisposalDisk(t, f, c, OrdinaryResumeDisposalRepair{Generation: 2, OperationID: strings.Repeat("9", 32), PriorExecutionSHA256: e.SHA256()})
			result, err = f.ExecuteOrdinaryResumeDisposal(context.Background(), retry)
			if err != nil || !retry.AcceptsResult(result) {
				t.Fatal("disposal repair", err)
			}
		})
	}
}
func TestOrdinaryDisposalRefusesReplacementAndUnknownTree(t *testing.T) {
	for _, kind := range []string{"replaced_device", "source_modified", "symlink", "foreign_entry"} {
		t.Run(kind, func(t *testing.T) {
			f, c := ordinaryDisposalDiskFixture(t)
			e := prepareOrdinaryDisposalDisk(t, f, c)
			m := f.managers[c.Recovery.Command.Resume.Manifest.Source.DiskOwnerOperationID]
			id := c.Recovery.Command.Resume.Identity.OperationID
			jail := filepath.Join(m.p.Workspace, "persistent-disks", id, "jails", "firecracker", id, "root")
			switch kind {
			case "replaced_device":
				path := filepath.Join(jail, "dev/userfaultfd")
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mknod(path, unix.S_IFCHR|0600, int(unix.Mkdev(10, 258))); err != nil {
					t.Fatal(err)
				}
			case "source_modified":
				path := filepath.Join(m.p.Workspace, "persistent-disks", c.Recovery.Command.Resume.Manifest.Source.StartOperationID, "jails", "firecracker", c.Recovery.Command.Resume.Manifest.Source.StartOperationID, "root", "data.ext4")
				file, err := os.OpenFile(path, os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, err = file.WriteAt([]byte("changed source"), 0)
				file.Close()
				if err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink("/etc/passwd", filepath.Join(jail, "foreign-link")); err != nil {
					t.Fatal(err)
				}
			case "foreign_entry":
				if err := os.WriteFile(filepath.Join(jail, "foreign-file"), []byte("preserve"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.ExecuteOrdinaryResumeDisposal(context.Background(), e); err == nil {
				t.Fatal("changed tree accepted")
			}
			if _, err := os.Lstat(filepath.Join(m.p.Workspace, "persistent-disks", id)); err != nil {
				t.Fatal("refusal removed copy", err)
			}
			if _, err := os.Lstat(filepath.Join(m.p.Workspace, "ordinary-resume-disposals", id+".json")); !os.IsNotExist(err) {
				t.Fatal("published disposal before proof", err)
			}
		})
	}
}

func TestOrdinaryDisposalExplicitRepairWithoutDelivery(t *testing.T) {
	f, c := ordinaryDisposalDiskFixture(t)
	original := prepareOrdinaryDisposalDisk(t, f, c)
	// Model an expired helper preparation whose mutation request never arrived.
	f.mu.Lock()
	session := f.ordinaryDisposalSessions[original.Preparation.SessionID]
	f.mu.Unlock()
	session.mu.Lock()
	session.closeLocked()
	session.mu.Unlock()
	progress, err := f.InspectOrdinaryResumeDisposal(context.Background(), c)
	if err != nil || progress.ExecutionPresent {
		t.Fatal("fabricated original delivery", err)
	}
	repair := OrdinaryResumeDisposalRepair{Generation: 3, OperationID: strings.Repeat("9", 32), PriorExecutionSHA256: original.SHA256()}
	execution := prepareOrdinaryDisposalDisk(t, f, c, repair)
	result, err := f.ExecuteOrdinaryResumeDisposal(context.Background(), execution)
	if err != nil || !execution.AcceptsResult(result) {
		t.Fatal("explicit no-delivery repair", err)
	}
	m := f.managers[c.Recovery.Command.Resume.Manifest.Source.DiskOwnerOperationID]
	id := c.Recovery.Command.Resume.Identity.OperationID
	if _, err = os.Stat(filepath.Join(m.p.Workspace, "ordinary-resume-disposals", ordinaryDisposalExecutionName(id, 0))); !os.IsNotExist(err) {
		t.Fatal("original execution backfilled", err)
	}
}

type ordinaryDisposalCrashFixture struct {
	RootProfile    Profile                       `json:"root_profile"`
	OwnerProfile   Profile                       `json:"owner_profile"`
	FleetDirectory string                        `json:"fleet_directory"`
	Command        OrdinaryResumeDisposalCommand `json:"command"`
	Boundary       string                        `json:"boundary"`
}

func TestOrdinaryDisposalCrashChild(t *testing.T) {
	path := os.Getenv("SHAPEBOX_ORDINARY_DISPOSAL_CRASH_FIXTURE")
	if path == "" {
		t.Skip("subprocess only")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var input ordinaryDisposalCrashFixture
	if json.Unmarshal(raw, &input) != nil {
		t.Fatal("invalid child fixture")
	}
	ctx := context.Background()
	m := &PersistentManager{ctx: ctx, p: input.OwnerProfile}
	owner := input.Command.Recovery.Command.Resume.Manifest.Source.DiskOwnerOperationID
	f := &PersistentFleet{ctx: ctx, p: input.RootProfile, dir: input.FleetDirectory, managers: map[string]*PersistentManager{owner: m}, limits: FleetLimits{UIDBase: m.p.UID, GIDBase: m.p.GID}}
	e := prepareOrdinaryDisposalDisk(t, f, input.Command)
	armJournalDeath(t)
	_, err = f.executeOrdinaryResumeDisposal(ctx, e, func(point string) error {
		if point == input.Boundary {
			os.Exit(42)
		}
		return nil
	})
	t.Fatal("crash boundary not reached", err)
}
func TestOrdinaryDisposalSubprocessCrashRepair(t *testing.T) {
	for _, point := range []string{"execution_intent_published", "quarantine_renamed", "after_unlink_root", "receipt_published"} {
		t.Run(point, func(t *testing.T) {
			f, c := ordinaryDisposalDiskFixture(t)
			owner := c.Recovery.Command.Resume.Manifest.Source.DiskOwnerOperationID
			m := f.managers[owner]
			if m.lock != nil {
				if err := m.lock.Close(); err != nil {
					t.Fatal(err)
				}
				m.lock = nil
			}
			boundary := point
			if point == "after_unlink_root" {
				boundary = "after_unlink_" + filepath.Join("jails", "firecracker", c.Recovery.Command.Resume.Identity.OperationID, "root", "root.ext4")
			}
			input := ordinaryDisposalCrashFixture{f.p, m.p, f.dir, c, boundary}
			raw, _ := json.Marshal(input)
			path := filepath.Join(t.TempDir(), "crash.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			command := exec.Command(executable, "-test.run", "^TestOrdinaryDisposalCrashChild$", "-test.v", "-test.count=1")
			command.Env = append(os.Environ(), "SHAPEBOX_ORDINARY_DISPOSAL_CRASH_FIXTURE="+path)
			output, err := command.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 42 {
				t.Fatalf("child did not crash at boundary: %v %s", err, output)
			}
			result, found, err := f.LookupOrdinaryResumeDisposal(context.Background(), c)
			if err != nil {
				t.Fatal("post-crash lookup", err)
			}
			if point == "receipt_published" {
				if !found || !result.ValidFor(c) {
					t.Fatal("durable receipt lost")
				}
				return
			}
			if found {
				t.Fatal("crash falsely completed")
			}
			progress, err := f.InspectOrdinaryResumeDisposal(context.Background(), c)
			if err != nil || !progress.ExecutionPresent {
				t.Fatal("durable execution lost", err)
			}
			repair := OrdinaryResumeDisposalRepair{Generation: 1, OperationID: strings.Repeat("9", 32), PriorExecutionSHA256: progress.LastExecutionSHA256}
			execution := prepareOrdinaryDisposalDisk(t, f, c, repair)
			result, err = f.ExecuteOrdinaryResumeDisposal(context.Background(), execution)
			if err != nil || !execution.AcceptsResult(result) {
				t.Fatal("subprocess repair", err)
			}
		})
	}
}

func TestOrdinaryDisposalRepairSkipsUndeliveredGeneration(t *testing.T) {
	f, c := ordinaryDisposalDiskFixture(t)
	interrupt := func(e OrdinaryResumeDisposalExecution, point string) {
		t.Helper()
		if _, err := f.executeOrdinaryResumeDisposal(context.Background(), e, func(p string) error {
			if p == point {
				return ErrRecoveryRequired
			}
			return nil
		}); err == nil {
			t.Fatal("missing interruption")
		}
	}
	original := prepareOrdinaryDisposalDisk(t, f, c)
	interrupt(original, "intent_published")
	first := prepareOrdinaryDisposalDisk(t, f, c, OrdinaryResumeDisposalRepair{Generation: 1, OperationID: strings.Repeat("91", 16), PriorExecutionSHA256: original.SHA256()})
	interrupt(first, "quarantine_renamed")
	second := prepareOrdinaryDisposalDisk(t, f, c, OrdinaryResumeDisposalRepair{Generation: 2, OperationID: strings.Repeat("92", 16), PriorExecutionSHA256: first.SHA256()})
	// Mutation grant2 was issued but not delivered. Model its retained preparation
	// being lost on helper exit; the execution journal must remain at generation1.
	f.mu.Lock()
	session := f.ordinaryDisposalSessions[second.Preparation.SessionID]
	f.mu.Unlock()
	session.mu.Lock()
	session.closeLocked()
	session.mu.Unlock()
	progress, err := f.InspectOrdinaryResumeDisposal(context.Background(), c)
	if err != nil || progress.RepairGeneration != 1 || progress.LastExecutionSHA256 != first.SHA256() {
		t.Fatal("undelivered generation claimed durable", err)
	}
	third := prepareOrdinaryDisposalDisk(t, f, c, OrdinaryResumeDisposalRepair{Generation: 3, OperationID: strings.Repeat("93", 16), PriorExecutionSHA256: progress.LastExecutionSHA256})
	result, err := f.ExecuteOrdinaryResumeDisposal(context.Background(), third)
	if err != nil || !third.AcceptsResult(result) {
		t.Fatal("generation3 repair", err)
	}
	if _, err = f.ExecuteOrdinaryResumeDisposal(context.Background(), second); err == nil {
		t.Fatal("late generation2 mutated newer completion")
	}
	progress, err = f.InspectOrdinaryResumeDisposal(context.Background(), c)
	if err != nil || progress.RepairGeneration != 3 || progress.LastExecutionSHA256 != third.SHA256() {
		t.Fatal("late generation replaced protected progress", err)
	}
	replay, found, err := f.LookupOrdinaryResumeDisposal(context.Background(), c)
	if err != nil || !found || replay.SHA256() != result.SHA256() {
		t.Fatal("late generation replaced result", err)
	}
}
