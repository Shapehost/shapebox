//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRetainedPeerExactReadAndDeletion(t *testing.T) {
	for _, mode := range []string{"valid", "uid", "boot", "profile", "missing-owner", "live-pid", "owner-loss", "writable-ownership"} {
		t.Run(mode, func(t *testing.T) {
			f := fleetTestFixture(t)
			id := testID
			v := fleetTestRoute(t, f, id, id)
			m := f.managers[id]
			delete(f.managers, id)
			status := observationFixture()
			status.OperationID = id
			status.CommandSHA256 = v.CommandSHA256
			status.ProfileSHA256 = profileHash(m.p)
			status.Evidence.RuntimeUID = m.p.UID
			status.StartedAt = time.Now().UTC().Add(-time.Minute)
			status.State = "stopped"
			end := time.Now().UTC()
			status.StoppedAt = &end
			status.Evidence.CleanupVerified = true
			dir := filepath.Join(m.p.Workspace, "persistent")
			os.Mkdir(dir, 0700)
			intent := status
			intent.State = "starting"
			intent.StoppedAt = nil
			intent.GuestBootID = ""
			intent.Evidence = Evidence{}
			if err := writeExclusive(dir, id+".intent.json", intent); err != nil {
				t.Fatal(err)
			}
			if err := writeExclusive(dir, id+".stopped.json", status); err != nil {
				t.Fatal(err)
			}
			_, p := ownershipFixture(t)
			p.OperationID = id
			p.CommandSHA256 = v.CommandSHA256
			p.ProfileSHA256 = profileHash(m.p)
			p.RuntimeProfileSHA256 = m.p.RuntimeShape().SHA256()
			p.RuntimeUID = m.p.UID
			p.RuntimeGID = m.p.GID
			p.Helper = ProcessIdentity{2000000000, 1}
			boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
			if err != nil {
				t.Fatal(err)
			}
			p.BootID = strings.TrimSpace(string(boot))
			if mode == "uid" {
				p.RuntimeUID++
			}
			if mode == "boot" {
				p.BootID = "01234567-89ab-cdef-0123-456789abcdef"
			}
			if mode == "profile" {
				p.ProfileSHA256 = strings.Repeat("f", 64)
			}
			if mode == "live-pid" {
				p.Helper.PID = os.Getpid()
			}
			hash, _ := p.SHA256()
			launched := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", PreparedSHA256: hash, OperationID: id, Process: ProcessIdentity{2000000001, 1}, Executable: ObjectIdentity{1, 9}, LaunchedAt: p.PreparedAtUTC.Add(time.Second)}
			owned := filepath.Join(m.p.Workspace, "persistent-ownership")
			os.Mkdir(owned, 0700)
			writeExclusive(owned, id+".prepared.json", p)
			writeExclusive(owned, id+".launched.json", launched)
			if mode == "writable-ownership" {
				os.Chmod(owned, 0777)
			}
			if mode == "missing-owner" {
				if err = os.Rename(m.p.Workspace, m.p.Workspace+"-preserved"); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "owner-loss" {
				os.Mkdir(filepath.Join(m.p.Workspace, "persistent-recovery"), 0700)
			}
			before, _ := os.ReadFile(filepath.Join(dir, id+".stopped.json"))
			got, err := f.LookupRetainedStopped(context.Background(), id, v.CommandSHA256)
			if mode != "valid" {
				if err == nil {
					t.Fatal("unsafe retained lookup")
				}
				if mode == "missing-owner" {
					if _, e := os.Lstat(m.p.Workspace); !os.IsNotExist(e) {
						t.Fatal("lookup recreated owner")
					}
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, status) || got.Shutdown != nil {
				t.Fatal("original normal receipt", err)
			}
			after, _ := os.ReadFile(filepath.Join(dir, id+".stopped.json"))
			if string(before) != string(after) || len(f.managers) != 0 {
				t.Fatal("lookup changed source or registered manager")
			}
			work := filepath.Join(m.p.Workspace, "persistent-disks", id, "jails", "firecracker", id, "root")
			if err = os.MkdirAll(work, 0700); err != nil {
				t.Fatal(err)
			}
			os.WriteFile(filepath.Join(work, "data.ext4"), []byte("retained"), 0600)
			receipt, err := f.DeleteRetainedStopped(context.Background(), id, v.CommandSHA256, strings.Repeat("d", 32))
			if err != nil || !receipt.Valid() {
				t.Fatal("selected delete", err)
			}
			replay, err := f.DeleteRetainedStopped(context.Background(), id, v.CommandSHA256, strings.Repeat("d", 32))
			if err != nil || replay != receipt {
				t.Fatal("delete replay", err)
			}
			after, _ = os.ReadFile(filepath.Join(dir, id+".stopped.json"))
			if string(before) != string(after) {
				t.Fatal("delete rewrote normal stop")
			}
		})
	}
}
