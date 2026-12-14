//go:build linux

package hostruntime

import (
	"context"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func specialFixture(t *testing.T) (RecoveryInventoryRequest, string) {
	t.Helper()
	q, add := inventoryFixture(t)
	configureInventoryLane(t, &q)
	owner := strings.Repeat("a", 32)
	add(owner, owner, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	jail := filepath.Join(q.FleetProfile.Workspace, "fleet", owner, "persistent-disks", owner, "jails/firecracker", owner, "root")
	for _, suffix := range []string{"", "dev", "dev/net", "run"} {
		p := filepath.Join(jail, suffix)
		if e := os.MkdirAll(p, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.Chown(p, 65536, 65536); e != nil {
			t.Fatal(e)
		}
	}
	for _, spec := range []struct {
		name         string
		major, minor uint32
	}{{"dev/kvm", 10, 232}, {"dev/net/tun", 10, 200}, {"dev/urandom", 1, 9}, {"dev/userfaultfd", 10, 257}} {
		p := filepath.Join(jail, spec.name)
		if e := unix.Mknod(p, unix.S_IFCHR|0600, int(unix.Mkdev(spec.major, spec.minor))); e != nil {
			t.Fatal("requires isolated Linux root CAP_MKNOD", e)
		}
		if e := os.Chown(p, 65536, 65536); e != nil {
			t.Fatal(e)
		}
	}
	// Bind through a short directory FD path; actual jail paths exceed sun_path.
	fd, e := unix.Open(jail, unix.O_PATH|unix.O_DIRECTORY, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	for _, name := range []string{"api.socket", "vsock.sock"} {
		address := filepath.Join("/proc/self/fd", strconv.Itoa(fd), name)
		l, e := net.ListenUnix("unix", &net.UnixAddr{Name: address, Net: "unix"})
		if e != nil {
			t.Fatal(e)
		}
		l.SetUnlinkOnClose(false)
		l.Close()
		p := filepath.Join(jail, name)
		if e := os.Chmod(p, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.Chown(p, 65536, 65536); e != nil {
			t.Fatal(e)
		}
	}
	return q, jail
}
func TestRebootInventoryNonregularProductionContext(t *testing.T) {
	q, jail := specialFixture(t)
	g, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	if len(g.RuntimeContexts) != 1 || len(g.RuntimeContexts[0].Objects) != 6 || len(g.RuntimeContexts[0].Directories) != 4 {
		t.Fatal("missing special context")
	}
	for _, o := range g.RuntimeContexts[0].Objects {
		if strings.HasSuffix(o.Path, "userfaultfd") && (o.DeviceMinor != 257 || o.Mapping != "observed_dynamic_minor_unverified") {
			t.Fatal("invented historical device mapping")
		}
	}
	again, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil || again.SHA256() != g.SHA256() {
		t.Fatal("unstable read-only graph", e)
	}
	for name, change := range map[string]func() func(){
		"wrong uid": func() func() {
			p := filepath.Join(jail, "dev/kvm")
			os.Chown(p, 65537, 65536)
			return func() { os.Chown(p, 65536, 65536) }
		},
		"wrong mode": func() func() {
			p := filepath.Join(jail, "api.socket")
			os.Chmod(p, 0600)
			return func() { os.Chmod(p, 0700) }
		},
		"foreign path": func() func() {
			p := filepath.Join(jail, "unknown")
			if e := unix.Mknod(p, unix.S_IFCHR|0600, int(unix.Mkdev(1, 9))); e != nil {
				t.Fatal(e)
			}
			return func() { os.Remove(p) }
		},
		"fifo": func() func() {
			p := filepath.Join(jail, "fifo")
			if e := unix.Mkfifo(p, 0600); e != nil {
				t.Fatal(e)
			}
			return func() { os.Remove(p) }
		},
		"symlink": func() func() {
			p := filepath.Join(jail, "alias")
			if e := os.Symlink("dev/kvm", p); e != nil {
				t.Fatal(e)
			}
			return func() { os.Remove(p) }
		},
		"directory owner": func() func() {
			p := filepath.Join(jail, "run")
			os.Chown(p, 0, 0)
			return func() { os.Chown(p, 65536, 65536) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			undo := change()
			defer undo()
			if _, e := InspectRecoveryInventory(context.Background(), q); e == nil {
				t.Fatal("unsafe context accepted")
			}
		})
	}
}
func TestInventoryMetadataPinRefusesSwappedDevice(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires Linux root CAP_MKNOD")
	}
	dir, e := os.MkdirTemp(rebootFixtureParent(), "pin-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	fd, e := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	p := filepath.Join(dir, "candidate")
	if e = os.WriteFile(p, []byte("regular"), 0600); e != nil {
		t.Fatal(e)
	}
	var before unix.Stat_t
	unix.Fstatat(fd, "candidate", &before, unix.AT_SYMLINK_NOFOLLOW)
	os.Remove(p)
	if e = unix.Mknod(p, unix.S_IFCHR|0600, int(unix.Mkdev(1, 9))); e != nil {
		t.Fatal(e)
	}
	opened, e := openInventoryRegularOrDirectory(fd, "candidate", before)
	if e == nil {
		unix.Close(opened)
		t.Fatal("swapped device data-open admitted")
	}
	var device unix.Stat_t
	unix.Fstatat(fd, "candidate", &device, unix.AT_SYMLINK_NOFOLLOW)
	if opened, e = openInventoryRegularOrDirectory(fd, "candidate", device); e == nil {
		unix.Close(opened)
		t.Fatal("direct device accepted")
	}
}
