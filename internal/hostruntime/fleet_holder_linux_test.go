//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestFleetHolderInfo(t *testing.T) {
	const lock = "lock:\t1: FLOCK ADVISORY WRITE 123 0a:2b:456 0 EOF\n"
	const info = "pos:\t0\nflags:\t02100002\nmnt_id:\t42\nino:\t456\n" + lock
	check := func(raw string) bool { return fleetHolderInfo([]byte(raw), 123, 42, 456, 10, 43) }
	if !check(info) {
		t.Fatal("valid holder not recognized")
	}
	for _, bad := range []string{
		"", strings.TrimSuffix(info, "\n"), info + lock, info + "ino:\t456\n", info + "mnt_id:\t42\n",
		strings.TrimSuffix(info, lock),
	} {
		if check(bad) {
			t.Fatal("accepted incomplete or repeated lock identity")
		}
	}
	for _, c := range [][2]string{
		{"mnt_id:\t42", "mnt_id:\t43"}, {"ino:\t456", "ino:\t457"},
		{"1: FLOCK", "0: FLOCK"}, {"1: FLOCK", "1: -> FLOCK"}, {"FLOCK", "POSIX"},
		{"ADVISORY", "MANDATORY"}, {"WRITE", "READ"}, {"123", "124"}, {"123", "-1"},
		{"0a:2b:456", "0b:2b:456"}, {"0a:2b:456", "0a:2c:456"}, {"0a:2b:456", "0a:2b:457"},
		{"0 EOF", "1 EOF"}, {"0 EOF", "0 100"}, {"0 EOF", "0 EOF extra"},
	} {
		if check(strings.Replace(info, c[0], c[1], 1)) {
			t.Fatal("accepted changed field", c)
		}
	}
}

const fleetHolderChild = "SHAPEBOX_TEST_FLEET_HOLDER"

// Keep the same open descriptor after unlocking so the observer must
// distinguish access to the inode from ownership of the exclusive flock.
func runFleetHolderChild(t *testing.T) {
	t.Helper()
	f, err := os.OpenFile(fleetIdentityPath, os.O_RDWR|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for {
		var op [1]byte
		if _, err := io.ReadFull(os.Stdin, op[:]); err == io.EOF {
			return
		} else if err != nil {
			t.Fatal(err)
		}
		var mode int
		switch op[0] {
		case 'x':
			mode = unix.LOCK_EX
		case 's':
			mode = unix.LOCK_SH
		case 'u':
			mode = unix.LOCK_UN
		default:
			t.Fatal("unknown fleet fixture command")
		}
		if err := unix.Flock(int(f.Fd()), mode|unix.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stdout.Write(op[:]); err != nil {
			t.Fatal(err)
		}
	}
}

func fleetHolderProcess(t *testing.T, ctx context.Context) (int, func(byte)) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestFleetHolder$")
	cmd.Env = []string{"SHAPEBOX_TEST_FLEET_STARTUP=1", fleetHolderChild + "=1"}
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		input.Close()
		io.Copy(io.Discard, output)
		if err := cmd.Wait(); err != nil {
			t.Error("fleet child failed", err)
		}
	})
	return cmd.Process.Pid, func(op byte) {
		t.Helper()
		if _, err := input.Write([]byte{op}); err != nil {
			t.Fatal(err)
		}
		var ack [1]byte
		if _, err := io.ReadFull(output, ack[:]); err != nil || ack[0] != op {
			t.Fatal("fleet child did not acknowledge lock state", err)
		}
	}
}

// Run after TestFleetHandoff in the same disposable CI container.
func TestFleetHolder(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_FLEET_STARTUP") != "1" {
		t.Skip("requires a disposable Linux CI container")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil || os.Geteuid() != 0 {
		t.Fatal("expected a disposable root Docker container")
	}
	if os.Getenv(fleetHolderChild) == "1" {
		runFleetHolderChild(t)
		return
	}
	limits := FleetLimits{UIDBase: 200000, GIDBase: 200000, VCPUs: 1, MemoryMiB: 1024, DiskMiB: 1024}
	for _, name := range []string{"exclusive", "released", "wrong_process", "shared", "canceled", "claimed"} {
		t.Run(name, func(t *testing.T) {
			// The child must exit cleanly in Cleanup, after t.Context is canceled.
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			t.Cleanup(cancel)
			pid, command := fleetHolderProcess(t, ctx)
			command('x')
			h, err := PinFleetHandoff(limits)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { h.Close() })
			if !h.HeldBy(ctx, pid) {
				t.Fatal("exclusive child not recognized")
			}
			check, owner := ctx, pid
			switch name {
			case "exclusive":
				// Inject a stale entry without racing descriptor reuse.
				dir, err := os.Open("/proc/" + strconv.Itoa(pid) + "/fd")
				if err != nil {
					t.Fatal(err)
				}
				defer dir.Close()
				names, err := dir.Readdirnames(-1)
				if err != nil {
					t.Fatal(err)
				}
				missing := []string{"2147483647"}
				if _, ok := fleetHolderFD(ctx, int(dir.Fd()), missing); ok {
					t.Fatal("missing lease accepted")
				}
				if _, ok := fleetHolderFD(ctx, int(dir.Fd()), append(missing, names...)); !ok {
					t.Fatal("unrelated close hid lease")
				}

				command('u')
				if h.ClaimFleet() != nil || h.Release() != nil {
					t.Fatal("failed handoff")
				}
				command('x')
				if !h.HeldBy(ctx, pid) || h.Close() != nil {
					t.Fatal("lost holder across handoff")
				}
				return
			case "released":
				command('u')
			case "wrong_process":
				other, open := fleetHolderProcess(t, ctx)
				open('u')
				owner = other
			case "shared":
				command('s')
			case "canceled":
				canceled, stop := context.WithCancel(ctx)
				stop()
				check = canceled
			case "claimed":
				command('u')
				if err := h.ClaimFleet(); err != nil {
					t.Fatal(err)
				}
			}
			if h.HeldBy(check, owner) {
				t.Fatal("accepted invalid lock owner")
			}
			if name == "released" || name == "shared" {
				command('x')
			}
			if h.Intact() || h.HeldBy(ctx, pid) || !errors.Is(h.Close(), ErrRecoveryRequired) {
				t.Fatal("lost holder proof became usable again")
			}
		})
	}
}
