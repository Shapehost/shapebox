//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestINS01HolderReadback(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("reserved Linux root guest")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tmp := t.TempDir()
	for _, dir := range []bool{false, true} {
		name := tmp + "/slot-" + strconv.FormatBool(dir)
		mode := uint32(unix.S_IFREG | 0600)
		if dir {
			mode = unix.S_IFDIR | 0700
			if os.Mkdir(name, 0700) != nil {
				t.Fatal("mkdir")
			}
		} else if os.WriteFile(name, nil, 0600) != nil {
			t.Fatal("slot")
		}
		fd, err := os.Open(name)
		if err != nil {
			t.Fatal("open")
		}
		defer fd.Close()
		var st unix.Stat_t
		num := int(fd.Fd())
		if unix.Fstat(num, &st) != nil || st.Mode != mode {
			t.Fatal("fixture")
		}
		stamp := interruptedStamp(st)
		if _, err := ins01FindLock(ctx, os.Getpid(), stamp, mode); err == nil {
			t.Fatal("unlocked")
		}
		if unix.Flock(num, unix.LOCK_SH|unix.LOCK_NB) != nil {
			t.Fatal("read lock")
		}
		if _, err := ins01FindLock(ctx, os.Getpid(), stamp, mode); err == nil {
			t.Fatal("shared")
		}
		if unix.Flock(num, unix.LOCK_EX|unix.LOCK_NB) != nil {
			t.Fatal("exclusive")
		}
		lock, err := ins01FindLock(ctx, os.Getpid(), stamp, mode)
		if err != nil || lock.fd != num || !lock.held(ctx) {
			t.Fatal("missing lock")
		}
		if dir {
			if os.WriteFile(name+"/journal", nil, 0600) != nil || !lock.held(ctx) {
				t.Fatal("directory activity changed owner")
			}
		}
		if unix.Flock(num, unix.LOCK_UN) != nil || lock.held(ctx) {
			t.Fatal("released lock")
		}
	}
}

func TestINS01HolderIdentity(t *testing.T) {
	raw := "pos:\t0\nlock:\t1: FLOCK ADVISORY WRITE 103 00:2f:777 0 EOF\n"
	lock := ins01HeldLock{103, 9, unix.Mkdev(0, 47), 777, unix.S_IFREG | 0600}
	if !lock.matches(raw) {
		t.Fatal("valid lock")
	}
	for _, bad := range [][2]string{
		{"103", "104"}, {"00:2f", "01:2f"}, {"00:2f", "00:2e"}, {"777", "778"},
		{"777", "foo"}, {"FLOCK", "POSIX"}, {"WRITE", "READ"}, {"0 EOF", "1 EOF"},
		{"EOF", "100"}, {"lock:", "lock "}, {"FLOCK", "-> FLOCK"},
		{"2f:777", "2f:0:777"}, {"lock:", "lock:   " + strings.Repeat("x", 16384)},
	} {
		if lock.matches(strings.Replace(raw, bad[0], bad[1], 1)) {
			t.Fatal("ambiguous holder")
		}
	}
	if lock.matches(raw+raw) || lock.matches("") {
		t.Fatal("ambiguous lock count")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if lock.held(ctx) {
		t.Fatal("canceled")
	}
}
