package fsidentity

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestExclusiveFlockHeld(t *testing.T) {
	for _, name := range []string{"exclusive", "duplicate", "missing", "shared", "other_holder", "released", "closed", "wrong_inode"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			open := func() int {
				t.Helper()
				f, err := os.Open(dir)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { f.Close() })
				return int(f.Fd())
			}
			fd, other := open(), open()
			lock := func(desc, mode int) {
				t.Helper()
				if err := unix.Flock(desc, mode|unix.LOCK_NB); err != nil {
					t.Fatal(err)
				}
			}
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err != nil {
				t.Fatal(err)
			}
			ino := st.Ino
			switch name {
			case "missing":
			case "shared":
				lock(fd, unix.LOCK_SH)
			case "other_holder", "released":
				lock(other, unix.LOCK_EX)
				if name == "released" {
					lock(other, unix.LOCK_UN)
				}
			default:
				lock(fd, unix.LOCK_EX)
				switch name {
				case "duplicate", "closed":
					dup, err := unix.Dup(fd)
					if err != nil {
						t.Fatal(err)
					}
					fd = dup
					if name == "closed" {
						if err := unix.Close(fd); err != nil {
							t.Fatal(err)
						}
					} else {
						defer unix.Close(fd)
					}
				case "wrong_inode":
					ino++
				}
			}
			want := name == "exclusive" || name == "duplicate"
			if ExclusiveFlockHeld(fd, ino) != want {
				t.Fatal("unexpected DATA lock ownership")
			}
			// A refused review must neither take a lock nor upgrade or drop one.
			switch name {
			case "missing", "released":
				lock(other, unix.LOCK_EX)
			case "other_holder":
				if err := unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB); err != unix.EWOULDBLOCK {
					t.Fatal("lost competing lock", err)
				}
			case "shared":
				if err := unix.Flock(other, unix.LOCK_EX|unix.LOCK_NB); err != unix.EWOULDBLOCK {
					t.Fatal("lost shared lock", err)
				}
				lock(other, unix.LOCK_SH)
			default:
				if err := unix.Flock(other, unix.LOCK_SH|unix.LOCK_NB); err != unix.EWOULDBLOCK {
					t.Fatal("lost exclusive lock", err)
				}
			}
		})
	}
}
