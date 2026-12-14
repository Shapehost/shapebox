//go:build linux

package purgeholders

import (
	"errors"
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func procFixture(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	base := root + "/42"
	if err := os.MkdirAll(base+"/fd", 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"/maps", "/fd/9"} {
		if err := os.WriteFile(base+name, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root, base
}

func TestUnreadableProcessRefuses(t *testing.T) {
	for _, name := range []string{"/fd", "/fd/9", "/maps"} {
		t.Run(name[1:], func(t *testing.T) {
			root, base := procFixture(t)
			path := base + name
			// A symlink loop injects a real read failure even under root.
			if err := os.Rename(path, path+".saved"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path, path); err != nil {
				t.Fatal(err)
			}
			if got, err := scan(root, 1, 1, unix.Stat); !errors.Is(err, unix.ELOOP) || got != nil {
				t.Fatalf("holders %v, error %v", got, err)
			}
		})
	}
}

func TestMissingProcessFilesRequireExit(t *testing.T) {
	for _, name := range []string{"/fd", "/maps"} {
		t.Run(name[1:], func(t *testing.T) {
			root, base := procFixture(t)
			if err := os.Rename(base+name, base+name+".saved"); err != nil {
				t.Fatal(err)
			}
			if got, err := scan(root, 1, 1, unix.Stat); !errors.Is(err, unix.ENOENT) || got != nil {
				t.Fatalf("holders %v, error %v", got, err)
			}
		})
	}
}

func TestClosedDescriptorStillChecksMappings(t *testing.T) {
	root, base := procFixture(t)
	if err := os.WriteFile(base+"/maps", []byte("1000-2000 r--p 00000000 08:02 11 /file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, failure := range []error{unix.ENOENT, unix.ESRCH, unix.EMFILE, unix.ENOMEM} {
		got, err := scan(root, unix.Mkdev(8, 2), 11, func(string, *unix.Stat_t) error { return failure })
		if failure == unix.ENOENT || failure == unix.ESRCH {
			if err != nil || !slices.Equal(got, []int{42}) {
				t.Fatalf("closed descriptor %v: holders %v, error %v", failure, got, err)
			}
		} else if !errors.Is(err, failure) || got != nil {
			t.Fatalf("unreadable descriptor %v: holders %v, error %v", failure, got, err)
		}
	}
}

func TestProcessExitAndPIDReuse(t *testing.T) {
	for _, mode := range []string{"exit", "reuse", "unreadable-then-exit"} {
		t.Run(mode, func(t *testing.T) {
			root, base := procFixture(t)
			got, err := scan(root, 1, 1, func(string, *unix.Stat_t) error {
				if err := os.Rename(base, base+".old"); err != nil {
					t.Fatal(err)
				}
				if mode == "reuse" {
					if err := os.Mkdir(base, 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(base+"/maps", nil, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "unreadable-then-exit" {
					return unix.EIO
				}
				return unix.ESRCH
			})
			if got != nil || (mode == "exit") != (err == nil) {
				t.Fatalf("holders %v, error %v", got, err)
			}
			if mode == "unreadable-then-exit" && !errors.Is(err, unix.EIO) {
				t.Fatalf("lost scan error: %v", err)
			}
		})
	}
}

func TestIncompleteScanDropsEarlierResults(t *testing.T) {
	root, base := procFixture(t)
	if err := os.WriteFile(base+"/maps", []byte("1000-2000 r--p 00000000 08:02 11 /file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// The later process is present, but its descriptor directory is missing.
	if err := os.Mkdir(root+"/43", 0700); err != nil {
		t.Fatal(err)
	}
	got, err := scan(root, unix.Mkdev(8, 2), 11, unix.Stat)
	if !errors.Is(err, unix.ENOENT) || got != nil {
		t.Fatalf("partial result %v, error %v", got, err)
	}
}
