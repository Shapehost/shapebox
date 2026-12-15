package main

import (
	"bytes"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
)

const sampleUUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

var storageArgs = []string{"--storage-only", pin}

func storageFixture(t *testing.T) probes {
	p := synthetic(t)
	p.markers = nil // The storage pass cannot consult or copy a marker scan.
	names := []string{"/", "var", "lib", "shapebox", "reports", "runs"}
	parents := []int{0, 1, 2, 3, 4, 4}
	next := 0
	opened := map[int]bool{}
	t.Cleanup(func() {
		if len(opened) != 0 {
			t.Errorf("leaked descriptors %v", opened)
		}
	})
	p.storage = storageProbe{
		open: func(parent int, name string) (directory, error) {
			if next >= len(names) || names[next] != name || parents[next] != parent || parent != 0 && !opened[parent] {
				t.Fatalf("unexpected open %d %q", parent, name)
			}
			next++
			opened[next] = true
			d := directory{fd: next, mode: 0755, mount: 1, device: 1, inode: uint64(next)}
			if next >= 4 {
				d.mode = 0700
				d.mount = 74
				d.device = 2049
				d.inode += 124
			}
			return d, nil
		},
		close: func(fd int) error {
			if !opened[fd] {
				t.Fatalf("invalid close %d", fd)
			}
			delete(opened, fd)
			return nil
		},
		capacity: func(fd int) (string, uint64, int64, error) {
			if next != 6 || fd != 4 || !opened[fd] {
				t.Fatal("capacity on wrong directory")
			}
			return sampleUUID, 1 << 24, 4096, nil
		},
	}
	return p
}

func TestStorageDirectoryRefusals(t *testing.T) {
	for _, name := range []string{"/", "var", "lib", "shapebox", "reports", "runs"} {
		changes := []func(*directory){func(d *directory) { d.uid++ }, func(d *directory) { d.gid++ }, func(d *directory) { d.mode |= 0020 }}
		if name == "shapebox" || name == "reports" || name == "runs" {
			changes = append(changes, func(d *directory) { d.mode = 0755 }, func(d *directory) { d.mode = 02700 }, func(d *directory) { d.mount++ }, func(d *directory) { d.device++ })
		}
		if name == "shapebox" {
			changes = append(changes, func(d *directory) { d.inode++ })
		}
		for _, change := range append(changes, nil) {
			p := storageFixture(t)
			open := p.storage.open
			p.storage.open = func(parent int, n string) (directory, error) {
				if n == name && change == nil {
					return directory{}, syscall.ELOOP
				}
				d, err := open(parent, n)
				if n == name {
					change(&d)
				}
				return d, err
			}
			refused(t, storageArgs, 0, p)
		}
	}
}

func TestStorageStatsRefusals(t *testing.T) {
	for _, c := range []struct {
		uuid   string
		blocks uint64
		size   int64
		err    error
	}{
		{"other", 1, 4096, nil}, {sampleUUID, 1, 0, nil}, {sampleUUID, ^uint64(0), 4096, nil}, {sampleUUID, 1, 4096, syscall.EIO},
	} {
		p := storageFixture(t)
		p.storage.capacity = func(int) (string, uint64, int64, error) { return c.uuid, c.blocks, c.size, c.err }
		refused(t, storageArgs, 0, p)
	}
}

func TestStorageProtocol(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	const script = `
import sys,json
from pathlib import Path
sys.path.insert(0,str(Path.cwd().parent))
from test_release_n_reinstall_preflight import DefaultMountTests
case=DefaultMountTests()
case.setUp()
try:
    obs=case.observation()
    obs['storage']=json.load(sys.stdin)
    free=int(sys.argv[1])
    if obs['storage']['free_bytes']!=free:
        raise AssertionError('free bytes')
    result=case.review(obs)
    if result['applicable'] or result['blockers']!=(['storage'] if free < (64<<30) else []):
        raise AssertionError(result)
finally:
    case.doCleanups()
`
	for _, rc := range []int{0, 1} {
		p := storageFixture(t)
		capacity := p.storage.capacity
		p.storage.capacity = func(fd int) (string, uint64, int64, error) {
			uuid, blocks, size, err := capacity(fd)
			return uuid, blocks - uint64(rc), size, err
		}
		var out bytes.Buffer
		if got := collect(storageArgs, 0, &out, p); got != rc {
			t.Fatalf("exit %d want %d", got, rc)
		}
		cmd := exec.Command(python, "-IB", "-c", script, strconv.FormatInt((64<<30)-int64(rc)*4096, 10))
		cmd.Stdin = &out
		if log, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("storage review: %v\n%s", err, log)
		}
	}
}
