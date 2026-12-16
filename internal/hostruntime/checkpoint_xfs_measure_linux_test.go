//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// Opt-in only, on a private XFS volume in a disposable offline VM.
// These are synthetic bytes, not bootable filesystems. The source pair,
// dense controls and fully diverged clones total 192 MiB plus small files.
// Never add st_blocks across reflinks to estimate physical consumption.
func measureXFSRestore(t *testing.T) {
	const disk = 32 << 20
	const step = 4 << 20
	started := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	defer cancel()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	parent := os.Getenv("SHAPEBOX_CHECKPOINT_TEST_PARENT")
	if os.Geteuid() != 0 || parent == "" {
		t.Fatal("requires root and a private SHAPEBOX_CHECKPOINT_TEST_PARENT")
	}
	check(trusted(parent, true))
	st, err := os.Lstat(parent)
	check(err)
	if st.Mode() != os.ModeDir|0700 {
		t.Fatal("private 0700 XFS parent required")
	}
	var initial unix.Statfs_t
	check(unix.Statfs(parent, &initial))
	if initial.Type != unix.XFS_SUPER_MAGIC || initial.Bsize <= 0 {
		t.Fatal("XFS required")
	}
	var baseline, low int64
	sample := func(label string) xfsSpaceSample {
		t.Helper()
		check(ctx.Err())
		var fs unix.Statfs_t
		check(unix.Statfs(parent, &fs))
		elapsed := time.Since(started)
		if fs.Fsid != initial.Fsid || fs.Type != initial.Type || fs.Bsize != initial.Bsize || fs.Bavail > fs.Bfree ||
			fs.Bfree > math.MaxInt64/uint64(fs.Bsize) {
			t.Fatal("inconsistent XFS counters")
		}
		available := int64(fs.Bavail) * int64(fs.Bsize)
		if label == "baseline" {
			baseline, low = available, available
		}
		low = min(low, available)
		t.Logf("XFS_SAMPLE phase=%s elapsed_us=%d available_bytes=%d free_bytes=%d free_inodes=%d delta_used_bytes=%d",
			label, elapsed.Microseconds(), available, int64(fs.Bfree)*int64(fs.Bsize), fs.Ffree, baseline-available)
		if available < 256<<20 || fs.Ffree < 128 {
			t.Fatal("insufficient remaining XFS headroom")
		}
		return xfsSpaceSample{elapsed: elapsed, available: available}
	}
	if sample("baseline").available < 512<<20 {
		t.Fatal("requires at least 512 MiB available")
	}
	work, err := os.MkdirTemp(parent, ".restore-measure-")
	check(err)
	removed := false
	defer func() {
		if !removed {
			if err := os.RemoveAll(work); err != nil {
				t.Error(err)
			}
		}
	}()
	p := Profile{Workspace: work, UID: 61011, GID: 61012}
	_, m, r := checkpointCommandFixture()
	id := r.Identity.OperationID
	jail := filepath.Join(work, "persistent-disks", id, "jails", "firecracker", id, "root")
	names := []string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName}
	dest := []string{"root.ext4", "data.ext4", "checkpoint-memory.bin", "checkpoint-state.bin"}
	artifacts := []*checkpoint.Artifact{&m.Artifacts.Root, &m.Artifacts.Data, &m.Artifacts.Memory, &m.Artifacts.State}
	var files [4]*os.File
	defer func() {
		for _, f := range files {
			if f != nil {
				f.Close()
			}
		}
	}()
	var seed, want [4][]byte
	var full [2]string
	// Explicit userspace writes force a dense control without copy_file_range
	// or an implicit filesystem copy optimization. Close before sampling.
	write := func(path string, data []byte, off int64, create bool) {
		t.Helper()
		check(ctx.Err())
		flags := os.O_WRONLY
		if create {
			flags |= os.O_CREATE | os.O_EXCL
		}
		f, err := os.OpenFile(path, flags, 0600)
		check(err)
		defer func() { check(f.Close()) }()
		_, err = f.WriteAt(data, off)
		check(err)
		check(f.Sync())
	}
	for i, name := range names {
		size := 8192
		if i < 2 {
			size = disk
		}
		seed[i] = bytes.Repeat([]byte{byte('A' + i)}, size)
		want[i] = bytes.Clone(seed[i])
		*artifacts[i] = checkpoint.Artifact{Bytes: int64(size), SHA256: fmt.Sprintf("%x", sha256.Sum256(seed[i]))}
		path := filepath.Join(work, name)
		write(path, seed[i], 0, true)
		files[i], err = os.Open(path)
		check(err)
	}
	check(syncDir(work))
	before := sample("before_clone").available
	begin := time.Now()
	// Empty CgroupRoot refuses in verifyDelegatedCgroups. A second explicit
	// refusal before spawn is a backstop, never a substitute for that stage.
	backend, err := copyCheckpointPayloadAndBoot(ctx, p, id, r.SHA256(), m, files, func(context.Context) error { return ErrRecoveryRequired })
	cloneTime := time.Since(begin)
	if stage, _, _ := CheckpointResumeDiagnostic(err); backend != nil || stage != "runtime_cgroup" {
		t.Fatalf("expected runtime_cgroup after payload copy, got %s: %v", stage, err)
	}
	after := sample("after_clone").available
	scratch := make([]byte, disk)
	verify := func(path string, expected []byte, dense bool) {
		t.Helper()
		check(ctx.Err())
		f, err := os.Open(path)
		check(err)
		defer func() { check(f.Close()) }()
		info, err := f.Stat()
		check(err)
		if !info.Mode().IsRegular() || info.Size() != int64(len(expected)) {
			t.Fatal("unexpected file type or size")
		}
		if dense {
			var s unix.Stat_t
			check(unix.Fstat(int(f.Fd()), &s))
			if s.Blocks*512 < s.Size {
				t.Fatal("sparse full copy")
			}
		}
		got := scratch[:len(expected)]
		_, err = io.ReadFull(f, got)
		check(err)
		if !bytes.Equal(got, expected) {
			t.Fatalf("generation mismatch in %s", filepath.Base(path))
		}
	}
	begin = time.Now()
	for i := range full {
		full[i] = filepath.Join(work, "full-"+dest[i])
		_, err = files[i].ReadAt(scratch, 0)
		check(err)
		write(full[i], scratch, 0, true)
	}
	check(syncDir(work))
	fullTime := time.Since(begin)
	copied := sample("after_full_copy").available
	t.Logf("XFS_COPY guarded_restore_us=%d clone_delta_bytes=%d dense_control_us=%d dense_delta_bytes=%d", cloneTime.Microseconds(), before-after, fullTime.Microseconds(), after-copied)
	verifyPair := func() {
		t.Helper()
		for i, name := range dest {
			verify(files[i].Name(), seed[i], false)
			verify(filepath.Join(jail, name), want[i], false)
			if i < 2 {
				verify(full[i], seed[i], true)
			}
		}
	}
	verifyPair()
	previous := copied
	for generation := 1; generation <= disk/step; generation++ {
		for i := range full {
			off := (generation - 1) * step
			block := want[i][off : off+step]
			// Each block identifies both the disk and the paired round.
			copy(block, bytes.Repeat([]byte{byte(16*generation + i)}, step))
			path := filepath.Join(jail, dest[i])
			duration, current := xfsTimedWrite(
				func() { write(path, block, int64(off), false) },
				func() xfsSpaceSample { return sample(fmt.Sprintf("write_%d_disk_%d", generation, i)) },
			)
			t.Logf("XFS_WRITE generation=%d disk=%d offset_bytes=%d length_bytes=%d synced_write_us=%d mount_delta_bytes=%d",
				generation, i, off, len(block), duration.Microseconds(), previous-current.available)
			previous = current.available
			verifyPair()
		}
		t.Logf("XFS_PAIR generation=%d bytes_written_per_disk=%d root_sha256=%x data_sha256=%x",
			generation, generation*step, sha256.Sum256(want[0]), sha256.Sum256(want[1]))
	}
	for i, f := range files {
		check(f.Close())
		files[i] = nil
	}
	pre := sample("before_cleanup").available
	cleanup := time.Now()
	check(os.RemoveAll(work))
	removed = true
	deleted := time.Now()
	if _, err := os.Lstat(work); !os.IsNotExist(err) {
		t.Fatal("fixture still present")
	}
	check(syncDir(parent))
	// A flat trace below baseline is not recovery. Require at least two
	// seconds of consecutive observations back at or above the baseline.
	var observations []xfsSpaceSample
	cleanupEnd := deleted.Sub(started)
	status := "inconclusive"
	var remaining int64
	for i := 0; ; i++ {
		current := sample(fmt.Sprintf("post_cleanup_%d", i))
		observations = append(observations, current)
		remaining = baseline - current.available
		if first, ok := xfsReclaimWindow(observations, baseline, pre, cleanupEnd); ok {
			status = "observed"
			t.Logf("XFS_RECLAIM first_return_us=%d confirmed_us=%d", first.Microseconds(), (current.elapsed - cleanupEnd).Microseconds())
			break
		}
		if time.Since(deleted) >= 15*time.Second || time.Since(started) >= 48*time.Second {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Logf("XFS_SETTLEMENT cleanup_end_us=%d sampled_us=%d samples=%d", cleanupEnd.Microseconds(), (observations[len(observations)-1].elapsed - cleanupEnd).Microseconds(), len(observations))
	t.Logf("XFS_RESULT pairs=%d cleanup_us=%d min_available_bytes=%d peak_sampled_growth_bytes=%d final_delta_bytes=%d reclaim=%s elapsed_ms=%d",
		disk/step, deleted.Sub(cleanup).Microseconds(), low, baseline-low, remaining, status, time.Since(started).Milliseconds())
}
