package checkpointpublication

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"golang.org/x/sys/unix"
)

func TestImportReplay(t *testing.T) {
	if boundary := os.Getenv(importCrashEnv); boundary != "" {
		runImportCrashWriter(t, boundary)
		return
	}
	e, b, obs, dcm, local := importFixture(t)
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	base := t.TempDir()
	path := filepath.Join(base, "scratch")
	must(os.Mkdir(path, 0700))
	dir, err := os.Open(path)
	must(err)
	defer dir.Close()
	must(unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	identity := func(path string) importFileID {
		t.Helper()
		var st unix.Stat_t
		must(unix.Lstat(path, &st))
		return importID(st)
	}
	names := [4]string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName}
	p := importProgress{Version: 1, Binding: b, Directory: identity(path)}
	for i, name := range names {
		name = filepath.Join(path, name)
		must(os.WriteFile(name, nil, 0600))
		p.Files[i] = identity(name)
	}
	must(dir.Sync())
	// Synchronous test writer for the steps between process deaths.
	write := func(name string, off int64, data []byte) {
		t.Helper()
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE, 0600)
		must(err)
		n, err := f.WriteAt(data, off)
		must(err)
		if n != len(data) {
			t.Fatal(n)
		}
		must(f.Sync())
		must(f.Close())
	}
	scratch := importScratch{Directory: dir}
	journal := func() {
		t.Helper()
		raw, err := json.Marshal(p)
		must(err)
		scratch.ProgressSHA256 = sumBytes(raw)
		name := filepath.Join(base, "progress")
		write(name+".next", 0, raw)
		must(os.Rename(name+".next", name))
		parent, err := os.Open(base)
		must(err)
		must(parent.Sync())
		must(parent.Close())
		scratch.Progress, err = os.ReadFile(name)
		must(err)
	}
	journal()
	resume := func() *importStream {
		t.Helper()
		s, err := replayImport(ctx, e, b, dcm, local, obs, scratch)
		must(err)
		return s
	}
	refuse := func(scratch importScratch) {
		t.Helper()
		if s, err := replayImport(ctx, e, b, dcm, local, obs, scratch); err == nil || s != nil {
			t.Fatal("unexpected replay", err)
		}
	}
	s := resume()
	wrongBoot := obs
	wrongBoot.HostBootID = e.Local.Compatibility.HostBootID
	if got, err := replayImport(ctx, e, b, dcm, local, wrongBoot, scratch); err == nil || got != nil {
		t.Fatal("replayed on another boot")
	}
	if s.role != 0 || s.index != 0 {
		t.Fatal("empty journal advanced")
	}
	for _, raw := range [][]byte{nil, append(bytes.Clone(scratch.Progress), ' '), append([]byte(`{"version":1,`), scratch.Progress[1:]...), append([]byte(`{"extra":1,`), scratch.Progress[1:]...), bytes.Repeat([]byte{'a'}, maxImportRecordBytes+1)} {
		x := scratch
		x.Progress = raw
		x.ProgressSHA256 = sumBytes(raw)
		refuse(x)
	}
	for _, change := range []func(*importProgress){
		func(p *importProgress) { p.Binding.AttemptID = strings.Repeat("9", 32) },
		func(p *importProgress) { p.Directory.Inode++ },
		func(p *importProgress) { p.Files[2] = p.Files[1] },
		func(p *importProgress) { p.Completed = -1 },
		func(p *importProgress) { p.Completed = math.MaxInt },
	} {
		q, x := p, scratch
		change(&q)
		x.Progress, err = json.Marshal(q)
		must(err)
		x.ProgressSHA256 = sumBytes(x.Progress)
		refuse(x)
	}
	stale := scratch
	stale.ProgressSHA256 = classFixtureHash("other")
	refuse(stale)
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := replayImport(cancelCtx, e, b, dcm, local, obs, scratch); err != context.Canceled || got != nil {
		t.Fatal(err)
	}
	root := filepath.Join(path, names[0])
	data := filepath.Join(path, names[1])
	write(data, 0, []byte("data"))
	refuse(scratch)
	must(os.Truncate(data, 0))
	crashImportWriter(t, root, []byte("roo"), "partial-root")
	refuse(scratch)
	if got, err := os.ReadFile(root); err != nil || string(got) != "roo" {
		t.Fatal("replay changed torn write")
	}
	crashImportWriter(t, root, []byte("root"), "root-ahead")
	s = resume()
	must(s.write(b, 0, s.disks[0].Extents[0], []byte("root")))
	if s.role != 1 {
		t.Fatal("lost progress update")
	}
	write(data, 0, []byte("data"))
	refuse(scratch)
	p.Completed = 2
	journal()
	must(os.Truncate(root, 3))
	refuse(scratch)
	write(root, 0, []byte("toor"))
	refuse(scratch)
	write(root, 0, []byte("root"))
	must(os.Rename(root, root+".old"))
	write(root, 0, []byte("root"))
	must(os.Rename(root+".old", filepath.Join(base, "saved")))
	refuse(scratch)
	must(os.Rename(filepath.Join(base, "saved"), root))
	alias := filepath.Join(base, "alias")
	must(os.Link(root, alias))
	refuse(scratch)
	must(os.Remove(alias))
	must(os.Rename(root, alias))
	must(os.Symlink(alias, root))
	refuse(scratch)
	must(os.Rename(alias, root))
	must(os.Chmod(root, 0400))
	refuse(scratch)
	must(os.Chmod(root, 0600))
	extra := filepath.Join(path, "extra")
	must(os.WriteFile(extra, nil, 0600))
	refuse(scratch)
	must(os.Remove(extra))
	s = resume()
	mem := filepath.Join(path, names[2])
	buf := make([]byte, snapshotexport.ChunkBytes)
	for i, x := range s.disks[2].Extents {
		chunk := buf[:x.Length]
		_, err := (syntheticRAM{}).ReadAt(chunk, x.Offset)
		must(err)
		write(mem, x.Offset, chunk)
		if i == 1 {
			// Recover mid-artifact and continue the full-role digest from disk.
			p.Completed += 2
			journal()
			s = resume()
			if s.role != 2 || s.index != 2 {
				t.Fatal("wrong replay position")
			}
		} else if i >= 2 {
			must(s.write(b, i, x, chunk))
			p.Completed++
		}
	}
	journal()
	state := []byte("state")
	write(filepath.Join(path, names[3]), 0, state)
	s = resume()
	must(s.write(b, 0, s.disks[3].Extents[0], state))
	at := e.Local.CreatedAt.Add(time.Minute)
	record, err := s.seal(b, obs, at)
	must(err)
	sealName := filepath.Join(base, "seal")
	oldProgress := scratch.Progress
	for _, stage := range []struct {
		name string
		body []byte
	}{
		{"partial-seal", record[:len(record)/2]},
		{"seal-ahead", record},
	} {
		crashImportWriter(t, sealName, stage.body, stage.name)
		scratch.Seal, err = os.ReadFile(sealName)
		must(err)
		refuse(scratch)
	}
	p.SealSHA256 = sumBytes(record)
	incomplete := scratch
	incomplete.Progress, err = json.Marshal(p)
	must(err)
	incomplete.ProgressSHA256 = sumBytes(incomplete.Progress)
	refuse(incomplete) // Seal cannot skip the final acknowledged chunk.
	p.Completed++
	finalProgress, err := json.Marshal(p)
	must(err)
	scratch.ProgressSHA256 = sumBytes(finalProgress)
	crashImportWriter(t, filepath.Join(base, "progress.next"), finalProgress, "journal")
	scratch.Progress, err = os.ReadFile(filepath.Join(base, "progress"))
	must(err)
	stale = scratch
	stale.Progress = oldProgress
	stale.Seal = nil
	refuse(stale) // An older consistent prefix cannot match the final pin.
	missing := scratch
	missing.Seal = nil
	refuse(missing)
	stable := resume()
	again, err := stable.seal(b, obs, at.Add(time.Minute))
	must(err)
	if !bytes.Equal(again, record) || stable.write(b, 0, s.disks[0].Extents[0], []byte("root")) == nil {
		t.Fatal("seal replay changed result or accepted write")
	}
	// A valid final journal and seal never excuse corruption of a staged role.
	write(mem, 0, []byte{0})
	refuse(scratch)
	write(mem, 0, []byte{1})
	scratch.Seal = append(bytes.Clone(record), ' ')
	refuse(scratch)
	p.SealSHA256 = sumBytes(scratch.Seal)
	journal()
	refuse(scratch)
}
