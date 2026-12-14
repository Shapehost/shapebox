package checkpointpublication

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

type importStageReader func([]byte, int64) (int, error)

func (f importStageReader) ReadAt(buf []byte, off int64) (int, error) {
	return f(buf, off)
}

type persistImportTest func(previous string, next, seal []byte) importScratch

func TestImportStage(t *testing.T) {
	exerciseImportStage(t, func(_ string, next, seal []byte) importScratch {
		return importScratch{Progress: next, ProgressSHA256: sumBytes(next), Seal: seal}
	})
}

func exerciseImportStage(t *testing.T, persist persistImportTest) {
	t.Helper()
	e, b, obs, dcm, local := importFixture(t)
	_, files := publicationFixture()
	sources := [4]io.ReaderAt{files.Root, files.Data, files.Memory, files.State}
	base := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Chmod(base, 0700))
	dir, err := os.Open(base)
	must(err)
	defer dir.Close()
	must(unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	var st unix.Stat_t
	must(unix.Fstat(int(dir.Fd()), &st))
	p := importProgress{Version: 1, Binding: b, Directory: importID(st)}
	for i, name := range [4]string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName} {
		path := filepath.Join(base, name)
		must(os.WriteFile(path, nil, 0600))
		must(unix.Lstat(path, &st))
		p.Files[i] = importID(st)
	}
	must(dir.Sync())
	raw, err := json.Marshal(p)
	must(err)
	scratch := importScratch{}
	save := func(previous string, next, seal []byte) {
		t.Helper()
		scratch = persist(previous, next, seal)
		scratch.Directory = dir
	}
	save("", raw, nil)
	lost := errors.New("lost acknowledgement")
	commits := 0
	commit := func(previous string, next []byte) error {
		if previous != scratch.ProgressSHA256 {
			t.Fatal("wrong prior pin")
		}
		var q importProgress
		must(json.Unmarshal(next, &q))
		if q.Completed != p.Completed+1 || q.Binding != p.Binding || q.Files != p.Files {
			t.Fatal("wrong progress")
		}
		commits++
		if commits == 1 {
			return lost
		}
		save(previous, next, nil)
		p = q
		if commits == 3 {
			return lost
		}
		return nil
	}
	run := func(ctx context.Context) error {
		return stageImport(ctx, e, b, dcm, local, obs, scratch, sources, commit)
	}
	ctx := t.Context()
	sources[0] = strings.NewReader("toor")
	if run(ctx) == nil || commits != 0 {
		t.Fatal("corrupt source accepted")
	}
	root := filepath.Join(base, checkpoint.RootFileName)
	if info, err := os.Stat(root); err != nil || info.Size() != 0 {
		t.Fatal("corrupt source wrote data", err)
	}
	// A source read can block. A destination replaced while it was
	// outstanding must remain untouched, even when it has the right size.
	saved := filepath.Join(t.TempDir(), "saved")
	sources[0] = importStageReader(func(buf []byte, off int64) (int, error) {
		must(os.Rename(root, saved))
		must(os.WriteFile(root, nil, 0600))
		return files.Root.ReadAt(buf, off)
	})
	if run(ctx) == nil || commits != 0 {
		t.Fatal("accepted replaced destination")
	}
	if info, err := os.Stat(root); err != nil || info.Size() != 0 {
		t.Fatal("modified replacement", err)
	}
	must(os.Rename(saved, root))
	interrupt, stop := context.WithCancel(ctx)
	sources[0] = importStageReader(func(buf []byte, off int64) (int, error) {
		stop()
		return files.Root.ReadAt(buf, off)
	})
	if run(interrupt) != context.Canceled || commits != 0 {
		t.Fatal("cancel during read advanced")
	}
	if info, err := os.Stat(root); err != nil || info.Size() != 0 {
		t.Fatal("wrote after cancellation", err)
	}
	sources[0] = files.Root
	if run(ctx) != lost || commits != 1 || p.Completed != 0 {
		t.Fatal("advanced after failed commit")
	}
	observations, seals := 0, 0
	fresh := obs
	var mutate func()
	seal := func() error {
		return sealImportScratch(ctx, e, b, dcm, local, obs, scratch, func(context.Context) (ImportObservation, time.Time, error) {
			observations++
			if mutate != nil {
				mutate()
			}
			return fresh, e.Local.CreatedAt.Add(time.Duration(observations) * time.Minute), nil
		}, func(previous string, progress, record []byte) error {
			seals++
			if previous != scratch.ProgressSHA256 || !validImportRecord(record, b) {
				t.Fatal("wrong seal")
			}
			save(previous, progress, record)
			return lost
		})
	}
	if seal() == nil || observations != 0 || seals != 0 {
		t.Fatal("sealed incomplete scratch")
	}
	sources[0] = nil
	if run(ctx) != lost || commits != 3 || p.Completed != 2 {
		t.Fatal("did not recover synced root or stop after uncertain data commit")
	}
	sources[1] = nil
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if run(cancelled) != context.Canceled || commits != 3 {
		t.Fatal("cancelled resume advanced")
	}
	must(run(ctx))
	count := commits
	must(run(ctx))
	s, err := replayImport(ctx, e, b, dcm, local, obs, scratch)
	must(err)
	if s.role != 4 || commits != count || p.Completed != count-1 {
		t.Fatal("wrong terminal progress")
	}

	fresh.HostBootID = e.Local.Compatibility.HostBootID
	if seal() == nil || observations != 1 || seals != 0 {
		t.Fatal("sealed after reboot")
	}
	fresh = obs
	checkDrift := func() {
		before, calls := seals, observations
		original, err := os.ReadFile(root)
		must(err)
		mutate = func() { must(os.WriteFile(root, []byte("toor"), 0600)) }
		if !errors.Is(seal(), ErrImportIdentity) || seals != before || observations != calls+1 {
			t.Fatal("accepted changed root during observation")
		}
		must(os.WriteFile(root, original, 0600))
		extra := filepath.Join(base, "extra")
		mutate = func() { must(os.WriteFile(extra, nil, 0600)) }
		if !errors.Is(seal(), ErrImportIdentity) || seals != before || observations != calls+2 {
			t.Fatal("accepted changed directory during observation")
		}
		must(os.Remove(extra))
		// Progress and seal slices can be shared with the observer. A
		// changed journal must never be copied into a new committed pin.
		saved := append([]byte(nil), scratch.Progress...)
		mutate = func() {
			var changed importProgress
			must(json.Unmarshal(saved, &changed))
			changed.Completed--
			raw, err := json.Marshal(changed)
			must(err)
			if len(raw) != len(saved) {
				t.Fatal("fixture changed length")
			}
			copy(scratch.Progress, raw)
		}
		if !errors.Is(seal(), ErrImportIdentity) || seals != before || observations != calls+3 {
			t.Fatal("accepted changed journal during observation")
		}
		copy(scratch.Progress, saved)
		if scratch.Seal != nil {
			mutate = func() { scratch.Seal[0] ^= 1 }
			if !errors.Is(seal(), ErrImportIdentity) || seals != before || observations != calls+4 {
				t.Fatal("accepted changed seal during observation")
			}
			scratch.Seal[0] ^= 1
		}
		mutate = nil
	}
	checkDrift()
	if seal() != lost || seals != 1 {
		t.Fatal("lost commit not reported")
	}
	must(seal())
	if seals != 1 || observations != 6 {
		t.Fatal("replaced seal on retry")
	}
	checkDrift()
	must(os.WriteFile(root, []byte("toor"), 0600))
	if seal() == nil || observations != 10 || seals != 1 {
		t.Fatal("accepted altered sealed content")
	}
}
