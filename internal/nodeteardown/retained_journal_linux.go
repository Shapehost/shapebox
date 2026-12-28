package nodeteardown

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// Compare stamps in deterministic traversal order across the independent
// archive inspection. Equal bytes alone cannot detect file replacement.
type retainedJournalStamp struct {
	inode, mount uint64
	changed      unix.Timespec
}

// Private, read-only comparison. The caller retains the installation and
// DATA locks and an independent complete history. No archived object or
// reusable installation path is opened by the journal walk.
func inspectRetainedJournals(ctx context.Context, data int, host Host, pins []retainedPin, o retainedObservation) []retainedJournalStamp {
	return inspectRetainedAfterRead(ctx, data, host, pins, o, nil)
}

// initial contains the journal root followed by each directory, plan and
// receipt in witness order. Compare those stamps at their own positions,
// before descending into each variable-length step directory.
func inspectRetainedAfterRead(ctx context.Context, data int, host Host, pins []retainedPin, o retainedObservation, initial []retainedJournalStamp) []retainedJournalStamp {
	if initial != nil && len(initial) != 1+3*len(pins) {
		return nil
	}
	if ctx == nil || ctx.Err() != nil || data < 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !retainedChainMatches(host, pins, o) || ctx.Err() != nil {
		return nil
	}
	var st unix.Stat_t
	mount, err := mountIDAt(data, "")
	if err != nil || mount == 0 || strconv.FormatUint(mount, 10) != host.MountID ||
		unix.Fstat(data, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 || uint64(st.Dev) != host.DataDevice || st.Ino != host.DataInode {
		return nil
	}
	w := retainedJournalWalk{ctx: ctx, mount: mount, device: host.DataDevice, seen: map[uint64]bool{st.Ino: true}, left: 128 << 20}
	w.reserveArchives(o)
	names := make([]string, len(pins))
	for i, pin := range pins {
		names[i] = pin.PlanSHA256
	}
	w.stamps = append(w.stamps, retainedJournalStamp{st.Ino, mount, st.Ctim})
	if !w.dir(data, JournalDirName, names, func(root int) bool {
		if initial != nil && initial[0] != w.stamps[1] {
			return false
		}
		for i, j := range o.Journals {
			start := len(w.stamps)
			if !w.dir(root, j.Name, []string{"plan.json", "receipt.json", "steps"}, func(fd int) bool {
				if !w.record(fd, "plan.json", j.Plan) || !w.record(fd, "receipt.json", j.Receipt) {
					return false
				}
				if initial != nil && !slices.Equal(initial[1+3*i:4+3*i], w.stamps[start:]) {
					return false
				}
				p, err := Decode(j.Plan)
				if err != nil || len(p.Actions) > 4096 {
					return false
				}
				r, err := DecodeReceipt(j.Receipt)
				if err != nil || len(r.Steps) != len(p.Actions) {
					return false
				}
				return w.steps(fd, j.Name, p, r)
			}) {
				return false
			}
		}
		return true
	}) {
		return nil
	}
	var final unix.Stat_t
	if unix.Fstat(data, &final) != nil || final.Ctim != st.Ctim || final.Dev != st.Dev || final.Ino != st.Ino || !w.live() {
		return nil
	}
	return w.stamps
}

type retainedJournalWalk struct {
	ctx           context.Context
	mount, device uint64
	stamps        []retainedJournalStamp
	seen          map[uint64]bool
	left          int
}

func (w *retainedJournalWalk) reserveArchives(o retainedObservation) {
	// A displaced archive must never double as a journal file, even when
	// renamed into an otherwise correct slot before the archive walk.
	for _, a := range o.Anchors {
		if a.Device == w.device {
			w.seen[a.Inode] = true
		}
	}
	for _, target := range o.Targets {
		if target.Device == w.device {
			w.seen[target.Inode] = true
		}
	}
}

func (w *retainedJournalWalk) live() bool {
	until, ok := w.ctx.Deadline()
	return ok && time.Now().Before(until) && w.ctx.Err() == nil
}

// Check the pinned inode and its name across every nested operation.
// Directory ctime also captures a transient rename of a child.
func (w *retainedJournalWalk) check(parent int, name string, mode uint32, read func(int, unix.Stat_t) bool) bool {
	if !w.live() {
		return false
	}
	var before, opened, after unix.Stat_t
	if unix.Fstatat(parent, name, &before, unix.AT_SYMLINK_NOFOLLOW) != nil || before.Mode != mode || before.Uid != 0 || before.Gid != 0 || uint64(before.Dev) != w.device || w.seen[before.Ino] {
		return false
	}
	if mode&unix.S_IFMT == unix.S_IFREG && (before.Nlink != 1 || before.Size <= 0 || before.Size > MaxPlanBytes) {
		return false
	}
	w.seen[before.Ino] = true
	w.stamps = append(w.stamps, retainedJournalStamp{before.Ino, w.mount, before.Ctim})
	flags := unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC | unix.O_NOFOLLOW
	if mode&unix.S_IFMT == unix.S_IFDIR {
		flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Openat2(parent, name, &unix.OpenHow{Flags: uint64(flags), Resolve: unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_BENEATH})
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	mount, err := mountIDAt(fd, "")
	if err != nil || mount != w.mount || unix.Fstat(fd, &opened) != nil || opened.Dev != before.Dev || opened.Ino != before.Ino || opened.Ctim != before.Ctim || !read(fd, opened) {
		return false
	}
	m, err := mountIDAt(parent, name)
	return err == nil && m == w.mount && unix.Fstatat(parent, name, &after, unix.AT_SYMLINK_NOFOLLOW) == nil && after.Dev == before.Dev && after.Ino == before.Ino && after.Ctim == before.Ctim && w.live()
}

func (w *retainedJournalWalk) dir(parent int, name string, want []string, visit func(int) bool) bool {
	slices.Sort(want)
	return w.check(parent, name, unix.S_IFDIR|0700, func(fd int, _ unix.Stat_t) bool {
		got, err := dirNames(fd, len(want))
		return err == nil && slices.Equal(got, want) && visit(fd)
	})
}

func (w *retainedJournalWalk) record(parent int, name string, want []byte) bool {
	if len(want) == 0 || len(want) > w.left {
		return false
	}
	w.left -= len(want)
	return w.check(parent, name, unix.S_IFREG|0600, func(fd int, st unix.Stat_t) bool {
		if st.Nlink != 1 || st.Size != int64(len(want)) {
			return false
		}
		buf := make([]byte, len(want)+1)
		n, err := unix.Pread(fd, buf, 0)
		return err == nil && n == len(want) && bytes.Equal(buf[:n], want)
	})
}

func (w *retainedJournalWalk) steps(parent int, digest string, p Plan, r Receipt) bool {
	names := make([]string, 0, 2*len(p.Actions))
	for _, a := range p.Actions {
		names = append(names, stepName(a, "intent"), stepName(a, "result"))
	}
	return w.dir(parent, "steps", names, func(fd int) bool {
		archive := 0
		for i, a := range p.Actions {
			step := stepRecord{Version: 1, PlanSHA256: digest, Step: a.Step, Kind: a.Kind, Object: a.Object, Phase: "intent", Identity: a.Identity}
			for _, phase := range []string{"intent", "result"} {
				if phase == "result" {
					step.Phase = phase
					step.Outcome = r.Steps[i].Outcome
					if a.Kind == ActionArchive {
						if archive >= len(r.Archived) {
							return false
						}
						step.ArchivedTo = r.Archived[archive].To
						archive++
					}
				}
				b, err := json.Marshal(step)
				if err != nil || len(b) >= maxStepRecord || !w.record(fd, stepName(a, phase), append(b, '\n')) {
					return false
				}
			}
		}
		return archive == len(r.Archived)
	})
}
