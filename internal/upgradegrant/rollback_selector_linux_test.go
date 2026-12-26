package upgradegrant

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRollbackSelector(t *testing.T) {
	for _, name := range []string{
		"absent", "round_trip", "exclusive", "invalid", "future", "expired", "stale", "partial", "oversize", "noncanonical",
		"unknown_field", "duplicate", "wrong_mode", "wrong_owner", "wrong_group", "hard_link", "symlink", "fifo",
		"parent_symlink", "parent_writable", "parent_changed", "parent_churn", "replaced", "change_time", "removed",
		"file_sync", "directory_sync", "replace_during_sync",
	} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			root := t.TempDir()
			dir := filepath.Join(root, "etc")
			must(os.Mkdir(dir, 0755))
			p := selectorPolicy{dir, uint32(os.Geteuid()), uint32(os.Getegid()), uint32(os.Getegid()), time.Now}
			path := filepath.Join(dir, rollbackSelectorName)
			now := time.Now().UTC().Truncate(time.Second)
			r := RollbackHeartbeatRegistration{
				Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Expires: now.Add(time.Hour), Sequence: 15,
				Generation: strings.Repeat("1", 64), SourceGeneration: strings.Repeat("2", 64),
				Binding:          ReplayBinding{FromReceiptSHA256: strings.Repeat("3", 64), PlanSHA256: strings.Repeat("4", 64), AuthorizationSHA256: strings.Repeat("5", 64)},
				IssuerHeadSHA256: strings.Repeat("6", 64), RollbackIntentSHA256: strings.Repeat("7", 64), Intent: now.Add(-time.Hour), RollbackIntent: now.Add(-time.Minute),
			}
			raw, err := selectorBytes(r, time.Now())
			must(err)
			refuse := func() {
				t.Helper()
				if s, err := p.read(); err == nil || s != nil {
					t.Fatal("unsafe selector looked usable or absent")
				}
			}
			write := func(file string, b []byte) { t.Helper(); must(os.WriteFile(file, b, 0600)); must(os.Chmod(file, 0440)) }
			replace := func() {
				t.Helper()
				write(path+".new", raw)
				must(os.Rename(path+".new", path))
			}
			switch name {
			case "absent":
				if s, err := p.read(); err != nil || s != nil {
					t.Fatal("absence", err)
				}
				var zero *RollbackSelector
				if zero.Intact() || zero.Registration().Valid() || new(RollbackSelector).Intact() {
					t.Fatal("empty selector usable")
				}
				return
			case "invalid", "future", "expired":
				switch name {
				case "invalid":
					r.Sequence = 0
				case "future":
					r.RollbackIntent = now.Add(time.Minute)
				case "expired":
					r.Expires = now.Add(-time.Second)
				}
				if s, e := p.publish(r, unix.Fsync); s != nil || e == nil {
					t.Fatal("invalid publication")
				}
				if _, e := os.Lstat(path); !os.IsNotExist(e) {
					t.Fatal("unexpected file", e)
				}
				return
			case "partial", "oversize", "noncanonical", "unknown_field", "duplicate":
				switch name {
				case "partial":
					raw = raw[:len(raw)/2]
				case "oversize":
					raw = append(raw, bytes.Repeat([]byte(" "), publicationLimit)...)
				case "noncanonical":
					raw = append(raw, '\n')
				case "unknown_field":
					raw = append([]byte(`{"extra":1,`), raw[1:]...)
				case "duplicate":
					raw = append([]byte(`{"Sequence":15,`), raw[1:]...)
				}
				write(path, raw)
				refuse()
				if s, e := p.publish(r, unix.Fsync); s != nil || e == nil {
					t.Fatal("replaced questionable file")
				}
				return
			case "symlink":
				must(os.Symlink(filepath.Join(root, "missing"), path))
				refuse()
				return
			case "fifo":
				must(unix.Mkfifo(path, 0440))
				refuse()
				return
			case "parent_symlink", "parent_writable":
				if name == "parent_symlink" {
					p.path = filepath.Join(root, "alias")
					must(os.Symlink(dir, p.path))
				} else {
					must(os.Chmod(dir, 0777))
				}
				refuse()
				if s, e := p.publish(r, unix.Fsync); s != nil || e == nil {
					t.Fatal("published under untrusted parent")
				}
				return
			}
			calls := 0
			syncFile := func(fd int) error {
				calls++
				var st unix.Stat_t
				must(unix.Fstat(fd, &st))
				if calls == 1 {
					if st.Mode != unix.S_IFREG|0440 || st.Gid != p.nodeGroup || st.Uid != p.owner || st.Size != int64(len(raw)) {
						t.Fatal("incomplete file at sync")
					}
					if name == "file_sync" {
						return errors.New("file sync")
					}
				} else if calls != 2 || st.Mode&unix.S_IFMT != unix.S_IFDIR {
					t.Fatal("sync order")
				}
				if calls == 2 {
					if name == "directory_sync" {
						return errors.New("directory sync")
					}
					if name == "replace_during_sync" {
						replace()
					}
				}
				return unix.Fsync(fd)
			}
			local := r
			local.Intent = r.Intent.In(time.FixedZone("operator", 7200))
			selector, err := p.publish(local, syncFile)
			switch name {
			case "file_sync", "directory_sync", "replace_during_sync":
				want := 2
				if name == "file_sync" {
					want = 1
				}
				if selector != nil || err == nil || calls != want {
					t.Fatal("unconfirmed publication", calls, err)
				}
				if _, e := os.Lstat(path); e != nil {
					t.Fatal("uncertain write removed")
				}
				if s, e := p.publish(r, unix.Fsync); s != nil || e == nil {
					t.Fatal("publication retried")
				}
				return
			}
			if err != nil || calls != 2 || selector == nil || selector.Registration() != r || !selector.Intact() {
				t.Fatal("publication", err, calls)
			}
			switch name {
			case "round_trip":
				b, e := os.ReadFile(path)
				must(e)
				if !bytes.Equal(b, raw) {
					t.Fatal("noncanonical selector")
				}
				return
			case "exclusive":
				other := r
				other.Sequence++
				if s, e := p.publish(other, unix.Fsync); s != nil || e == nil || !selector.Intact() {
					t.Fatal("overwritten selector")
				}
				return
			case "stale":
				changed := selector.file.changed
				p.clock = func() time.Time { return time.Unix(int64(changed.Sec), int64(changed.Nsec)).Add(180 * time.Second) }
				selector.policy = p
				refuse()
			case "wrong_mode":
				must(os.Chmod(path, 0640))
				refuse()
			case "wrong_owner":
				var st unix.Stat_t
				must(unix.Lstat(path, &st))
				st.Uid++
				if _, e := p.stamp(st, selector.directory); e == nil {
					t.Fatal("wrong owner")
				}
				return
			case "wrong_group":
				p.nodeGroup++
				selector.policy = p
				refuse()
			case "hard_link":
				must(os.Link(path, path+".link"))
				refuse()
			case "parent_changed":
				other := filepath.Join(root, "new")
				must(os.Mkdir(other, 0755))
				write(filepath.Join(other, rollbackSelectorName), raw)
				must(os.Rename(dir, dir+".old"))
				must(os.Rename(other, dir))
			case "parent_churn":
				write(filepath.Join(dir, "other"), raw)
				if !selector.Intact() {
					t.Fatal("unrelated directory activity broke hold")
				}
				return
			case "replaced":
				replace()
			case "change_time":
				// Allow coarse filesystem change timestamps to advance.
				time.Sleep(25 * time.Millisecond)
				must(os.Chmod(path, 0600))
				must(os.Chmod(path, 0440))
			case "removed":
				must(os.Remove(path))
			}
			if selector.Intact() {
				t.Fatal("lost selector still reported intact")
			}
		})
	}
}
