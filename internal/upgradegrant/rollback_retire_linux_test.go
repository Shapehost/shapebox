package upgradegrant

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRollbackSelectorRetire(t *testing.T) {
	for _, name := range []string{
		"swap_intent", "helper_started", "nil", "zero", "wrong_installer", "failed", "binding",
		"journal", "source", "generation", "intent_time", "rollback_time", "future", "expired",
		"missing", "replacement", "hard_link", "symlink", "parent", "sync_failure", "recreated", "moved",
	} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			dir := filepath.Join(t.TempDir(), "etc")
			must(os.Mkdir(dir, 0755))
			path := filepath.Join(dir, rollbackSelectorName)
			p := selectorPolicy{dir, uint32(os.Geteuid()), uint32(os.Getegid()), uint32(os.Getegid()), time.Now}
			n := 7
			if name == "helper_started" {
				n = 9
			}
			base := fullReceipt()
			e := *base.Completion
			now := time.Now().UTC().Truncate(time.Second)
			e.StageTimes = e.StageTimes[:n]
			for i := range e.StageTimes {
				e.StageTimes[i] = now.Add(time.Duration(i-n) * time.Second)
			}
			receipt := RollbackReceipt{
				UnverifiedReceipt: UnverifiedReceipt{
					Binding: base.Binding, Stages: append(base.Stages[:n-1], "rollback_intent"),
					LastStageSHA256: base.LastStageSHA256, Outcome: "rolled_back", Evidence: e,
				},
				RestoredCgroupInode: 42, VerifiedAt: now,
			}
			r := RollbackHeartbeatRegistration{
				Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Expires: now.Add(time.Hour), Sequence: 15,
				Generation: e.ToGenerationSHA256, SourceGeneration: e.FromGenerationSHA256, Binding: base.Binding,
				IssuerHeadSHA256: strings.Repeat("b", 64), RollbackIntentSHA256: base.LastStageSHA256,
				Intent: e.StageTimes[0], RollbackIntent: e.StageTimes[n-1],
			}
			s, err := p.publish(r, unix.Fsync)
			must(err)
			raw, err := os.ReadFile(path)
			must(err)
			other := strings.Repeat("c", 64)
			switch name {
			case "swap_intent", "helper_started":
				must(s.Retire(receipt))
				if got, err := p.read(); err != nil || got != nil || s.Intact() || s.Retire(receipt) == nil {
					t.Fatal("retirement did not establish single-use absence", err)
				}
				return
			case "nil":
				s = nil
			case "zero":
				s = new(RollbackSelector)
			case "wrong_installer":
				s.policy.owner++
			case "failed":
				receipt.Outcome = "rollback_failed"
			case "binding":
				receipt.Binding.PlanSHA256 = other
			case "journal":
				receipt.LastStageSHA256 = other
			case "source":
				receipt.Evidence.FromGenerationSHA256 = other
			case "generation":
				receipt.Evidence.ToGenerationSHA256 = other
			case "intent_time":
				receipt.Evidence.StageTimes[0] = r.Intent.Add(-time.Nanosecond)
			case "rollback_time":
				receipt.Evidence.StageTimes[n-1] = r.RollbackIntent.Add(time.Nanosecond)
			case "future":
				receipt.VerifiedAt = now.Add(time.Minute)
			case "expired":
				s.policy.clock = func() time.Time { return now.Add(181 * time.Second) }
			case "missing":
				must(os.Remove(path))
			case "replacement":
				must(os.WriteFile(path+".new", raw, 0440))
				must(os.Rename(path+".new", path))
			case "hard_link":
				must(os.Link(path, path+".link"))
			case "symlink":
				must(os.Rename(path, path+".old"))
				must(os.Symlink(path+".old", path))
			case "parent":
				must(os.Rename(dir, dir+".old"))
				must(os.Mkdir(dir, 0755))
				must(os.WriteFile(path, raw, 0440))
			}
			before, err := os.Lstat(path)
			if name != "missing" {
				must(err)
			}
			calls := 0
			err = s.retire(receipt, func(fd int) error {
				calls++
				if d, err := p.directory(fd); err != nil || d != s.directory {
					t.Fatal("sync on wrong directory")
				}
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("sync before unlink")
				}
				switch name {
				case "sync_failure":
					return unix.EIO
				case "recreated":
					must(os.WriteFile(path, raw, 0440))
				case "moved":
					must(os.Rename(dir, dir+".old"))
					must(os.Mkdir(dir, 0755))
				default:
					t.Fatal("unexpected retirement")
				}
				return unix.Fsync(fd)
			})
			if err == nil {
				t.Fatal("accepted uncertain retirement")
			}
			switch name {
			case "sync_failure", "recreated", "moved":
				if calls != 1 || s.Retire(receipt) == nil {
					t.Fatal("uncertain retirement replayed")
				}
				if name == "recreated" {
					_, err := os.Lstat(path)
					must(err)
				}
			case "missing":
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("missing selector recreated")
				}
			default:
				after, err := os.Lstat(path)
				if err != nil || !os.SameFile(before, after) {
					t.Fatal("questionable selector displaced")
				}
				if name == "parent" {
					_, err := os.Lstat(filepath.Join(dir+".old", rollbackSelectorName))
					must(err)
				}
			}
		})
	}
}
