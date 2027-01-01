//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package upgradegrant

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestINS01CrashSelectorRetire(t *testing.T) {
	for _, name := range []string{"success", "seven", "nine", "bad-link", "different-invocation", "different-registration",
		"early-confirmation", "late-confirmation", "old-clock", "different-times", "unverified", "readback", "replaced", "sync", "recreated"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "etc")
			if err := os.Mkdir(dir, 0755); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, rollbackSelectorName)
			p := selectorPolicy{dir, uint32(os.Geteuid()), uint32(os.Getegid()), uint32(os.Getegid()), time.Now}
			base := fullReceipt()
			e := *base.Completion
			now := time.Now().UTC().Truncate(time.Second)
			n := 8
			if name == "seven" {
				n--
			} else if name == "nine" {
				n++
			}
			e.StageTimes = e.StageTimes[:n]
			for i := range e.StageTimes {
				e.StageTimes[i] = now.Add(time.Duration(i-n) * time.Second)
			}
			receipt := RollbackReceipt{UnverifiedReceipt: UnverifiedReceipt{
				Binding: base.Binding, Stages: append(base.Stages[:n-1], "rollback_intent"),
				LastStageSHA256: base.LastStageSHA256, Outcome: "rolled_back", Evidence: e,
			}, RestoredCgroupInode: 42, VerifiedAt: now}
			reg := RollbackHeartbeatRegistration{
				Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Expires: now.Add(time.Hour), Sequence: 15,
				Generation: e.ToGenerationSHA256, SourceGeneration: e.FromGenerationSHA256,
				Binding: base.Binding, IssuerHeadSHA256: strings.Repeat("6", 64),
				RollbackIntentSHA256: base.LastStageSHA256, Intent: e.StageTimes[0], RollbackIntent: e.StageTimes[n-1],
			}
			inv := strings.Repeat("b", 32)
			c := RollbackHeartbeatConfirmation{Registration: reg, Invocation: inv, AcceptedAt: now}
			s, err := p.publish(reg, unix.Fsync)
			if err != nil || !s.Intact() || !c.Matches(reg, inv) || receipt.Valid() != (n != 8) {
				t.Fatal("invalid selector fixture", err)
			}
			if n == 8 && (s.Retire(receipt) == nil || !s.Intact()) {
				t.Fatal("ordinary retirement accepted the crash-only form")
			}
			switch name {
			case "bad-link":
				receipt.LastStageSHA256 = strings.Repeat("0", 64)
			case "different-invocation":
				inv = strings.Repeat("c", 32)
			case "different-registration":
				c.Registration.Sequence++
			case "early-confirmation":
				c.AcceptedAt = reg.RollbackIntent.Add(-time.Nanosecond)
			case "late-confirmation":
				c.AcceptedAt = now.Add(time.Nanosecond)
			case "old-clock":
				receipt.VerifiedAt = now.Add(time.Hour)
			case "different-times":
				receipt.Evidence.StageTimes[0] = reg.Intent.Add(-time.Second)
			case "unverified":
				receipt.Outcome = "rollback_failed"
			}
			reads, syncs := 0, 0
			verify := func() error {
				reads++
				if !s.Intact() {
					t.Fatal("lost original selector before readback")
				}
				if name == "readback" {
					return unix.EIO
				}
				if name == "replaced" {
					raw, err := os.ReadFile(path)
					if err != nil || os.WriteFile(path+".next", raw, 0440) != nil || os.Rename(path+".next", path) != nil {
						t.Fatal("replace fixture")
					}
				}
				return nil
			}
			syncDir := func(fd int) error {
				syncs++
				if d, err := p.directory(fd); err != nil || d != s.directory || reads != 1 {
					t.Fatal("retirement order")
				}
				if name == "sync" {
					return unix.EIO
				}
				if name == "recreated" && os.WriteFile(path, []byte("foreign"), 0440) != nil {
					t.Fatal("recreate fixture")
				}
				return unix.Fsync(fd)
			}
			err = s.retireINS01Swapped(receipt, c, inv, verify, syncDir)
			if name == "success" || name == "sync" || name == "recreated" {
				if (err == nil) != (name == "success") || reads != 1 || syncs != 1 || s.Intact() ||
					s.RetireINS01Swapped(receipt, c, inv, verify) == nil || reads != 1 {
					t.Fatal("uncertain retirement or retry", err, reads, syncs)
				}
				if _, err := os.Lstat(path); (name != "recreated") != os.IsNotExist(err) {
					t.Fatal("incorrect selector presence")
				}
				return
			}
			if err == nil || syncs != 0 || (name == "readback" || name == "replaced") != (reads == 1) ||
				(name != "replaced") != s.Intact() {
				t.Fatal("retired with invalid evidence", err, reads, syncs)
			}
			if _, err := os.Lstat(path); err != nil {
				t.Fatal("removed an unverified selector")
			}
		})
	}
}
