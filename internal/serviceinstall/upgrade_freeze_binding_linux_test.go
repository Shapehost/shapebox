package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Use real locked journals and signed plans. Only the publisher and the
// freezer operations are fixture callbacks. No running service is needed.
func TestUpgradeForwardFreeze(t *testing.T) {
	for _, name := range []string{
		"forward", "after rollback", "prior replaced", "replace install", "replace during drain", "busy", "interrupted", "used grant", "expired grant", "wrong helper", "unknown process", "changed boot", "changed group",
		"wrong plan", "different published plan", "missing stage", "extra stage", "pending", "failed publication", "lost lock", "existing intent",
		"replace journal", "expire during check", "cancel freeze", "replace during ownership", "expire during drain",
	} {
		t.Run(name, func(t *testing.T) {
			fixture := "initial"
			if name == "after rollback" || name == "prior replaced" {
				fixture = "after rollback"
			}
			c := newLockedCatalogFixture(t, fixture)
			_, tail := interruptedUpgradeFixture(t, c.f, 3)
			reviewed := tail.Records["plan.json"]
			evidence := c.f.e
			helper := upgradeHelperProcess{8501, 10, evidence.Generation.HelperSHA256, upgradeJournalStamp{Dev: 1, Ino: 100, Changed: unix.Timespec{Sec: 123, Nsec: 456}, Size: 3}}
			now := c.f.now
			clock := func() time.Time { return now }
			base, err := os.MkdirTemp("/run", "sb-forward-")
			journalOK(t, err)
			defer os.RemoveAll(base)
			dir, err := os.Open(base)
			journalOK(t, err)
			defer dir.Close()
			file := filepath.Join(base, freezeIntentName)
			journal := filepath.Join(c.j.data.Name(), "service-upgrade", tail.Directory, "admission_closed.json")
			replace := func(path string) {
				t.Helper()
				raw, err := os.ReadFile(path)
				journalOK(t, err)
				journalOK(t, os.WriteFile(path+".new", raw, 0600))
				journalOK(t, os.Rename(path+".new", path))
			}
			authenticated, err := scanUpgradeJournal(c.j.data, nil)
			journalOK(t, err)
			switch name {
			case "replace install":
				replace(filepath.Join(c.j.data.Name(), "service-install", "intent.json"))
			case "interrupted":
				writeInterruptedPrefix(t, c, "admission_closed")
			case "used grant":
				evidence.Consumed[c.f.b.AuthorizationSHA256] = c.f.a.ID
			case "expired grant":
				now = c.f.a.ExpiresAt
			case "wrong helper":
				helper.digest = hash([]byte("other"))
			case "unknown process":
				helper.start = 0
			case "changed boot":
				evidence.Generation.BootID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
			case "changed group":
				evidence.Generation.CgroupInode++
			case "wrong plan":
				reviewed += "\n"
			case "existing intent":
				journalOK(t, os.WriteFile(file, []byte("retained"), 0600))
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			published := false
			publish := func(context.Context) error {
				if published {
					t.Fatal("repeated publication")
				}
				published = true
				stage := "admission_closed"
				switch name {
				case "missing stage":
					stage = "staged"
				case "extra stage":
					stage = "helper_quiescent"
				}
				if name == "different published plan" {
					c.f.a.ID = strings.Repeat("f", 32)
				}
				if fixture == "after rollback" {
					dir := filepath.Join(c.j.data.Name(), "service-upgrade", "0002-"+tail.Reviewed)
					journalOK(t, os.Mkdir(dir, 0700))
					for file, raw := range tail.Records {
						journalOK(t, os.WriteFile(filepath.Join(dir, file), []byte(raw), 0600))
					}
					if name == "prior replaced" {
						replace(filepath.Join(c.j.data.Name(), "service-upgrade", authenticated.attempts[0], "receipt.json"))
					}
				} else {
					writeInterruptedPrefix(t, c, stage)
				}
				switch name {
				case "pending":
					journalOK(t, os.WriteFile(c.j.pending, nil, 0600))
				case "failed publication":
					return context.Canceled
				case "lost lock":
					journalOK(t, unix.Flock(int(c.j.data.Fd()), unix.LOCK_UN))
				}
				return nil
			}
			var calls []string
			checks := 0
			step := func(op string) func(context.Context) error {
				return func(current context.Context) error {
					journalOK(t, current.Err())
					if !published {
						t.Fatal("entered freeze window before publication")
					}
					if op == "check" {
						checks++
						if checks == 2 {
							switch name {
							case "replace journal":
								replace(journal)
							case "expire during check":
								now = c.f.a.ExpiresAt
							}
						}
						return nil
					}
					calls = append(calls, op)
					switch op {
					case "freeze":
						if checks != 2 {
							t.Fatal("missing admission checks")
						}
						raw, err := os.ReadFile(file)
						journalOK(t, err)
						var got upgradeFreezeIntent
						if !canonicalUpgradeRecord(string(raw), &got) || !validHash(got.Nonce) || got.Nonce == strings.Repeat("0", 64) {
							t.Fatal("missing canonical intent or nonce")
						}
						g, snapshot := evidence.Generation, evidence.Installed.Snapshot
						want := upgradeFreezeIntent{
							Version: 1, Nonce: got.Nonce, NodeID: evidence.NodeID, InstalledPlanSHA256: evidence.Installed.Digest,
							DataDevice: snapshot.DataDevice, DataInode: snapshot.DataInode,
							Attempt:               upgradeReplayBinding{FromReceiptSHA256: evidence.HeadReceiptSHA256, PlanSHA256: tail.Reviewed, AuthorizationSHA256: hash(c.raw)},
							AdmissionClosedSHA256: hash([]byte(tail.Records["admission_closed.json"])),
							GenerationSHA256:      g.SHA256(), BootID: g.BootID, CgroupDevice: g.CgroupDevice, CgroupInode: g.CgroupInode,
							HelperPID: helper.pid, HelperStart: helper.start, HelperSHA256: helper.digest, Executable: helper.executable,
						}
						if got != want {
							t.Fatal("intent does not match the reviewed attempt, installation and live process")
						}
						if name == "cancel freeze" {
							cancel()
						}
					case "owner":
						if name == "replace during ownership" {
							replace(file)
						}
					case "drained":
						if name == "replace during drain" {
							replace(file)
							return ErrUpgradeRuntimeNotDrained
						}
						if name == "busy" {
							return ErrUpgradeRuntimeNotDrained
						}
						if name == "expire during drain" {
							now = c.f.a.ExpiresAt
						}
					}
					return nil
				}
			}
			w := upgradeFreezeWindow{check: step("check"), freeze: step("freeze"), inventory: step("inventory"), owner: step("owner"), thaw: step("thaw"), drained: step("drained"), revalidate: step("revalidate")}
			err = runForwardFreeze(ctx, c.j.data, dir, reviewed, authenticated, evidence, helper, clock, publish, w)
			wantErr := ErrRecoveryRequired
			want := ""
			switch name {
			case "forward", "after rollback":
				wantErr = nil
				want = "freeze inventory owner thaw drained revalidate"
			case "cancel freeze":
				want = "freeze owner thaw"
			case "replace during ownership":
				want = "freeze inventory owner"
			case "expire during drain", "replace during drain", "busy":
				if name == "busy" {
					wantErr = ErrUpgradeRuntimeNotDrained
				}
				want = "freeze inventory owner thaw drained"
			case "replace journal", "expire during check":
				if checks != 2 {
					t.Fatal("did not reach second check")
				}
			case "replace install", "interrupted", "used grant", "expired grant", "wrong helper", "unknown process", "changed boot", "changed group", "wrong plan":
				if published {
					t.Fatal("started invalid attempt")
				}
			case "existing intent":
				if published {
					t.Fatal("started with a retained intent")
				}
				raw, err := os.ReadFile(file)
				journalOK(t, err)
				if string(raw) != "retained" {
					t.Fatal("overwrote prior intent")
				}
			default:
				if !published {
					t.Fatal("did not exercise publisher failure")
				}
			}
			if err != wantErr || strings.Join(calls, " ") != want {
				t.Fatalf("got %v and %v, want %v and %q", err, calls, wantErr, want)
			}
		})
	}
}
