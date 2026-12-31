package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

type upgradeJournalFixture struct {
	data    *os.File
	pins    upgradeJournalPins
	paths   []string
	pending string
	verify  verifyUpgradeRecords
}

func journalOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newUpgradeJournal(t *testing.T, n int) *upgradeJournalFixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root to create agent-owned state")
	}
	root := t.TempDir()
	data, err := lockData(root)
	journalOK(t, err)
	t.Cleanup(func() { data.Close() })
	h := upgradeReplayFixture()
	f := &upgradeJournalFixture{data: data, pending: root + "/service-agent/service-upgrade-pending.json", pins: upgradeJournalPins{hash([]byte("install intent")), h.InstallReceiptSHA256, h.InstallReceiptSHA256}}
	journalOK(t, os.Mkdir(root+"/service-install", 0700))
	journalOK(t, os.WriteFile(root+"/service-install/intent.json", []byte("install intent"), 0600))
	journalOK(t, os.WriteFile(root+"/service-install/complete.json", []byte("fresh install"), 0600))
	journalOK(t, os.Mkdir(root+"/service-agent", 0700))
	journalOK(t, os.Chown(root+"/service-agent", int(UID), int(GID)))
	if n > 0 {
		journalOK(t, os.Mkdir(root+"/service-upgrade", 0700))
	}
	var proofs []map[string]string
	for i, a := range h.Attempts[:n] {
		dir := fmt.Sprintf("%s/service-upgrade/%04d-%s", root, i+1, a.DirectoryPlanSHA256)
		f.paths = append(f.paths, dir)
		journalOK(t, os.Mkdir(dir, 0700))
		records := map[string]string{"plan.json": fmt.Sprintf("plan %d", i+1), "receipt.json": []string{"rolled back", "completed"}[i]}
		for _, stage := range a.Stages {
			records[stage+".json"] = stage + " " + a.Intent.AuthorizationSHA256
		}
		proofs = append(proofs, records)
		for name, raw := range records {
			journalOK(t, os.WriteFile(dir+"/"+name, []byte(raw), 0600))
		}
		f.pins.HeadSHA256 = a.ReceiptSHA256
	}
	// Only exact fixture bytes have an independently known projection.
	f.verify = func(records map[string]string) (upgradeReplayAttempt, error) {
		for i, proof := range proofs {
			if maps.Equal(records, proof) {
				a := h.Attempts[i]
				a.Sequence, a.DirectoryPlanSHA256, a.ReceiptSHA256, a.ReopenAbsent = 0, "", "", !a.ReopenAbsent
				return a, nil
			}
		}
		return upgradeReplayAttempt{}, errors.New("unverified")
	}
	return f
}

func (f *upgradeJournalFixture) refuse(t *testing.T) {
	t.Helper()
	if used, err := readUpgradeJournal(f.data, f.pins, f.verify); used != nil || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("unsafe journal returned %v, %v", used, err)
	}
}

func TestUpgradePlanJournalReplay(t *testing.T) {
	for n := range 3 {
		f := newUpgradeJournal(t, n)
		used, err := readUpgradeJournal(f.data, f.pins, f.verify)
		if err != nil || used == nil || len(used) != n {
			t.Fatalf("%d attempts yielded %v, %v", n, used, err)
		}
		for _, a := range upgradeReplayFixture().Attempts[:n] {
			if _, ok := used[a.Intent.AuthorizationSHA256]; !ok {
				t.Fatal("missing authorization")
			}
		}
		f.pins.HeadSHA256 = hash(nil)
		f.refuse(t)
	}
}

func TestUpgradePlanJournalRefusals(t *testing.T) {
	for _, name := range []string{"intent pin", "install receipt", "wrong owner", "loose mode", "hardlink", "symlink", "fifo", "oversize",
		"pending empty", "pending torn", "pending link", "torn reopen", "unexpected reopen",
		"missing stage", "substituted stage", "gap", "truncated tail", "extra record",
		"no verifier", "interrupted verifier", "fork", "receipt bytes"} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeJournal(t, 2)
			plan := f.paths[0] + "/plan.json"
			switch name {
			case "intent pin":
				f.pins.InstallIntentSHA256 = hash(nil)
			case "install receipt":
				journalOK(t, os.WriteFile(f.data.Name()+"/service-install/complete.json", []byte("other"), 0600))
			case "wrong owner":
				journalOK(t, os.Chown(plan, 1, 1))
			case "loose mode":
				journalOK(t, os.Chmod(f.paths[1], 0755))
			case "hardlink":
				journalOK(t, os.Link(plan, f.data.Name()+"/alias"))
			case "symlink":
				journalOK(t, os.Rename(plan, f.data.Name()+"/old"))
				journalOK(t, os.Symlink(f.data.Name()+"/old", plan))
			case "fifo":
				journalOK(t, os.Remove(plan))
				journalOK(t, unix.Mkfifo(plan, 0600))
			case "oversize":
				journalOK(t, os.Truncate(plan, upgradeJournalLimit+1))
			case "pending empty":
				journalOK(t, os.WriteFile(f.pending, nil, 0600))
			case "pending torn":
				journalOK(t, os.WriteFile(f.pending, []byte("{"), 0600))
			case "pending link":
				journalOK(t, os.Symlink("absent", f.pending))
			case "torn reopen":
				journalOK(t, os.WriteFile(f.paths[0]+"/admission_reopen_intent.json", nil, 0600))
			case "unexpected reopen":
				journalOK(t, os.WriteFile(f.paths[0]+"/admission_reopen_intent.json", []byte("{"), 0600))
			case "missing stage":
				journalOK(t, os.Remove(f.paths[1]+"/node_verified.json"))
			case "substituted stage":
				journalOK(t, os.WriteFile(f.paths[1]+"/node_verified.json", []byte("other"), 0600))
			case "gap":
				journalOK(t, os.Rename(f.paths[0], f.data.Name()+"/removed"))
			case "truncated tail":
				journalOK(t, os.Rename(f.paths[1], f.data.Name()+"/removed"))
			case "extra record":
				journalOK(t, os.WriteFile(f.paths[0]+"/other", []byte("other"), 0600))
			case "no verifier":
				f.verify = nil
			case "interrupted verifier", "fork", "receipt bytes":
				verify := f.verify
				if name == "receipt bytes" {
					journalOK(t, os.WriteFile(f.paths[1]+"/receipt.json", []byte("other"), 0600))
				}
				f.verify = func(r map[string]string) (upgradeReplayAttempt, error) {
					if r["plan.json"] == "plan 2" {
						switch name {
						case "interrupted verifier":
							return upgradeReplayAttempt{}, unix.EINTR
						case "fork":
							a := upgradeReplayFixture().Attempts[1]
							a.Intent.FromReceiptSHA256 = f.pins.InstallReceiptSHA256
							a.Receipt, a.ReviewedPlan = a.Intent, a.Intent
							return a, nil
						case "receipt bytes":
							return upgradeReplayFixture().Attempts[1], nil
						}
					}
					return verify(r)
				}
			}
			f.refuse(t)
		})
	}
}

func TestUpgradePlanJournalRecheck(t *testing.T) {
	for _, name := range []string{"interrupted scan", "same bytes", "ancestor", "late pending", "late attempt"} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeJournal(t, 2)
			verify := f.verify
			f.verify = func(r map[string]string) (upgradeReplayAttempt, error) {
				if r["plan.json"] == "plan 2" {
					root := f.data.Name()
					switch name {
					case "interrupted scan":
						journalOK(t, f.data.Close())
					case "same bytes":
						journalOK(t, os.WriteFile(root+"/replacement", []byte("plan 1"), 0600))
						journalOK(t, os.Rename(root+"/replacement", f.paths[0]+"/plan.json"))
					case "ancestor":
						journalOK(t, os.Rename(root+"/service-upgrade", root+"/old"))
						journalOK(t, os.Symlink("old", root+"/service-upgrade"))
					case "late pending":
						journalOK(t, os.WriteFile(f.pending, nil, 0600))
					case "late attempt":
						journalOK(t, os.Mkdir(root+"/service-upgrade/0003-"+hash(nil), 0700))
					}
				}
				return verify(r)
			}
			f.refuse(t)
		})
	}
}

func TestUpgradePlanAuthenticatedJournal(t *testing.T) {
	j := newUpgradeJournal(t, 0)
	journalOK(t, os.Chmod(j.data.Name(), 0700))
	f, releases := archivedUpgradeFixture(t)
	pub, key, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	reply := upgradeCurrentReply{Proofs: []string{}}
	source := fixtureUpgradeSource(pub, key, f.a.NodeID, &reply)
	source.Initial = f.initial
	source.Releases = releases
	intent := installIntentBytes(f.e.Installed)
	journalOK(t, os.WriteFile(j.data.Name()+"/service-install/intent.json", intent, 0600))
	journalOK(t, os.WriteFile(j.data.Name()+"/service-install/complete.json", []byte(f.initial.Completion), 0600))
	s := upgradeSnapshot{1, f.a.NodeID, hash(intent), f.b.FromReceiptSHA256, f.b.FromReceiptSHA256}
	want := make(upgradeConsumption)
	check := func(n int) {
		t.Helper()
		reply.Envelope = string(signUpgradeSnapshot(t, key, s))
		used, err := source.readJournal(t.Context(), j.data)
		if n < 0 {
			if used != nil || !errors.Is(err, ErrRecoveryRequired) {
				t.Fatalf("unsafe journal returned %v, %v", used, err)
			}
		} else if err != nil || used == nil || len(used) != n || !maps.Equal(used, want) {
			t.Fatalf("expected %d consumed, got %v, %v", n, used, err)
		}
	}
	check(0)
	next := nextUpgradeFixture(t, f)
	journalOK(t, source.checkNext(t.Context(), j.data, next))
	root := j.data.Name() + "/service-upgrade"
	journalOK(t, os.Mkdir(root, 0700))
	for i, attempt := range upgradeRetryFixture() {
		f.b.FromReceiptSHA256, f.e.HeadReceiptSHA256 = s.HeadSHA256, s.HeadSHA256
		f.a.ID = fmt.Sprintf("%032x", i+1)
		f.e.Consumed = maps.Clone(want)
		reply.Proofs = append(reply.Proofs, string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now})))
		records := upgradeRecords(t, f, attempt)
		dir := fmt.Sprintf("%s/%04d-%s", root, i+1, hash([]byte(records["plan.json"])))
		journalOK(t, os.Mkdir(dir, 0700))
		write := func(name string) { journalOK(t, os.WriteFile(dir+"/"+name, []byte(records[name]), 0600)) }
		write("plan.json")
		if err := source.checkNext(t.Context(), j.data, next); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("proposal accepted during partial attempt", err)
		}
		for _, stage := range attempt.Stages {
			write(stage + ".json")
			check(-1)
		}
		write("receipt.json")
		check(-1)
		want[f.b.AuthorizationSHA256] = f.a.ID
		s.HeadSHA256 = hash([]byte(records["receipt.json"]))
		check(i + 1)
		if i == 1 {
			journalOK(t, os.RemoveAll(dir))
			check(-1)
		}
	}
}

// Both inventory challenges and the proposal clock can outlive the scanner's
// double read. A stable signed head must not conceal a changed local journal.
func TestUpgradePlanJournalWitnessWindow(t *testing.T) {
	for _, name := range []string{"stable", "unlocked", "shared", "first replacement", "late replacement", "late pending", "late unlock", "late data rename", "clock pending"} {
		t.Run(name, func(t *testing.T) {
			c := newLockedCatalogFixture(t, "after rollback")
			data, source := c.j.data, c.s
			fetch := source.Fetch
			reads := 0
			switch name {
			case "unlocked":
				journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
			case "shared":
				journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_SH))
			}
			source.Fetch = func(ctx context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
				reads++
				reply, err := fetch(ctx, node, nonce)
				switch {
				case name == "first replacement" && reads == 1, name == "late replacement" && reads == 2:
					path := data.Name() + "/service-install/complete.json"
					b, err := os.ReadFile(path)
					journalOK(t, err)
					journalOK(t, os.WriteFile(path+".new", b, 0600))
					journalOK(t, os.Rename(path+".new", path))
				case name == "late pending" && reads == 2:
					journalOK(t, os.Symlink("missing", c.j.pending))
				case name == "late unlock" && reads == 2:
					journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
				case name == "late data rename" && reads == 2:
					moved := data.Name() + ".moved"
					journalOK(t, os.Rename(data.Name(), moved))
					t.Cleanup(func() { journalOK(t, os.Rename(moved, data.Name())) })
				}
				return reply, err
			}
			if name == "clock pending" {
				next := nextUpgradeFixture(t, c.f)
				calls := 0
				next.Clock = func() time.Time {
					calls++
					if calls == 2 {
						journalOK(t, os.WriteFile(c.j.pending, nil, 0600))
					}
					return c.f.now
				}
				if err := source.checkNext(t.Context(), data, next); calls != 2 || reads != 2 || err != ErrRecoveryRequired {
					t.Fatalf("late pending at clock: calls=%d reads=%d err=%v", calls, reads, err)
				}
				return
			}
			used, err := source.readJournal(t.Context(), data)
			if name == "stable" {
				if reads != 2 || err != nil || len(used) != 1 {
					t.Fatalf("clean journal: reads=%d used=%v err=%v", reads, used, err)
				}
				return
			}
			if used != nil || err != ErrRecoveryRequired {
				t.Fatalf("unsafe journal returned %v, %v", used, err)
			}
			if name == "unlocked" || name == "shared" {
				if reads != 0 {
					t.Fatal("challenged witness without exclusive lock")
				}
			} else if name != "first replacement" && reads != 2 {
				t.Fatal("did not reach second challenge")
			}
		})
	}
}

func TestUpgradePlanJournalElapsed(t *testing.T) {
	for _, tc := range []struct {
		name        string
		certificate bool
		elapsed     time.Duration
		want        error
	}{
		{"before grant expiry", false, time.Second - time.Nanosecond, nil},
		{"at grant expiry", false, time.Second, ErrRecoveryRequired},
		{"at certificate margin", true, time.Second, nil},
		{"below certificate margin", true, time.Second + time.Nanosecond, ErrRecoveryRequired},
	} {
		for _, delayWitness := range []bool{false, true} {
			name := tc.name
			if delayWitness {
				name = "witness " + name
			}
			t.Run(name, func(t *testing.T) {
				c := newLockedCatalogFixture(t, "after rollback")
				if tc.certificate {
					c.f.e.CertificateExpires = c.f.now.Add(30*time.Minute + time.Second)
				} else {
					c.f.a.ExpiresAt = c.f.now.Add(time.Second)
				}
				next := nextUpgradeFixture(t, c.f)
				synctest.Test(t, func(t *testing.T) {
					calls, reads := 0, 0
					fetch := c.s.Fetch
					c.s.Fetch = func(ctx context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
						reads++
						if calls != 1 {
							t.Fatal("witness outside clock samples")
						}
						reply, err := fetch(ctx, node, nonce)
						if err != nil {
							t.Fatal(err)
						}
						if delayWitness && reads == 2 {
							time.Sleep(tc.elapsed)
						}
						return reply, nil
					}
					next.Clock = func() time.Time {
						calls++
						if !delayWitness && calls == 2 {
							time.Sleep(tc.elapsed)
						}
						return c.f.now
					}
					if err := c.s.checkNext(t.Context(), c.j.data, next); err != tc.want || calls != 2 || reads != 2 {
						t.Fatalf("clock calls=%d witness reads=%d err=%v, want two each and %v", calls, reads, err, tc.want)
					}
				})
			})
		}
	}
}

func TestUpgradePlanJournalRequiresReview(t *testing.T) {
	for _, name := range []string{"stripped", "legacy writer", "missing declaration", "altered declaration", "extra acknowledgement", "expired"} {
		t.Run(name, func(t *testing.T) {
			writer := name == "stripped" || name == "legacy writer"
			c := newConfiguredLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
				f.e.Compat.Record.HelperStartWritesState = writer
			})
			c.f.b.AcknowledgeNoAutomaticRollback = name == "stripped" || name == "extra acknowledgement"
			switch name {
			case "missing declaration":
				c.f.e.Compat = nil
			case "altered declaration":
				c.f.e.Compat.Record.HelperStartWritesState = true
			}
			next := nextUpgradeFixture(t, c.f)
			if name == "expired" {
				next.Clock = func() time.Time { return c.f.a.ExpiresAt }
			}
			reads := 0
			fetch := c.s.Fetch
			c.s.Fetch = func(ctx context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
				reads++
				return fetch(ctx, node, nonce)
			}
			if err := c.s.checkNext(t.Context(), c.j.data, next); err != ErrRecoveryRequired || reads != 0 {
				t.Fatalf("journal-only proposal reached inventory, err=%v reads=%d", err, reads)
			}
		})
	}
}

func TestUpgradePlanJournalInitialClock(t *testing.T) {
	for _, name := range []string{"pins", "unlock", "rollback"} {
		t.Run(name, func(t *testing.T) {
			c := newLockedCatalogFixture(t, "after rollback")
			next := nextUpgradeFixture(t, c.f)
			calls, reads := 0, 0
			fetch := c.s.Fetch
			c.s.Fetch = func(ctx context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
				reads++
				return fetch(ctx, node, nonce)
			}
			next.Clock = func() time.Time {
				calls++
				if calls == 1 {
					switch name {
					case "pins":
						clear(c.s.Witness)
						for _, archive := range c.s.Releases {
							clear(archive.Key)
						}
						clear(c.s.Releases)
					case "unlock":
						journalOK(t, unix.Flock(int(c.j.data.Fd()), unix.LOCK_UN))
					case "rollback":
						return c.f.now.Add(time.Nanosecond)
					}
				}
				return c.f.now
			}
			want, clocks, witnesses := ErrRecoveryRequired, 2, 2
			switch name {
			case "pins":
				want = nil
			case "unlock":
				clocks, witnesses = 1, 0
			}
			if err := c.s.checkNext(t.Context(), c.j.data, next); !errors.Is(err, want) || calls != clocks || reads != witnesses {
				t.Fatalf("calls=%d reads=%d err=%v, want %d %d %v", calls, reads, err, clocks, witnesses, want)
			}
		})
	}
}
