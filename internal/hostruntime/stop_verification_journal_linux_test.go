package hostruntime

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestStopVerificationJournal(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned journals")
	}
	for _, tc := range []string{
		"exact", "missing_intent", "missing_request", "missing_dir",
		"changed_start", "changed_intent", "changed_epoch", "changed_request", "duplicate",
		"extra_phase", "fallback", "complete", "stop_intent", "stopped", "alias", "symlink",
		"mode", "identical_file", "identical_dir", "swap_while_open", "replaced_session",
	} {
		t.Run(tc, func(t *testing.T) {
			m, s, _ := stopVerificationFixture(t)
			m.mu.Lock()
			defer m.mu.Unlock()
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			m.p.Workspace = t.TempDir()
			lock, err := persistentLock(m.p.Workspace)
			check(err)
			defer lock.Close()
			m.lock = lock
			s.jailfd = int(lock.Fd())
			start := filepath.Join(m.p.Workspace, persistentJournalName)
			dir := filepath.Join(m.p.Workspace, persistentShutdownFamily)
			check(os.Mkdir(start, 0700))
			intent := m.active
			intent.State = "starting"
			intent.Evidence = Evidence{}
			intent.GuestBootID = ""
			check(writeExclusive(start, s.id+".intent.json", intent))
			check(writeExclusive(start, s.id+".started.json", m.active))
			stop := strings.Repeat("d", 32)
			e := ShutdownEvidence{Version: 1, StartOperationID: s.id, StartCommandSHA256: m.active.CommandSHA256, GuestBootID: m.active.GuestBootID, StopOperationID: stop}
			check(m.recordShutdown("intent", e))
			guest := &authorizedShutdownFake{}
			proof, err := guest.Shutdown(t.Context(), e, m.recordShutdown)
			check(err)
			_, err = s.challengeStopVerificationLocked(m, "node", strings.Repeat("f", 64), stop, proof, ErrPersistentSourceTimeout)
			check(err)
			a := s.verification
			pin, err := a.pinJournalsLocked()
			check(err)
			request := filepath.Join(dir, s.id+".request.json")
			shutdownIntent := filepath.Join(dir, s.id+".intent.json")
			raw, err := os.ReadFile(request)
			check(err)
			swap := func() {
				check(os.Rename(dir, dir+".old"))
				check(os.Mkdir(dir, 0700))
				for _, name := range []string{request, shutdownIntent} {
					b, err := os.ReadFile(filepath.Join(dir+".old", filepath.Base(name)))
					check(err)
					check(os.WriteFile(name, b, 0600))
				}
			}
			switch tc {
			case "exact":
				checkStopJournalBarriers(t, pin, s.id)
				check(pin.recheckLocked())
				check(pin.recheckLocked())
				for _, suffix := range []string{".stop-intent.json", ".stopped.json"} {
					if _, err := os.Lstat(filepath.Join(start, s.id+suffix)); !os.IsNotExist(err) {
						t.Fatal("terminal appeared", err)
					}
				}
			case "missing_intent":
				check(os.Remove(shutdownIntent))
			case "missing_request":
				check(os.Remove(request))
			case "missing_dir":
				check(os.Rename(dir, dir+".old"))
			case "changed_start":
				check(os.WriteFile(filepath.Join(start, s.id+".started.json"), []byte("{}"), 0600))
			case "changed_intent":
				check(os.WriteFile(shutdownIntent, raw, 0600))
			case "changed_epoch":
				check(os.WriteFile(request, bytes.Replace(raw, []byte(proof.AgentEpoch), []byte(strings.Repeat("c", 32)), 1), 0600))
			case "changed_request":
				check(os.WriteFile(request, bytes.Replace(raw, []byte(proof.RequestSHA256), []byte(strings.Repeat("c", 64)), 1), 0600))
			case "duplicate":
				check(os.WriteFile(request, append([]byte(`{"version":1,`), raw[1:]...), 0600))
			case "extra_phase", "fallback", "complete":
				check(os.WriteFile(filepath.Join(dir, s.id+"."+tc+".json"), nil, 0600))
			case "stop_intent", "stopped":
				check(os.WriteFile(filepath.Join(start, s.id+"."+strings.ReplaceAll(tc, "_", "-")+".json"), nil, 0600))
			case "alias":
				check(os.Link(request, filepath.Join(m.p.Workspace, "alias")))
			case "symlink":
				original := filepath.Join(m.p.Workspace, "target")
				check(os.Rename(request, original))
				check(os.Symlink(original, request))
			case "mode":
				check(os.Chmod(request, 0644))
			case "identical_file":
				check(os.Rename(request, filepath.Join(m.p.Workspace, "original")))
				check(os.WriteFile(request, raw, 0600))
			case "identical_dir":
				swap()
			case "swap_while_open":
				previous := persistentJournalOpenedHook
				defer func() { persistentJournalOpenedHook = previous }()
				persistentJournalOpenedHook = func(f *os.File) {
					if f.Name() == dir {
						persistentJournalOpenedHook = previous
						swap()
					}
				}
				if _, err := a.pinJournalsLocked(); err != ErrRecoveryRequired {
					t.Fatal("accepted detached directory", err)
				}
			case "replaced_session":
				clone := *s
				m.session = &clone
			}
			if tc != "exact" {
				if err := pin.recheckLocked(); err != ErrRecoveryRequired {
					t.Fatal("accepted journal drift", err)
				}
				if tc != "identical_dir" && tc != "identical_file" && tc != "swap_while_open" {
					if _, err := a.pinJournalsLocked(); err != ErrRecoveryRequired {
						t.Fatal("accepted inconsistent journals", err)
					}
				}
			}
			if tc == "missing_dir" {
				if _, err := os.Lstat(dir); !os.IsNotExist(err) {
					t.Fatal("recreated journal", err)
				}
			}
			if guest.calls != 1 || !m.unfinishedShutdown || m.active.State != "running" || a.spent {
				t.Fatal("changed the stop fence or spent approval")
			}
		})
	}
}

func checkStopJournalBarriers(t *testing.T, pin *stopJournalPin, id string) {
	t.Helper()
	previous := durableHook
	defer func() { durableHook = previous }()
	want := []string{
		"fsync:read:" + id + ".intent.json", "fsync:read:" + id + ".started.json", "dirfsync:dir:" + persistentJournalName,
		"fsync:read:" + id + ".intent.json", "fsync:read:" + id + ".request.json", "dirfsync:dir:" + persistentShutdownFamily,
	}
	// Fail each sync in turn, including both identically named intent files.
	for fail := 1; fail <= len(want)+1; fail++ {
		var got []string
		durableHook = func(op durableOp) error {
			if !op.Done {
				got = append(got, op.Kind+":"+op.Label)
				if len(got) == fail {
					return syscall.EIO
				}
			}
			return nil
		}
		err := pin.recheckLocked()
		if fail <= len(want) {
			if err != ErrRecoveryRequired || !slices.Equal(got, want[:fail]) {
				t.Fatalf("sync failure %d: %v, %v", fail, got, err)
			}
		} else if err != nil || !slices.Equal(got, want) {
			t.Fatalf("journal sync order: %v, %v", got, err)
		}
	}
}
