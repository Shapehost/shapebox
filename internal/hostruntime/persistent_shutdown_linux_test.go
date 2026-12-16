//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestprotocol"
	"golang.org/x/sys/unix"
)

func TestShutdownProtocolBindsBootEpochAndPersistsBeforeMutation(t *testing.T) {
	for _, kind := range []string{"valid", "unsupported", "wrong_boot", "wrong_id", "wrong_epoch", "lost_reply", "journal_failure"} {
		t.Run(kind, func(t *testing.T) {
			e := shutdownTestEvidence(observationFixture())
			e.AgentEpoch = ""
			e.RequestSHA256 = ""
			e.GuestAccepted = false
			e.GuestDrained = false
			e.GuestSynced = false
			e.ProcessExited = false
			e.ExitCode = nil
			e.Outcome = ""
			writes, mutations := 0, 0
			exchange := func(_ context.Context, q guestprotocol.Request) (guestprotocol.Response, error) {
				out := guestprotocol.Response{Version: 1, ID: q.ID}
				if q.Op == "ready" {
					out.Capabilities = []string{guestprotocol.ShutdownCapability}
					out.ShutdownBootID = e.GuestBootID
					out.PTYAgentEpoch = strings.Repeat("e", 32)
					switch kind {
					case "unsupported":
						out.Capabilities = nil
					case "wrong_boot":
						out.ShutdownBootID = "11234567-89ab-cdef-0123-456789abcdef"
					case "wrong_id":
						out.ID = "wrong"
					case "wrong_epoch":
						out.PTYAgentEpoch = "wrong"
					}
					return out, nil
				}
				mutations++
				if writes != 1 {
					t.Fatal("mutation preceded durable request")
				}
				if q.Shutdown == nil || q.ID != e.StopOperationID || !q.Shutdown.Valid() {
					t.Fatal("invalid shutdown request")
				}
				if kind == "lost_reply" {
					return out, errors.New("lost reply")
				}
				r := q.Shutdown
				out.Shutdown = &guestprotocol.ShutdownResult{Version: 1, RequestSHA256: r.SHA256(), StopOperationID: r.StopOperationID, StartOperationID: r.StartOperationID, GuestBootID: r.GuestBootID, AgentEpoch: r.AgentEpoch, Accepted: true, Drained: true, Synced: true}
				return out, nil
			}
			record := func(phase string, e ShutdownEvidence) error {
				writes++
				if phase != "request" || e.RequestSHA256 == "" {
					t.Fatal("request journal missing binding")
				}
				if kind == "journal_failure" {
					return errors.New("disk full")
				}
				return nil
			}
			got, err := shutdownProtocol(context.Background(), e, exchange, record)
			if kind == "valid" {
				if err != nil || !got.GuestAccepted || mutations != 1 {
					t.Fatal(got, err, mutations)
				}
			} else {
				if got.GuestAccepted {
					t.Fatal("invalid/lost ACK promoted")
				}
				if kind == "lost_reply" {
					if mutations != 1 {
						t.Fatal("lost request resent")
					}
				} else if mutations != 0 {
					t.Fatal("unsafe mutation", mutations)
				}
			}
			if kind == "journal_failure" && !errors.Is(err, errShutdownJournal) {
				t.Fatal("journal failure not surfaced", err)
			}
		})
	}
}
func TestOwnedWaitRetainsExactExitAndReapsOnce(t *testing.T) {
	command := exec.Command("/bin/sh", "-c", "exit 7")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	s := &persistentSession{command: command, done: make(chan error, 1)}
	s.beginOwnedWait()
	s.beginOwnedWait()
	if !s.observeOwnedExit(2*time.Second) || s.processWaitErr == nil {
		t.Fatal("exit outcome discarded")
	}
	evidence := ShutdownEvidence{}
	s.shutdownExitEvidence(&evidence)
	if !evidence.ProcessExited || evidence.ExitCode == nil || *evidence.ExitCode != 7 {
		t.Fatal("wrong child exit", evidence)
	}
	if !s.observeOwnedExit(0) {
		t.Fatal("exit not retained")
	}
}

type authorizedShutdownFake struct {
	fakePersistent
	calls int
}

func (b *authorizedShutdownFake) Shutdown(_ context.Context, e ShutdownEvidence, record func(string, ShutdownEvidence) error) (ShutdownEvidence, error) {
	b.calls++
	q := guestprotocol.ShutdownRequest{Version: 1, StopOperationID: e.StopOperationID, StartOperationID: e.StartOperationID, StartCommandSHA256: e.StartCommandSHA256, GuestBootID: e.GuestBootID, AgentEpoch: strings.Repeat("e", 32)}
	e.AgentEpoch = q.AgentEpoch
	e.RequestSHA256 = q.SHA256()
	if err := record("request", e); err != nil {
		return e, err
	}
	e.GuestAccepted = true
	e.GuestDrained = true
	e.GuestSynced = true
	e.ProcessExited = true
	zero := 0
	e.ExitCode = &zero
	e.Outcome = "guest_shutdown_observed"
	return e, nil
}
func TestAuthorizedStopPersistsProofAndExactReplayWithoutNewShutdown(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned journals")
	}
	m := persistentFixture(t)
	s := observationFixture()
	s.ProfileSHA256 = profileHash(m.p)
	m.active = s
	dir := filepath.Join(m.p.Workspace, "persistent")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	intent := s
	intent.State = "starting"
	intent.GuestBootID = ""
	intent.Evidence = Evidence{}
	if err := writeExclusive(dir, s.OperationID+".intent.json", intent); err != nil {
		t.Fatal(err)
	}
	if err := writeExclusive(dir, s.OperationID+".started.json", s); err != nil {
		t.Fatal(err)
	}
	lock, err := persistentLock(m.p.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	m.lock = lock
	defer lock.Close()
	backend := &authorizedShutdownFake{}
	m.session = backend
	stopID := strings.Repeat("d", 32)
	got, err := m.StopAuthorized(context.Background(), s.OperationID, s.CommandSHA256, stopID)
	if err != nil || got.Shutdown == nil || !got.ValidObservation() || backend.calls != 1 {
		t.Fatal(got, err, backend.calls)
	}
	replay, err := m.StopAuthorized(context.Background(), s.OperationID, s.CommandSHA256, stopID)
	if err != nil || !reflect.DeepEqual(got, replay) || backend.calls != 1 {
		t.Fatal("replay changed", err)
	}
	if _, err = m.StopAuthorized(context.Background(), s.OperationID, s.CommandSHA256, strings.Repeat("f", 32)); !errors.Is(err, ErrProfileConflict) {
		t.Fatal("different stop identity accepted", err)
	}
}

func shutdownProcessFixture(t *testing.T, script string) (*persistentSession, ShutdownEvidence) {
	t.Helper()
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	if err := os.WriteFile(source, []byte("image"), 0600); err != nil {
		t.Fatal(err)
	}
	digest := generationDigest([]byte("image"))
	p := Profile{RootFS: Artifact{Path: source, SHA256: digest}, DataDisk: Artifact{Path: source, SHA256: digest}}
	command := exec.Command("/bin/sh", "-c", script)
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	pidfd, err := unix.PidfdOpen(command.Process.Pid, 0)
	if err != nil {
		command.Process.Kill()
		command.Wait()
		t.Fatal(err)
	}
	e := shutdownTestEvidence(observationFixture())
	e.AgentEpoch = ""
	e.RequestSHA256 = ""
	e.GuestAccepted = false
	e.GuestDrained = false
	e.GuestSynced = false
	e.ProcessExited = false
	e.ExitCode = nil
	e.Outcome = ""
	s := &persistentSession{p: p, id: e.StartOperationID, command: command, done: make(chan error, 1), pidfd: pidfd, jailfd: -1, work: dir, cg: filepath.Join(dir, "missing-cgroup"), ns: filepath.Join(dir, "missing-netns"), vsock: filepath.Join(dir, "missing-vsock"), ownership: PersistentOwnership{CommandSHA256: e.StartCommandSHA256}, evidence: Evidence{GuestBootID: e.GuestBootID}}
	t.Cleanup(func() {
		if !s.processExited {
			command.Process.Kill()
			s.beginOwnedWait()
			s.observeOwnedExit(time.Second)
		}
		if s.pidfd >= 0 {
			unix.Close(s.pidfd)
		}
	})
	return s, e
}
func TestShutdownFallbackJournalPrecedesOwnedSignalAndNeverClaimsClean(t *testing.T) {
	s, e := shutdownProcessFixture(t, "exec sleep 30")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	records := 0
	got, err := s.Shutdown(ctx, e, func(phase string, _ ShutdownEvidence) error {
		records++
		if phase != "fallback" || s.forceSignalRequested || ownershipPIDAlive(s.pidfd) != nil {
			t.Fatal("fallback was not journaled before live owned signal")
		}
		return nil
	})
	if err != nil || records != 1 || !got.Forced || !got.ProcessExited || got.Outcome != "forced_termination" || got.RootFilesystem != nil || got.DataFilesystem != nil {
		t.Fatal("forced stop provenance", got, err, records)
	}
	if !got.validFor(PersistentStatus{OperationID: e.StartOperationID, CommandSHA256: e.StartCommandSHA256, GuestBootID: e.GuestBootID}) {
		t.Fatal("forced evidence invalid")
	}
}
func TestShutdownAlreadyDeadIsUnconfirmedAndNeverSignals(t *testing.T) {
	s, e := shutdownProcessFixture(t, "exit 0")
	s.beginOwnedWait()
	if !s.observeOwnedExit(2 * time.Second) {
		t.Fatal("child did not exit")
	}
	got, err := s.Shutdown(context.Background(), e, func(string, ShutdownEvidence) error { t.Fatal("dead child requested shutdown"); return nil })
	if err != nil || got.Forced || s.forceSignalRequested || got.Outcome != "unconfirmed_exit" || got.RootFilesystem != nil {
		t.Fatal("preexisting death relabeled", got, err)
	}
}

func TestShutdownFilesystemCheckRequiresExactEmptyGroupBeforeOpeningDisks(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned cgroup proof")
	}
	dir := t.TempDir()
	jail, e := os.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer jail.Close()
	jailIdentity, _, e := ownershipObjectFD(int(jail.Fd()))
	if e != nil {
		t.Fatal(e)
	}
	cg := filepath.Join(t.TempDir(), "group")
	if e = os.Mkdir(cg, 0700); e != nil {
		t.Fatal(e)
	}
	group, e := os.Open(cg)
	if e != nil {
		t.Fatal(e)
	}
	defer group.Close()
	groupIdentity, _, e := ownershipObjectFD(int(group.Fd()))
	if e != nil {
		t.Fatal(e)
	}
	session := &persistentSession{processExited: true, jailfd: int(jail.Fd()), cg: cg, ownership: PersistentOwnership{Jail: jailIdentity, Cgroup: groupIdentity}}
	procs := filepath.Join(cg, "cgroup.procs")
	if e = os.WriteFile(procs, []byte("123\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e = session.shutdownFilesystems(); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("disk check reached before rejecting descendant writer", e)
	}
	if e = os.WriteFile(procs, nil, 0600); e != nil {
		t.Fatal(e)
	}
	child := filepath.Join(cg, "child")
	if e = os.Mkdir(child, 0700); e != nil {
		t.Fatal(e)
	}
	if _, _, e = session.shutdownFilesystems(); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("child cgroup accepted", e)
	}
	os.Remove(child)
	if _, _, e = session.shutdownFilesystems(); !os.IsNotExist(e) {
		t.Fatal("empty group should advance to absent disk open", e)
	}
	if e = os.Rename(cg, cg+".old"); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(cg, 0700); e != nil {
		t.Fatal(e)
	}
	if _, _, e = session.shutdownFilesystems(); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("replacement cgroup accepted", e)
	}
}

// No privileged workspace, durable writes or real guest required. The
// outstanding call only acknowledges its drain after the caller cancels.
func TestAuthorizedStopCancellationDuringGuestDrain(t *testing.T) {
	for _, kind := range []string{"file", "job", "exec"} {
		t.Run(kind, func(t *testing.T) {
			running := observationFixture()
			backend := &authorizedShutdownFake{}
			m := &PersistentManager{p: Profile{Workspace: t.TempDir()}, ctx: t.Context(), session: backend, active: running}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			draining, done := make(chan struct{}), make(chan struct{})
			drain := func() { close(draining) }
			switch kind {
			case "file":
				m.fileStreamCall = &fileStreamCall{cancel: drain, done: done}
			case "job":
				m.jobCalls = map[*guestJobCall]struct{}{{cancel: drain, done: done}: {}}
			case "exec":
				m.execActive = &guestExecActivity{cancel: drain, done: done}
			}
			go func() {
				select {
				case <-draining:
					cancel()
				case <-ctx.Done():
				}
				close(done)
			}()
			stopID := strings.Repeat("d", 32)
			got, err := m.StopAuthorized(ctx, running.OperationID, running.CommandSHA256, stopID)
			if !errors.Is(err, context.Canceled) || !reflect.DeepEqual(got, running) || !reflect.DeepEqual(m.active, running) {
				t.Fatalf("canceled drain changed active status or lost caller error: %v", err)
			}
			if m.fileStreamCall != nil || len(m.jobCalls) != 0 || m.execActive != nil || m.unfinishedShutdown || m.session != backend || backend.calls != 0 || backend.stops != 0 {
				t.Fatal("drain incomplete or shutdown started")
			}
			entries, err := os.ReadDir(m.p.Workspace)
			if err != nil || len(entries) != 0 {
				t.Fatal("unexpected shutdown publication", entries, err)
			}
			// A previous attempt that already started publishing intent must
			// still refuse replay, even when the new caller has canceled.
			m.unfinishedShutdown = true
			if _, err = m.StopAuthorized(ctx, running.OperationID, running.CommandSHA256, stopID); !errors.Is(err, ErrRecoveryRequired) || !m.unfinishedShutdown || backend.calls != 0 {
				t.Fatal("lost existing shutdown fence", err)
			}
		})
	}
}
