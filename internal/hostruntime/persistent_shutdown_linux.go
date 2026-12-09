//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/guestprotocol"
	"golang.org/x/sys/unix"
)

// These methods run under the lifecycle mutex. Only this waiter reaps the
// owned child, and no exited process is subsequently signaled by Stop.
func (s *persistentSession) beginOwnedWait() {
	if s.done == nil || s.waitStarted {
		return
	}
	s.waitStarted = true
	go func() { s.done <- s.command.Wait(); close(s.done) }()
}
func (s *persistentSession) observeOwnedExit(duration time.Duration) bool {
	if s.processExited {
		return true
	}
	if s.done == nil {
		return false
	}
	record := func(e error) { s.processExited = true; s.processWaitErr = e }
	if duration <= 0 {
		select {
		case e := <-s.done:
			record(e)
			return true
		default:
			return false
		}
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case e := <-s.done:
		record(e)
		return true
	case <-timer.C:
		return false
	}
}
func (s *persistentSession) shutdownExitEvidence(e *ShutdownEvidence) {
	e.ProcessExited = s.processExited
	if s.command != nil && s.command.ProcessState != nil {
		code := s.command.ProcessState.ExitCode()
		e.ExitCode = &code
	}
}
func (s *persistentSession) Shutdown(ctx context.Context, e ShutdownEvidence, record func(string, ShutdownEvidence) error) (ShutdownEvidence, error) {
	if s.stopped || s.done == nil || s.command == nil || s.pidfd < 0 || e.StartOperationID != s.id || e.StartCommandSHA256 != s.ownership.CommandSHA256 || e.GuestBootID != s.evidence.GuestBootID {
		return e, ErrRecoveryRequired
	}
	s.beginOwnedWait()
	if s.observeOwnedExit(0) {
		e.Outcome = "unconfirmed_exit"
		s.shutdownExitEvidence(&e)
		return e, s.Stop()
	}
	// The readiness probe and shutdown ACK use the exact live owner's socket.
	s.exitRequested = true
	requestCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	next, protocolErr := shutdownProtocol(requestCtx, e, s.Exec, record)
	e = next
	if errors.Is(protocolErr, errShutdownJournal) {
		cancel()
		return e, errors.Join(protocolErr, s.Stop())
	}
	cancel()
	// Even a lost ACK may have initiated shutdown. Observe a bounded exit before
	// escalating; it cannot earn guest-confirmed or filesystem-clean provenance.
	waitCtx, waitCancel := context.WithTimeout(ctx, 15*time.Second)
	defer waitCancel()
	select {
	case err := <-s.done:
		s.processExited = true
		s.processWaitErr = err
	case <-waitCtx.Done():
	}
	if !s.processExited {
		e.Outcome = "unconfirmed_exit"
		journalErr := record("fallback", e)
		// A failed provenance write cannot abandon this helper-owned process. The
		// manager retains uncertainty rather than publishing a successful stop.
		cleanupErr := s.Stop()
		s.shutdownExitEvidence(&e)
		e.Forced = s.forceSignalRequested
		if e.Forced {
			e.Outcome = "forced_termination"
		}
		return e, errors.Join(journalErr, cleanupErr)
	}
	s.shutdownExitEvidence(&e)
	e.Outcome = "unconfirmed_exit"
	if !s.forceSignalRequested && s.processWaitErr == nil && e.ExitCode != nil && *e.ExitCode == 0 && e.GuestAccepted && e.GuestDrained && e.GuestSynced {
		e.Outcome = "guest_shutdown_observed"
		// Failure/unsupported filesystem leaves explicit unconfirmed filesystem
		// evidence, while process cleanup and retained-disk accounting still proceed.
		root, data, err := s.shutdownFilesystems()
		if err == nil {
			e.RootFilesystem = &root
			e.DataFilesystem = &data
		}
	}
	return e, s.Stop()
}
func (s *persistentSession) shutdownFilesystems() (FilesystemCleanEvidence, FilesystemCleanEvidence, error) {
	var zero FilesystemCleanEvidence
	if !s.processExited || s.processWaitErr != nil || s.jailfd < 0 {
		return zero, zero, ErrRecoveryRequired
	}
	group, st, err := recoveryOpen(s.cg, s.ownership.Cgroup, true, false)
	if err != nil {
		return zero, zero, err
	}
	defer group.Close()
	if st.Uid != 0 || st.Mode&0022 != 0 {
		return zero, zero, ErrRecoveryRequired
	}
	// An exited leader does not exclude descendant disk writers. Prove the
	// exact sealed group empty (including child groups) before reading disks.
	if err = recoveryEmptyCgroup(group); err != nil {
		return zero, zero, err
	}
	jail, _, err := ownershipObjectFD(s.jailfd)
	if err != nil || jail != s.ownership.Jail {
		return zero, zero, ErrRecoveryRequired
	}
	var proofs [2]FilesystemCleanEvidence
	for i, item := range []struct {
		name     string
		identity ObjectIdentity
		size     int64
	}{{"root.ext4", s.ownership.RootDisk, s.ownership.RootSize}, {"data.ext4", s.ownership.DataDisk, s.ownership.DataSize}} {
		fd, err := unix.Openat(s.jailfd, item.name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return zero, zero, err
		}
		file := os.NewFile(uintptr(fd), item.name)
		identity, st, err := ownershipObjectFD(fd)
		if err != nil || identity != item.identity || st.Size != item.size || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Nlink != 1 || st.Uid != s.p.UID || st.Gid != s.p.GID {
			file.Close()
			return zero, zero, ErrRecoveryRequired
		}
		err = file.Sync()
		if err == nil {
			proofs[i], err = verifyOfflineExt4(file)
		}
		file.Close()
		if err != nil {
			return zero, zero, err
		}
	}
	if err = recoveryEmptyCgroup(group); err != nil {
		return zero, zero, err
	}
	return proofs[0], proofs[1], nil
}

var errShutdownJournal = errors.New("shutdown provenance journal failed")

func shutdownProtocol(requestCtx context.Context, e ShutdownEvidence, exchange func(context.Context, guestprotocol.Request) (guestprotocol.Response, error), record func(string, ShutdownEvidence) error) (ShutdownEvidence, error) {
	ready, probeErr := exchange(requestCtx, guestprotocol.Request{Version: 1, ID: e.StopOperationID, Op: "ready"})
	capable := false
	for _, capability := range ready.Capabilities {
		if capability == guestprotocol.ShutdownCapability {
			capable = true
		}
	}
	if probeErr == nil && ready.Version == 1 && ready.ID == e.StopOperationID && ready.Error == "" && capable && ready.ShutdownBootID == e.GuestBootID && operationPattern.MatchString(ready.PTYAgentEpoch) && ready.Exec == nil && ready.File == nil && ready.PTY == nil && ready.Discover == nil && ready.Clock == nil && ready.Shutdown == nil {
		request := guestprotocol.ShutdownRequest{Version: 1, StopOperationID: e.StopOperationID, StartOperationID: e.StartOperationID, StartCommandSHA256: e.StartCommandSHA256, GuestBootID: e.GuestBootID, AgentEpoch: ready.PTYAgentEpoch}
		if request.Valid() {
			e.AgentEpoch = request.AgentEpoch
			e.RequestSHA256 = request.SHA256()
			if err := record("request", e); err != nil {
				return e, errors.Join(errShutdownJournal, err)
			}
			response, err := exchange(requestCtx, guestprotocol.Request{Version: 1, ID: e.StopOperationID, Op: "shutdown", Shutdown: &request})
			if err == nil && response.Version == 1 && response.ID == e.StopOperationID && response.Error == "" && response.Shutdown != nil && response.Exec == nil && response.File == nil && response.PTY == nil && response.Discover == nil && response.Clock == nil && len(response.Capabilities) == 0 && response.PTYAgentEpoch == "" && response.ShutdownBootID == "" && response.Shutdown.ValidateFor(request) == nil {
				e.GuestAccepted = true
				e.GuestDrained = true
				e.GuestSynced = true
			}
		}
	}
	return e, nil
}
