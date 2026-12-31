package serviceinstall

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Private to this test executable and the opted-in, isolated owner drill.
// Neither the installed launcher nor the comparison command can select it.
const writerWireCommand = "test-journal-writer-only"

var writerWireExec bool

const (
	writerWireRequest = "shapebox/test-journal-reserve/v1"
	writerWireReply   = "shapebox/test-journal-reserved/v1"
)

type writerWireQuestion struct {
	Domain, Ticket string
	PID            int
	Nonce          [16]byte
}

type writerWireAnswer struct {
	Domain, Question, At string
}

// No operation selector. The sole question carries a fresh challenge and
// compares public values. It cannot propose a path, key, time or stage.
func writerWireValid(raw, ticket []byte, pid int) bool {
	var q writerWireQuestion
	return len(raw) > 0 && len(raw) <= stagePacketLimit && len(ticket) > 0 && len(ticket) <= 128 &&
		pid > 1 && canonicalUpgradeRecord(string(raw), &q) && q.Domain == writerWireRequest &&
		q.Ticket == hash(ticket) && q.PID == pid && q.Nonce != ([16]byte{})
}

func writerWireTime(raw, question []byte) (time.Time, error) {
	var a writerWireAnswer
	if len(raw) <= stagePacketLimit && canonicalUpgradeRecord(string(raw), &a) &&
		a.Domain == writerWireReply && a.Question == hash(question) {
		if at, ok := stageInstant(a.At); ok {
			return at, nil
		}
	}
	return time.Time{}, ErrRecoveryRequired
}

// A diagnostic for the reaped PID. It is never a terminal or a receipt.
func writerWireObserved(ticket []byte, pid int, at time.Time) string {
	return "shapebox/test-journal-observed/v1\n" + hash(ticket) + "\n" +
		strconv.Itoa(pid) + "\n" + at.UTC().Format(time.RFC3339Nano) + "\n"
}

func writerWireIdle(ctx context.Context, socket *os.File) bool {
	fd, ok := stageSocketFD(ctx, socket)
	if !ok {
		return false
	}
	n, err := supervisorPoll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN | unix.POLLPRI | unix.POLLRDHUP}}, unix.Poll)
	return err == nil && n == 0 && !upgradeReviewExpired(ctx)
}

// After Wait, reject another request even if it arrived alongside EOF.
// With SO_PASSCRED an empty datagram also has ancillary data. Receive no
// rights and require a clean EOF, including no truncated control message.
func writerWireEnded(ctx context.Context, socket *os.File) bool {
	fd, ok := stageSocketFD(ctx, socket)
	if !ok {
		return false
	}
	var one [1]byte
	n, count, flags, _, err := unix.Recvmsg(fd, one[:], nil, unix.MSG_DONTWAIT|unix.MSG_CMSG_CLOEXEC)
	return err == nil && n == 0 && count == 0 && flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) == 0 && !upgradeReviewExpired(ctx)
}

func runWriterWireChild(t *testing.T, boot string) {
	if !writerWireExec {
		t.Fatal("journal child requires direct exec")
	}
	p := readBridgePublic(t)
	owner, stop := context.WithDeadline(t.Context(), p.Forward.Add(upgradeCleanupGrace))
	defer stop()
	step, cancel := context.WithDeadline(owner, p.Forward)
	defer cancel()
	v := writerTestInput(t, step, owner, make(chan struct{}), boot, true)
	arm := writerWireProtection(t, step, &v)
	permit := writerWireDecision(t, step, &v)
	journalOK(t, writerWireInherited(step, v, permit, arm))
}

func writerWireInherited(ctx context.Context, v writerIntentTransport, permit writerJournalPermit, arm func() error) (result error) {
	s := v.scope
	ticket := permit.ticket(ctx, v)
	if !writerWireExec || !writerJournalSandbox(s) || len(ticket) == 0 || len(ticket) > 128 ||
		os.Stdin.Fd() != 0 || os.Stdout.Fd() != 1 || !inheritedUpgradeFile(0, unix.S_IFIFO) || !inheritedUpgradeFile(1, unix.S_IFIFO) {
		return ErrRecoveryRequired
	}
	image, control, endpoint, err := takeUpgradeChildFiles(ctx)
	if err != nil {
		return ErrRecoveryRequired
	}
	pipes := installedChildPipes{input: os.Stdin, output: os.Stdout}
	if !pipes.separate(image, control, endpoint) {
		image.Close()
		control.Close()
		endpoint.Close()
		return ErrRecoveryRequired
	}
	defer pipes.input.Close()
	defer pipes.output.Close()
	supervisor, err := acceptUpgradeLauncher(ctx, image, control, s.reviewed, s.boot)
	if err != nil {
		endpoint.Close()
		return ErrRecoveryRequired
	}
	defer func() {
		if supervisor.Close() != nil || upgradeReviewExpired(ctx) {
			result = ErrRecoveryRequired
		}
	}()
	socket := consumeSupervisorSocket(endpoint)
	if socket == nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if socket.Close() != nil {
			result = ErrRecoveryRequired
		}
	}()
	check := func(step context.Context) error {
		fd, ok := stageSocketFD(step, socket)
		if !ok || supervisor.check(step) != nil || !writerWireIdle(step, socket) {
			return ErrRecoveryRequired
		}
		cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil || int(cred.Pid) != supervisor.parent || cred.Uid != 0 || cred.Gid != 0 {
			return ErrRecoveryRequired
		}
		return nil
	}
	if check(ctx) != nil || installedPipeIO(ctx, pipes.input, s.forward, unix.O_RDONLY, func(in *os.File) error {
		got, err := io.ReadAll(io.LimitReader(in, int64(len(ticket)+1)))
		if err != nil || !bytes.Equal(got, ticket) {
			return ErrRecoveryRequired
		}
		return nil
	}) != nil || check(ctx) != nil || arm() != nil || check(ctx) != nil {
		return ErrRecoveryRequired
	}
	pid := os.Getpid()
	asked := false
	reserve := func(step context.Context) (time.Time, error) {
		if asked || check(step) != nil {
			return time.Time{}, ErrRecoveryRequired
		}
		asked = true
		q := writerWireQuestion{Domain: writerWireRequest, Ticket: hash(ticket), PID: pid}
		rand.Read(q.Nonce[:])
		raw, err := json.Marshal(q)
		if err != nil || !writerWireValid(raw, ticket, pid) || stageSend(step, socket, raw) != nil {
			return time.Time{}, ErrRecoveryRequired
		}
		reply, err := stageReceive(step, socket, supervisor.parent)
		if err != nil || check(step) != nil {
			return time.Time{}, ErrRecoveryRequired
		}
		return writerWireTime(reply, raw)
	}
	at, err := writeWriterJournalChild(ctx, v, permit, ticket, writerJournalPeer{check: check, reserve: reserve})
	if err != nil || !asked || at.IsZero() || check(ctx) != nil {
		return ErrRecoveryRequired
	}
	raw := writerWireObserved(ticket, pid, at)
	if installedPipeIO(ctx, pipes.output, s.forward, unix.O_WRONLY, func(out *os.File) error {
		n, err := out.WriteString(raw)
		if err != nil || n != len(raw) {
			return ErrRecoveryRequired
		}
		return nil
	}) != nil || check(ctx) != nil {
		return ErrRecoveryRequired
	}
	return nil
}

func TestWriterWireFrames(t *testing.T) {
	ticket := []byte("test admission")
	q := writerWireQuestion{writerWireRequest, hash(ticket), 321, [16]byte{1}}
	raw := upgradeJSON(t, q)
	if !writerWireValid(raw, ticket, q.PID) || writerWireValid(raw, ticket, q.PID+1) ||
		writerWireValid(raw, []byte("probe"), q.PID) || writerWireValid(append(raw, '\n'), ticket, q.PID) {
		t.Fatal("wrong journal question binding")
	}
	at := time.Date(2026, 12, 30, 0, 0, 0, 123, time.UTC)
	a := writerWireAnswer{writerWireReply, hash(raw), at.Format(time.RFC3339Nano)}
	reply := upgradeJSON(t, a)
	if got, err := writerWireTime(reply, raw); err != nil || got != at || writerWireValid(reply, ticket, q.PID) {
		t.Fatal("wrong timestamp direction")
	}
	second := q
	second.Nonce[0]++
	if _, err := writerWireTime(reply, upgradeJSON(t, second)); err != ErrRecoveryRequired {
		t.Fatal("accepted a response for a prior request")
	}
	for _, altered := range []writerWireQuestion{
		{"probe", q.Ticket, q.PID, q.Nonce}, {"staged", q.Ticket, q.PID, q.Nonce},
		{q.Domain, q.Ticket, q.PID, [16]byte{}},
	} {
		if writerWireValid(upgradeJSON(t, altered), ticket, q.PID) {
			t.Fatal("accepted an unrelated operation or empty challenge")
		}
	}
	for _, altered := range [][]byte{
		raw, append(reply, 0), upgradeJSON(t, writerWireAnswer{"intent", a.Question, a.At}),
		upgradeJSON(t, writerWireAnswer{a.Domain, a.Question, "2026-12-30T00:00:00+00:00"}),
	} {
		if _, err := writerWireTime(altered, raw); err != ErrRecoveryRequired {
			t.Fatal("accepted an invalid timestamp frame")
		}
	}
}

// Credentialled sequenced-packet EOF must be distinguishable from a
// queued second request and from a still-open inherited descriptor.
func TestWriterWireClosure(t *testing.T) {
	for _, extra := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		server, child, err := newStageSocketPair()
		journalOK(t, err)
		defer server.Close()
		defer child.Close()
		if !writerWireIdle(ctx, server) || writerWireEnded(ctx, server) {
			t.Fatal("accepted a live descriptor as EOF")
		}
		if extra {
			journalOK(t, stageSend(ctx, child, []byte("duplicate")))
			if writerWireIdle(ctx, server) {
				t.Fatal("missed a second packet")
			}
		}
		journalOK(t, child.Close())
		if writerWireEnded(ctx, server) == extra {
			t.Fatal("wrong journal EOF decision")
		}
	}
}
