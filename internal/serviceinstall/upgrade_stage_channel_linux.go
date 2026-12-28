package serviceinstall

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

type stagePacket struct {
	Version             int
	Plan, Boot, Attempt string
	Sequence            uint64
	Operation           string
	From                uint64
	Until               string
	Value               string
}

func stageInstant(s string) (time.Time, bool) {
	at, err := time.Parse(time.RFC3339Nano, s)
	return at, err == nil && !at.IsZero() && at.UTC().Format(time.RFC3339Nano) == s
}

func parseStageRequest(raw []byte, reviewed, boot, attempt string, seq uint64, limit time.Time) (stagePacket, time.Time, error) {
	return decodeStageRequest(raw, reviewed, boot, attempt, seq, limit, false)
}

// Only a rollback after candidate startup uses the full packet budget.
// The observer also checks which branch owns each shared sequence number.
const lastStageSequence = 14

func stageOperation(seq uint64, op string, probe bool) bool {
	if probe {
		return seq == 1 && op == "probe"
	}
	switch seq {
	case 1:
		return op == "begin"
	case 2:
		return op == "plan"
	case 3, 4, 5, 6, 7, 8:
		return op == upgradegrant.CompletedStages()[seq-3]
	case 9:
		return op == "swapped" || op == "rollback_intent"
	case 10:
		return op == "candidate" || op == "boundary"
	case 11:
		return op == "helper_started" || op == "release"
	case 12:
		return op == "forward" || op == "rollback_intent"
	case 13:
		return op == "boundary"
	case lastStageSequence:
		return op == "release"
	}
	return false
}

// The CLI check can only exchange one probe. It cannot start a real
// observation or obtain any evidence from an installed stage server.
func decodeStageRequest(raw []byte, reviewed, boot, attempt string, seq uint64, limit time.Time, probe bool) (stagePacket, time.Time, error) {
	var p stagePacket
	if len(raw) <= stagePacketLimit && canonicalUpgradeRecord(string(raw), &p) && p.Version == 1 && p.Value == "" &&
		validHash(reviewed) && p.Plan == reviewed && fsidentity.ValidUUID(boot) && p.Boot == boot &&
		upgradeID.MatchString(p.Attempt) && p.Attempt != "00000000000000000000000000000000" &&
		p.Sequence == seq && stageOperation(seq, p.Operation, probe) &&
		((seq == 1 && attempt == "") || (seq > 1 && attempt == p.Attempt)) && (p.From != 0) == (p.Operation == "release") {
		until, ok := stageInstant(p.Until)
		if ok && time.Now().Before(until) && !until.After(limit) {
			return p, until, nil
		}
	}
	return stagePacket{}, time.Time{}, ErrRecoveryRequired
}

func (p stagePacket) response(raw []byte) (string, error) {
	var q stagePacket
	if len(raw) > stagePacketLimit || !canonicalUpgradeRecord(string(raw), &q) {
		return "", ErrRecoveryRequired
	}
	v := q.Value
	q.Value = ""
	if p != q {
		return "", ErrRecoveryRequired
	}
	var ok bool
	switch p.Operation {
	case "begin":
		ok = validHash(v)
	case "probe", "release", "forward":
		ok = v == "ok"
	case "candidate", "boundary":
		n, e := strconv.ParseUint(v, 10, 64)
		ok = e == nil && n > 0 && strconv.FormatUint(n, 10) == v
	default:
		_, ok = stageInstant(v)
	}
	if !ok {
		return "", ErrRecoveryRequired
	}
	return v, nil
}

// The launcher retains the child until this returns. A pidfd alone
// cannot detect exec, and the socket creator is not the packet sender.
func serveStagePackets(ctx context.Context, socket *os.File, pid int, image upgradeJournalStamp, reviewed, boot string, handle func(context.Context, string, uint64) (string, error)) error {
	return serveStageSession(ctx, socket, pid, image, reviewed, boot, false, handle)
}

func serveStageProbe(ctx context.Context, socket *os.File, pid int, image upgradeJournalStamp, reviewed, boot string) error {
	return serveStageSession(ctx, socket, pid, image, reviewed, boot, true, func(step context.Context, op string, from uint64) (string, error) {
		if op != "probe" || from != 0 || !stagePeerLive(step) {
			return "", ErrRecoveryRequired
		}
		return "ok", nil
	})
}

func serveStageSession(ctx context.Context, socket *os.File, pid int, image upgradeJournalStamp, reviewed, boot string, probe bool, handle func(context.Context, string, uint64) (string, error)) error {
	limit, ok := supervisorDeadline(ctx, reviewed, boot)
	if !ok || pid <= 1 || pid == os.Getpid() || handle == nil {
		return ErrRecoveryRequired
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer unix.Close(fd)
	live := func() bool {
		var parent, child unix.Stat_t
		n, e := supervisorPoll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, unix.Poll)
		return e == nil && n == 0 && unix.Stat("/proc/self/exe", &parent) == nil && interruptedStamp(parent) == image &&
			unix.Stat("/proc/"+strconv.Itoa(pid)+"/exe", &child) == nil && interruptedStamp(child) == image && !upgradeReviewExpired(ctx)
	}
	attempt := ""
	for seq := uint64(1); seq <= lastStageSequence; seq++ {
		raw, err := stageReceive(ctx, socket, pid)
		if err != nil || !live() {
			return ErrRecoveryRequired
		}
		p, until, err := decodeStageRequest(raw, reviewed, boot, attempt, seq, limit, probe)
		if err != nil {
			return ErrRecoveryRequired
		}
		attempt = p.Attempt
		step, cancel := context.WithDeadline(ctx, until)
		value, err := handle(context.WithValue(step, stagePeerKey{}, live), p.Operation, p.From)
		p.Value = value
		reply, encodeErr := json.Marshal(p)
		failed := err != nil || encodeErr != nil || !live() || stageSend(step, socket, reply) != nil
		cancel()
		if failed {
			return ErrRecoveryRequired
		}
		if probe || p.Operation == "release" || p.Operation == "forward" {
			return nil
		}
	}
	return ErrRecoveryRequired
}

type stagePeerKey struct{}

func stagePeerLive(ctx context.Context) bool {
	if upgradeReviewExpired(ctx) {
		return false
	}
	live, ok := ctx.Value(stagePeerKey{}).(func() bool)
	return !ok || live()
}

type stageClient struct {
	local                   *stageObserver
	last                    string
	terminal                bool
	mu                      sync.Mutex
	failed                  atomic.Bool
	socket                  *os.File
	supervisor              *upgradeSupervisor
	reviewed, boot, attempt string
	seq                     uint64
	limit                   time.Time
}

// Inspect all inherited descriptors before consuming any of them.
func separateStageFiles(files ...*os.File) bool {
	seen := make(map[[2]uint64]bool)
	for _, f := range files {
		if f == nil {
			return false
		}
		fd := int(f.Fd())
		var st unix.Stat_t
		if fd < 3 || unix.Fstat(fd, &st) != nil {
			return false
		}
		if _, err := unix.FcntlInt(f.Fd(), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
			return false
		}
		key := [2]uint64{uint64(st.Dev), st.Ino}
		if seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

func newStageClient(ctx context.Context, stage *os.File, s *upgradeSupervisor, reviewed, boot string) (*stageClient, error) {
	socket := consumeSupervisorSocket(stage)
	if socket == nil {
		return nil, ErrRecoveryRequired
	}
	limit, valid := supervisorDeadline(ctx, reviewed, boot)
	c := &stageClient{socket: socket, supervisor: s, reviewed: reviewed, boot: boot, limit: limit}
	if !valid || !c.initialPeer(ctx) {
		socket.Close()
		return nil, ErrRecoveryRequired
	}
	var id [16]byte
	rand.Read(id[:])
	c.attempt = hex.EncodeToString(id[:])
	return c, nil
}

// Only the installer sends first. Check again across local callbacks
// before admitting DATA access. SO_PEERCRED alone survives disconnect.
func (c *stageClient) initialPeer(ctx context.Context) bool {
	return c.seq == 0 && c.idlePeer(ctx)
}

func (c *stageClient) idlePeer(ctx context.Context) bool {
	s := c.supervisor
	fd, ok := stageSocketFD(ctx, c.socket)
	if !ok || s == nil || s.image == (upgradeJournalStamp{}) || s.check(ctx) != nil {
		return false
	}
	peer, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || int(peer.Pid) != s.parent || peer.Uid != 0 || peer.Gid != 0 {
		return false
	}
	n, err := supervisorPoll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN | unix.POLLPRI | unix.POLLRDHUP}}, unix.Poll)
	return err == nil && n == 0 && !upgradeReviewExpired(ctx)
}

// The supervisor must remain connected and idle while the writer rechecks
// stopped services and transfers the fleet lease to the gated helper.
func (c *stageClient) dispatchLive(ctx context.Context, op string) bool {
	if !c.mu.TryLock() {
		c.failed.Store(true)
		return false
	}
	defer c.mu.Unlock()
	if c.last != op || c.terminal || c.failed.Load() || !c.idlePeer(ctx) ||
		!c.local.dispatchActive(ctx, op) || !c.idlePeer(ctx) || c.failed.Load() {
		c.failed.Store(true)
		return false
	}
	return true
}

func (c *stageClient) close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.socket == nil || c.socket.Close() != nil || c.failed.Load() || !c.terminal {
		return ErrRecoveryRequired
	}
	c.socket = nil
	return nil
}

func (c *stageClient) exchange(ctx context.Context, op string, from uint64) (string, error) {
	refuse := func() (string, error) { c.failed.Store(true); return "", ErrRecoveryRequired }
	if !c.mu.TryLock() {
		return refuse()
	}
	defer c.mu.Unlock()
	if !stageOperation(c.seq+1, op, op == "probe") || op == "probe" && c.local != nil || c.terminal || c.failed.Load() || c.socket == nil || c.supervisor.check(ctx) != nil {
		return refuse()
	}
	until, ok := ctx.Deadline()
	if !ok || until.After(c.limit) {
		return refuse()
	}
	c.seq++
	p := stagePacket{1, c.reviewed, c.boot, c.attempt, c.seq, op, from, until.UTC().Format(time.RFC3339Nano), ""}
	raw, e := json.Marshal(p)
	if e != nil || stageSend(ctx, c.socket, raw) != nil {
		return refuse()
	}
	reply, e := stageReceive(ctx, c.socket, c.supervisor.parent)
	if e != nil {
		return refuse()
	}
	v, e := p.response(reply)
	if e != nil || c.failed.Load() || c.supervisor.check(ctx) != nil {
		return refuse()
	}
	// Include parent liveness in each local scan, especially the last
	// check immediately before publishing a restored timeline.
	step := context.WithValue(ctx, stagePeerKey{}, func() bool { return c.supervisor.check(ctx) == nil })
	if c.local != nil && !c.local.confirmPacket(step, op, from, v) {
		c.local.fail()
		return refuse()
	}
	// A second request can fail TryLock during local confirmation. A
	// lost acknowledgement must not retract a release already published.
	if c.supervisor.check(ctx) != nil || c.failed.Load() {
		return refuse()
	}
	c.last = op
	c.terminal = op == "probe" || op == "release" || op == "forward"
	return v, nil
}

// Reopen the local journal and files while the writer is still paused.
// Only timestamps and the dispatch boundary come from the parent.
func (o *stageObserver) confirmPacket(ctx context.Context, op string, from uint64, value string) bool {
	switch op {
	case "begin":
		source := o.readySource.Load()
		return source != nil && source.digest == value && o.beginStages(ctx)
	case "candidate", "boundary":
		n, e := strconv.ParseUint(value, 10, 64)
		if e != nil || n == 0 {
			return false
		}
		got, e := o.boundaryAt(ctx, op, n)
		return e == nil && got == n
	case "release":
		return o.release(ctx, from) == nil
	case "forward":
		if !o.forwardStages(ctx) {
			return false
		}
		o.retire()
		return true
	default:
		at, ok := stageInstant(value)
		if !ok {
			return false
		}
		got, e := o.sampleAt(ctx, op, at)
		return e == nil && at.Equal(got)
	}
}

func (c *stageClient) begin(ctx context.Context, digest string) error {
	got, err := c.exchange(ctx, "begin", 0)
	if err != nil || !validHash(digest) || got != digest {
		c.failed.Store(true)
		return ErrRecoveryRequired
	}
	return nil
}
func (c *stageClient) sample(ctx context.Context, name string) (time.Time, error) {
	v, err := c.exchange(ctx, name, 0)
	if err != nil {
		return time.Time{}, err
	}
	at, ok := stageInstant(v)
	if !ok {
		return time.Time{}, ErrRecoveryRequired
	}
	return at, nil
}
func (c *stageClient) boundary(ctx context.Context) (uint64, error) {
	return c.startTime(ctx, "boundary")
}
func (c *stageClient) candidate(ctx context.Context) (uint64, error) {
	return c.startTime(ctx, "candidate")
}
func (c *stageClient) startTime(ctx context.Context, op string) (uint64, error) {
	v, err := c.exchange(ctx, op, 0)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(v, 10, 64)
}
func (c *stageClient) release(ctx context.Context, from uint64) error {
	_, err := c.exchange(ctx, "release", from)
	return err
}

func (c *stageClient) finishCandidate(ctx context.Context, from uint64) error {
	remaining := c.local.remainingCandidate(ctx, from)
	if remaining == 0 {
		c.failed.Store(true)
		return ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	_, err := c.exchange(step, "forward", 0)
	return err
}
