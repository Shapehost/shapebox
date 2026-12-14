//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestpty"
	"golang.org/x/sys/unix"
)

type ptyTestClient struct {
	m                *PTYManager
	identity         guestpty.Identity
	lease            string
	sequence, cursor uint64
}

func ptyTestManager(t *testing.T) *PTYManager {
	t.Helper()
	m, err := ptyTestManagerFactory(t)(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return m
}
func ptyTestOpen(t *testing.T, m *PTYManager, spec guestpty.OpenSpec) *ptyTestClient {
	t.Helper()
	session, err := ptyToken()
	if err != nil {
		t.Fatal(err)
	}
	open, err := ptyToken()
	if err != nil {
		t.Fatal(err)
	}
	identity := guestpty.Identity{SessionID: session, OpenID: open, ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("5", 64), NodeID: "lab", NodeGenerationSHA256: strings.Repeat("6", 64), MachineGeneration: 1, AssignmentEpoch: 1, AgentEpoch: m.Epoch()}
	c := &ptyTestClient{m: m, identity: identity}
	q := guestpty.Request{Version: 1, Op: "open", Identity: identity, Open: &spec}
	r := ptyChecked(t, m, q)
	if r.Status != "running" || r.WriterLease == "" {
		t.Fatalf("PTY open: %+v", r)
	}
	c.lease = r.WriterLease
	return c
}
func ptySpec() guestpty.OpenSpec {
	return guestpty.OpenSpec{Rows: 24, Cols: 80, IdleTimeoutMS: 30000, MaxLifetimeMS: 60000}
}
func ptyChecked(t *testing.T, m *PTYManager, q guestpty.Request) guestpty.Result {
	t.Helper()
	r := m.Handle(context.Background(), q)
	if err := r.ValidateFor(q); err != nil {
		t.Fatalf("invalid PTY response op=%s: %+v", q.Op, r)
	}
	return r
}
func (c *ptyTestClient) request(op string) guestpty.Request {
	return guestpty.Request{Version: 1, Op: op, Identity: c.identity}
}
func (c *ptyTestClient) input(t *testing.T, text string) (guestpty.Request, guestpty.Result) {
	t.Helper()
	c.sequence++
	q := c.request("input")
	q.WriterLease = c.lease
	q.Sequence = c.sequence
	q.Data = []byte(text)
	r := ptyChecked(t, c.m, q)
	if r.Status != "running" {
		t.Fatalf("PTY input: %+v", r)
	}
	return q, r
}
func (c *ptyTestClient) until(t *testing.T, wanted string) []byte {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var all []byte
	for time.Now().Before(deadline) {
		q := c.request("read")
		q.Cursor = c.cursor
		q.MaxBytes = guestpty.MaxReadBytes
		r := ptyChecked(t, c.m, q)
		if r.Status == "gap" {
			t.Fatal("unexpected retained output gap")
		}
		if r.Status == "unknown" || r.Status == "rejected" {
			t.Fatalf("PTY read failed: %+v", r)
		}
		c.cursor = r.NextOffset
		all = append(all, r.Data...)
		if bytes.Contains(all, []byte(wanted)) {
			return all
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("PTY output did not contain expected marker %q", wanted)
	return nil
}
func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }

func TestPTYReconnectRetainsCwdAndInputRetryHasOneSideEffect(t *testing.T) {
	m := ptyTestManager(t)
	c := ptyTestOpen(t, m, ptySpec())
	directory := t.TempDir()
	counter := filepath.Join(directory, "counter")
	// Request cancellation/disconnection is independent of manager lifetime.
	requestCtx, cancel := context.WithCancel(context.Background())
	cancel()
	rejected := c.request("inspect")
	r := m.Handle(requestCtx, rejected)
	if r.ValidateFor(rejected) != nil || r.ErrorCode != "interrupted" {
		t.Fatal("request cancellation response invalid")
	}
	c.input(t, "cd "+shellQuote(directory)+"; LOCAL_SESSION=retained; printf 'CWD:%s\\n' \"$PWD\"\n")
	c.until(t, "CWD:"+directory)
	q, first := c.input(t, "printf x >> "+shellQuote(counter)+"; printf 'ONCE-%s\\n' done\n")
	c.until(t, "ONCE-done")
	replay := ptyChecked(t, m, q)
	if !reflect.DeepEqual(first, replay) {
		t.Fatal("input retry changed result")
	}
	content, err := os.ReadFile(counter)
	if err != nil || string(content) != "x" {
		t.Fatal("input retry repeated side effect")
	}
	c.input(t, "printf 'REATTACHED:%s:%s\\n' \"$PWD\" \"$LOCAL_SESSION\"\n")
	c.until(t, "REATTACHED:"+directory+":retained")
	stale := ptyChecked(t, m, q)
	if stale.Status != "rejected" || stale.ErrorCode != "sequence_too_old" {
		t.Fatal("older input replay was resent")
	}
	changed := q
	changed.Sequence = c.sequence
	changed.Data = []byte("printf wrong\n")
	if r = ptyChecked(t, m, changed); r.ErrorCode != "conflict" {
		t.Fatal("changed sequence accepted")
	}
	skipped := q
	skipped.Sequence = c.sequence + 2
	if r = ptyChecked(t, m, skipped); r.ErrorCode != "sequence_gap" {
		t.Fatal("skipped sequence accepted")
	}
	lease := q
	lease.Sequence = c.sequence + 1
	lease.WriterLease = strings.Repeat("0", 32)
	if r = ptyChecked(t, m, lease); r.ErrorCode != "lease_mismatch" {
		t.Fatal("foreign writer lease accepted")
	}
}

func TestPTYResizeAndSessionIsolation(t *testing.T) {
	m := ptyTestManager(t)
	one := ptyTestOpen(t, m, ptySpec())
	two := ptyTestOpen(t, m, ptySpec())
	one.input(t, "LOCAL_ONLY=private; printf 'FIRST-%s\\n' ready\n")
	one.until(t, "FIRST-ready")
	two.input(t, "printf 'SECOND-%s\\n' \"${LOCAL_ONLY-unset}\"\n")
	two.until(t, "SECOND-unset")
	one.sequence++
	q := one.request("resize")
	q.WriterLease = one.lease
	q.Sequence = one.sequence
	q.Rows = 37
	q.Cols = 101
	resize := ptyChecked(t, m, q)
	if resize.Rows != 37 || resize.Cols != 101 {
		t.Fatal("geometry was not retained")
	}
	if retry := ptyChecked(t, m, q); !reflect.DeepEqual(resize, retry) {
		t.Fatal("resize retry changed")
	}
	one.input(t, "printf 'SIZE:'; stty size\n")
	one.until(t, "SIZE:37 101")
	closeResult := ptyChecked(t, m, one.request("close"))
	if !closeResult.Closed {
		t.Fatal("close incomplete")
	}
	two.input(t, "printf 'SURVIVOR-%s\\n' alive\n")
	two.until(t, "SURVIVOR-alive")
	foreign := two.request("inspect")
	foreign.Identity.ProjectID = strings.Repeat("f", 32)
	if r := ptyChecked(t, m, foreign); r.ErrorCode != "conflict" {
		t.Fatal("cross-identity session accepted")
	}
	epoch := two.request("inspect")
	epoch.Identity.AgentEpoch = strings.Repeat("0", 32)
	if r := ptyChecked(t, m, epoch); r.ErrorCode != "stale_epoch" {
		t.Fatal("previous agent epoch adopted")
	}
}

func TestPTYNoisyOutputHasBoundedRingAndExplicitGap(t *testing.T) {
	m := ptyTestManager(t)
	c := ptyTestOpen(t, m, ptySpec())
	c.input(t, "head -c 1200000 /dev/zero; printf 'NOISE-%s\\n' done\n")
	deadline := time.Now().Add(5 * time.Second)
	var tail guestpty.Result
	for time.Now().Before(deadline) {
		tail = ptyChecked(t, m, c.request("inspect"))
		if tail.NextOffset > guestpty.MaxOutputBytes+1000 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if tail.NextOffset <= guestpty.MaxOutputBytes {
		t.Fatal("noisy output did not wrap")
	}
	if tail.NextOffset-tail.FirstOffset > guestpty.MaxOutputBytes {
		t.Fatal("ring exceeded bound")
	}
	q := c.request("read")
	q.MaxBytes = guestpty.MaxReadBytes
	gap := ptyChecked(t, m, q)
	if gap.Status != "gap" || gap.FirstOffset == 0 || gap.NextOffset != gap.FirstOffset {
		t.Fatal("old cursor silently advanced")
	}
	// Pause the noisy command by waiting for its final marker in the retained tail.
	// Retry a gap explicitly if the writer advances between inspect and read.
	deadline = time.Now().Add(5 * time.Second)
	var data []byte
	for time.Now().Before(deadline) {
		q.Cursor = gap.FirstOffset
		r := ptyChecked(t, m, q)
		if r.Status == "gap" {
			gap = r
			continue
		}
		if len(r.Data) > guestpty.MaxReadBytes || r.NextOffset != q.Cursor+uint64(len(r.Data)) {
			t.Fatal("read skipped retained output")
		}
		data = r.Data
		break
	}
	if len(data) == 0 {
		t.Fatal("retained output empty")
	}
	m.mu.Lock()
	s := m.sessions[c.identity.SessionID]
	m.mu.Unlock()
	s.mu.Lock()
	size := len(s.buf)
	s.mu.Unlock()
	if size != guestpty.MaxOutputBytes {
		t.Fatal("unexpected output allocation")
	}
}

func TestPTYSessionLimitAndOpenIdentityReplay(t *testing.T) {
	m := ptyTestManager(t)
	clients := make([]*ptyTestClient, 0, 4)
	for i := 0; i < 4; i++ {
		clients = append(clients, ptyTestOpen(t, m, ptySpec()))
	}
	original := clients[0]
	spec := ptySpec()
	q := original.request("open")
	q.Open = &spec
	replay := ptyChecked(t, m, q)
	if replay.WriterLease != original.lease {
		t.Fatal("open replay replaced session")
	}
	q.Identity.SessionID = strings.Repeat("e", 32)
	q.Identity.OpenID = strings.Repeat("f", 32)
	if r := ptyChecked(t, m, q); r.ErrorCode != "session_limit" {
		t.Fatal("session capacity exceeded")
	}
	q.Identity.OpenID = original.identity.OpenID
	if r := ptyChecked(t, m, q); r.ErrorCode != "conflict" {
		t.Fatal("open ID reused for new session")
	}
}

func TestPTYClosedOutputEvictionKeepsFourBufferBound(t *testing.T) {
	m := ptyTestManager(t)
	first := ptyTestOpen(t, m, ptySpec())
	first.input(t, "printf 'RETAINED-%s\\n' output\n")
	first.until(t, "RETAINED-output")
	for i := 0; i < 3; i++ {
		ptyTestOpen(t, m, ptySpec())
	}
	if r := ptyChecked(t, m, first.request("close")); !r.Closed {
		t.Fatal("old session not closed")
	}
	ptyTestOpen(t, m, ptySpec())
	q := first.request("read")
	q.MaxBytes = guestpty.MaxReadBytes
	if r := ptyChecked(t, m, q); r.Status != "gap" || len(r.Data) != 0 {
		t.Fatal("evicted output did not produce explicit gap")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	total := 0
	for _, s := range m.sessions {
		s.mu.Lock()
		total += len(s.buf)
		s.mu.Unlock()
	}
	if total > guestpty.MaxSessions*guestpty.MaxOutputBytes {
		t.Fatal("closed sessions leaked output allocation")
	}
}

func TestPTYIdleAndAbsoluteExpiryStopSessions(t *testing.T) {
	for _, kind := range []string{"idle", "absolute"} {
		t.Run(kind, func(t *testing.T) {
			m := ptyTestManager(t)
			spec := ptySpec()
			spec.IdleTimeoutMS = 1000
			spec.MaxLifetimeMS = 2000
			if kind == "absolute" {
				spec.MaxLifetimeMS = 1000
			}
			c := ptyTestOpen(t, m, spec)
			c.input(t, "printf 'TTL-%s\\n' ready\n")
			c.until(t, "TTL-ready")
			m.mu.Lock()
			s := m.sessions[c.identity.SessionID]
			m.mu.Unlock()
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				if kind == "absolute" {
					q := c.request("read")
					q.Cursor = c.cursor
					q.MaxBytes = guestpty.MaxReadBytes
					r := ptyChecked(t, m, q)
					if r.Status == "running" {
						c.cursor = r.NextOffset
					}
				}
				select {
				case <-s.done:
					goto finished
				default:
				}
				time.Sleep(50 * time.Millisecond)
			}
			t.Fatal("session survived finite lifetime")
		finished:
			r := ptyChecked(t, m, c.request("inspect"))
			if !r.Closed {
				t.Fatal("expired session not closed")
			}
			open := c.request("open")
			open.Open = &spec
			r = ptyChecked(t, m, open)
			if r.WriterLease != "" || !r.Closed {
				t.Fatal("expired open recreated process")
			}
		})
	}
}

func TestPTYCloseReapsOriginalProcessGroup(t *testing.T) {
	m := ptyTestManager(t)
	c := ptyTestOpen(t, m, ptySpec())
	pidfile := filepath.Join(t.TempDir(), "child.pid")
	c.input(t, "set +m; sleep 30 & printf '%s' \"$!\" > "+shellQuote(pidfile)+"; printf 'CHILD-%s\\n' ready\n")
	c.until(t, "CHILD-ready")
	raw, err := os.ReadFile(pidfile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(raw))
	if err != nil || pid < 2 {
		t.Fatal("invalid child PID")
	}
	if r := ptyChecked(t, m, c.request("close")); !r.Closed {
		t.Fatal("close did not finish")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		raw, err = os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if os.IsNotExist(err) {
			return
		}
		if err == nil {
			end := strings.LastIndex(string(raw), ") ")
			if end >= 0 && strings.HasPrefix(string(raw)[end+2:], "Z ") {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("ordinary child in original process group survived")
}

func TestPTYUnknownResponsesAndAbsoluteExpiryNeverExposeBytes(t *testing.T) {
	m := ptyTestManager(t)
	c := ptyTestOpen(t, m, ptySpec())
	c.input(t, "printf 'SECRET-%s\\n' terminal\n")
	c.until(t, "SECRET-terminal")
	m.mu.Lock()
	s := m.sessions[c.identity.SessionID]
	m.mu.Unlock()
	s.mu.Lock()
	s.created = time.Now().Add(-time.Hour)
	s.mu.Unlock()
	q := c.request("read")
	q.MaxBytes = guestpty.MaxReadBytes
	r := ptyChecked(t, m, q)
	if len(r.Data) != 0 {
		t.Fatal("absolute expiry exposed old output")
	}
	s.mu.Lock()
	if len(s.buf) != 0 {
		t.Error("absolute expiry waited for maintenance tick")
	}
	s.mu.Unlock()
	// A synthetic stuck cleanup exercises the bounded UNKNOWN path without an
	// unkillable live process. Its tombstone is released before manager cleanup.
	identity := c.identity
	identity.SessionID = strings.Repeat("b", 32)
	identity.OpenID = strings.Repeat("c", 32)
	fake := &ptySession{identity: identity, spec: ptySpec(), created: time.Now(), timeUsed: time.Now(), stop: make(chan struct{}), done: make(chan struct{}), rows: 24, cols: 80}
	m.mu.Lock()
	m.sessions[identity.SessionID] = fake
	m.mu.Unlock()
	defer close(fake.done)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	closeQ := guestpty.Request{Version: 1, Op: "close", Identity: identity}
	out := m.Handle(ctx, closeQ)
	if out.ValidateFor(closeQ) != nil || out.Status != "unknown" || out.ErrorCode != "interrupted" {
		t.Fatal("invalid bounded close uncertainty")
	}
	fake.mu.Lock()
	fake.cleanupError = true
	fake.mu.Unlock()
	inspect := guestpty.Request{Version: 1, Op: "inspect", Identity: identity}
	out = ptyChecked(t, m, inspect)
	if out.Status != "unknown" || out.ErrorCode != "io_failed" {
		t.Fatal("cleanup failure hidden")
	}
	fake.mu.Lock()
	fake.cleanupError = false
	fake.mu.Unlock()
}

// A closed process is retained as an epoch tombstone, not adopted by PID.
func TestPTYExitedLeaderIsReapedWithoutRecreation(t *testing.T) {
	m := ptyTestManager(t)
	c := ptyTestOpen(t, m, ptySpec())
	c.input(t, "exit 7\n")
	m.mu.Lock()
	s := m.sessions[c.identity.SessionID]
	m.mu.Unlock()
	select {
	case <-s.done:
	case <-time.After(2 * time.Second):
		t.Fatal("leader not reaped")
	}
	r := ptyChecked(t, m, c.request("inspect"))
	if r.Status != "exited" || r.ExitCode == nil || *r.ExitCode != 7 {
		t.Fatalf("exit status lost: %+v", r)
	}
	spec := ptySpec()
	q := c.request("open")
	q.Open = &spec
	r = ptyChecked(t, m, q)
	if r.Status != "exited" || r.WriterLease != "" {
		t.Fatal("open replay respawned exited shell")
	}
	if err := unix.Kill(s.cmd.Process.Pid, 0); err != unix.ESRCH {
		t.Fatal("leader PID still exists after Wait")
	}
}

// A browser may lose a resize acknowledgement, reconnect, replay that
// exact resize and then send the new fitted size. Check the real shell
// rather than relying solely on the geometry stored by the manager.
func TestPTYResizeReattachAndExit(t *testing.T) {
	m := ptyTestManager(t)
	spec := ptySpec()
	c := ptyTestOpen(t, m, spec)
	c.input(t, "LOCAL_ONLY=retained; printf 'SHELL-%s\\n' ready\n")
	c.until(t, "SHELL-ready")
	q := c.request("resize")
	c.sequence++
	q.Sequence, q.WriterLease, q.Rows, q.Cols = c.sequence, c.lease, 31, 91
	first := ptyChecked(t, m, q)
	open := c.request("open")
	open.Open = &spec
	attached := ptyChecked(t, m, open)
	if attached.Status != "running" || attached.WriterLease != c.lease || attached.NextSequence != c.sequence+1 || attached.Rows != 31 || attached.Cols != 91 {
		t.Fatal("reattach lost resize state")
	}
	if !reflect.DeepEqual(ptyChecked(t, m, q), first) {
		t.Fatal("unconfirmed resize changed on replay")
	}
	changed := q
	changed.Cols++
	if ptyChecked(t, m, changed).ErrorCode != "conflict" {
		t.Fatal("changed resize accepted at previous sequence")
	}
	c.input(t, "printf 'FIRST-%s:' \"$LOCAL_ONLY\"; stty size\n")
	c.until(t, "FIRST-retained:31 91")
	c.sequence++
	q.Sequence, q.Rows, q.Cols = c.sequence, 42, 112
	if ptyChecked(t, m, q).Status != "running" {
		t.Fatal("second resize failed")
	}
	c.input(t, "printf 'LAST-%s:' \"$LOCAL_ONLY\"; stty size; exit 17\n")
	c.until(t, "LAST-retained:42 112")
	m.mu.Lock()
	done := m.sessions[c.identity.SessionID].done
	m.mu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("shell did not exit")
	}
	end := ptyChecked(t, m, open)
	if end.Status != "exited" || end.ExitCode == nil || *end.ExitCode != 17 || end.WriterLease != "" {
		t.Fatal("reattachment did not preserve final exit status")
	}
}
