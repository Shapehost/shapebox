package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"time"

	"github.com/coder/websocket"
)

const terminalProtocol = "agents-cloud-terminal-v1"

// Fill frames for U1: at most maxFill frames of fillBytes each (the guest's
// MaxInputBytes, internal/guestpty/contract.go:18). A raw-mode tty whose only
// reader never reads holds the line discipline's 4 KiB plus the pty buffer's
// 64 KiB, so the write that cannot complete arrives after about 17 frames.
const (
	fillBytes = 4096
	maxFill   = 64
)

var count = regexp.MustCompile(`L3C=([0-9]{1,6})\n`)

type ptyFrame struct {
	SessionID    string `json:"session_id"`
	AgentEpoch   string `json:"agent_epoch"`
	Status       string `json:"status"`
	ErrorCode    string `json:"error_code"`
	NextSequence uint64 `json:"next_sequence"`
	NextOffset   uint64 `json:"next_offset"`
	Data         []byte `json:"data"`
}

func terminalBase(o options) string {
	return "/v1/projects/" + o.project + "/machines/" + o.machine + "/terminals"
}

func nonce() string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic("random source failed")
	}
	return hex.EncodeToString(b[:])
}

// l3Mutation is the one input whose response L3 loses. Both l3-send and
// l3-replay build it here so the replay is byte-identical (the guest compares
// the request hash: internal/guestprotocol/pty_linux.go:270-275).
func l3Mutation(marker string) []byte { return []byte("printf x >> " + marker + "\n") }

// u1Fill is U1's input frame body: inert bytes, never interpreted, because the
// shell has been replaced by a process that never reads them.
func u1Fill() []byte { return bytes.Repeat([]byte{'z'}, fillBytes) }

func createTerminal(ctx context.Context, c *client, o options, key string) (string, error) {
	var out struct {
		Terminal struct {
			ID string `json:"id"`
		} `json:"terminal"`
	}
	spec := map[string]int{"rows": 24, "cols": 80, "idle_timeout_ms": 600000, "max_lifetime_ms": 900000}
	if e := c.call(ctx, "POST", terminalBase(o), map[string]any{"key": key, "open_spec": spec}, 202, &out); e != nil {
		return "", e
	}
	if !hexID.MatchString(out.Terminal.ID) {
		return "", fail("terminal_identity_invalid")
	}
	return out.Terminal.ID, nil
}

type term struct {
	w *websocket.Conn
}

func readFrame(ctx context.Context, w *websocket.Conn) (ptyFrame, closed, error) {
	short, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	_, b, e := w.Read(short)
	if e != nil {
		k := classify(e, nil)
		if k.Code == 0 {
			return ptyFrame{}, k, fail("frame_read_failed")
		}
		return ptyFrame{}, k, nil
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(b, &raw) != nil {
		return ptyFrame{}, closed{}, fail("frame_invalid")
	}
	if _, leaked := raw["writer_lease"]; leaked {
		return ptyFrame{}, closed{}, fail("writer_lease_exposed")
	}
	var f ptyFrame
	if json.Unmarshal(b, &f) != nil {
		return ptyFrame{}, closed{}, fail("frame_invalid")
	}
	return f, closed{}, nil
}

func (t term) send(ctx context.Context, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return errInvalid
	}
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if t.w.Write(short, websocket.MessageText, b) != nil {
		return fail("frame_write_failed")
	}
	return nil
}

// exchange sends one frame and reads its answer. A close instead of an answer
// is returned as closed with a zero frame.
func (t term) exchange(ctx context.Context, v any) (ptyFrame, closed, error) {
	if e := t.send(ctx, v); e != nil {
		return ptyFrame{}, closed{}, e
	}
	return readFrame(ctx, t.w)
}

// open issues a control ticket and attaches. A 4409 attachment_busy answer is
// retried once after 3 s with a new ticket (the dashboard's own rule,
// docs/operator/stream-close-reasons.md); busy counts that retry.
func open(ctx context.Context, c *client, o options, id string, sleep func(time.Duration)) (term, ptyFrame, closed, int, error) {
	path := terminalBase(o) + "/" + id
	busy := 0
	for {
		var ticket struct {
			Ticket string `json:"ticket"`
		}
		if e := c.call(ctx, "POST", path+"/tickets", map[string]string{"mode": "control"}, 201, &ticket); e != nil {
			return term{}, ptyFrame{}, closed{}, busy, e
		}
		if ticket.Ticket == "" {
			return term{}, ptyFrame{}, closed{}, busy, fail("ticket_invalid")
		}
		w, k, e := c.attach(ctx, path, terminalProtocol, ticket.Ticket)
		if e != nil || w == nil {
			if e == nil {
				e = fail("attach_refused_before_upgrade")
			}
			return term{}, ptyFrame{}, k, busy, e
		}
		f, k, e := readFrame(ctx, w)
		if e != nil {
			w.CloseNow()
			return term{}, ptyFrame{}, k, busy, e
		}
		if k.Code == 4409 && busy == 0 {
			w.CloseNow()
			busy++
			sleep(3 * time.Second)
			continue
		}
		if k.Code != 0 {
			w.CloseNow()
			return term{}, ptyFrame{}, k, busy, fail("attach_closed")
		}
		return term{w}, f, closed{}, busy, nil
	}
}

// input sends one input frame that must be acknowledged as running.
func (t term) input(ctx context.Context, seq uint64, data []byte) error {
	f, k, e := t.exchange(ctx, map[string]any{"op": "input", "sequence": seq, "data": data})
	if e != nil {
		return e
	}
	if k.Code != 0 || f.Status != "running" || f.NextSequence != seq+1 {
		return fail("input_not_acknowledged")
	}
	return nil
}

// await reads output from cursor until pattern matches; output stays in memory.
func (t term) await(ctx context.Context, cursor *uint64, pattern *regexp.Regexp) ([]string, error) {
	deadline := time.Now().Add(20 * time.Second)
	var output []byte
	for time.Now().Before(deadline) {
		f, k, e := t.exchange(ctx, map[string]any{"op": "read", "cursor": *cursor, "max_bytes": 4096})
		if e != nil {
			return nil, e
		}
		if k.Code != 0 || f.Status != "running" {
			return nil, fail("shell_not_running")
		}
		*cursor = f.NextOffset
		output = append(output, f.Data...)
		if m := pattern.FindSubmatch(bytes.ReplaceAll(output, []byte("\r\n"), []byte("\n"))); m != nil {
			out := []string{}
			for _, v := range m[1:] {
				out = append(out, string(v))
			}
			return out, nil
		}
		if len(output) > 65536 {
			return nil, fail("output_bound")
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, fail("marker_absent")
}

// closeTerminal sends op close and reads the answer and the final close.
func (t term) closeTerminal(ctx context.Context) (string, closed, error) {
	f, k, e := t.exchange(ctx, map[string]string{"op": "close"})
	if e != nil {
		return "", k, e
	}
	if k.Code != 0 {
		return "", k, nil
	}
	_, k, e = readFrame(ctx, t.w)
	if e != nil {
		return f.Status, k, e
	}
	return f.Status, k, nil
}

func validEpoch(s string) bool { return hexID.MatchString(s) }

// recoverySequence: after a lost response the reattached next_sequence is the
// pending one (never executed) or the one after it (executed, reply lost).
func recoverySequence(next, pending uint64) bool {
	return pending > 0 && pending < 1<<53 && (next == pending || next == pending+1)
}

// l3Send: create a terminal, prove the shell, send the mutation once and never
// read its reply. It then holds the socket until the driver SIGKILLs it.
func l3Send(ctx context.Context, c *client, o options, out io.Writer, stdin io.Reader) error {
	id, e := createTerminal(ctx, c, o, "lw2-l3-"+o.run)
	if e != nil {
		return e
	}
	emit(out, map[string]any{"stage": "terminal_created", "terminal_id": id})
	t, opened, _, _, e := open(ctx, c, o, id, time.Sleep)
	if e != nil {
		return e
	}
	defer t.w.CloseNow()
	if opened.Status != "running" || opened.SessionID != id || !validEpoch(opened.AgentEpoch) || opened.NextSequence < 1 {
		return fail("shell_unavailable")
	}
	marker := "/tmp/lw2-l3-" + nonce()
	seq := opened.NextSequence
	var cursor uint64
	// Octal escapes: terminal echo of the command cannot satisfy the match.
	if e = t.input(ctx, seq, []byte("stty -echo; test ! -e "+marker+" && printf '\\114\\063\\122\\012'\n")); e != nil {
		return e
	}
	seq++
	if _, e = t.await(ctx, &cursor, regexp.MustCompile(`L3R\n()`)); e != nil {
		return e
	}
	if e = t.send(ctx, map[string]any{"op": "input", "sequence": seq, "data": l3Mutation(marker)}); e != nil {
		return e
	}
	emit(out, map[string]any{"stage": "input_sent_unacknowledged", "terminal_id": id, "agent_epoch": opened.AgentEpoch, "sequence": seq, "marker": marker})
	// Hold: the driver kills this process. Standard input closing first means
	// the driver went away; that is a failure, never a replay trigger.
	io.Copy(io.Discard, bufio.NewReader(stdin))
	return fail("stdin_closed_before_kill")
}

// l3Replay: reattach with a fresh ticket, send the same frame once, read the
// marker count, close the terminal.
func l3Replay(ctx context.Context, c *client, o options, out io.Writer) error {
	t, opened, _, busy, e := open(ctx, c, o, o.terminal, time.Sleep)
	if e != nil {
		return e
	}
	defer t.w.CloseNow()
	if opened.Status != "running" || opened.SessionID != o.terminal || opened.AgentEpoch != o.epoch {
		return fail("original_identity_not_recovered")
	}
	if !recoverySequence(opened.NextSequence, o.sequence) {
		return fail("pending_sequence_not_recoverable")
	}
	executed := opened.NextSequence == o.sequence+1
	emit(out, map[string]any{"stage": "reattached", "next_sequence": opened.NextSequence, "executed_before_replay": executed, "busy_retries": busy})
	f, k, e := t.exchange(ctx, map[string]any{"op": "input", "sequence": o.sequence, "data": l3Mutation(o.marker)})
	if e != nil {
		return e
	}
	if f.SessionID != "" && (f.SessionID != o.terminal || f.AgentEpoch != o.epoch) {
		return fail("replay_identity_differs")
	}
	if f.Status == "unknown" {
		// Explicit UNKNOWN: recorded, never followed by replacement input.
		_, k2, _ := readFrame(ctx, t.w)
		emit(out, map[string]any{"stage": "l3_result", "outcome": "unknown", "error_code": f.ErrorCode, "close": k2.record()})
		return nil
	}
	if k.Code != 0 || f.Status != "running" || f.NextSequence != o.sequence+1 {
		return fail("replay_not_acknowledged")
	}
	var cursor = opened.NextOffset
	seq := o.sequence + 1
	if e = t.input(ctx, seq, []byte("printf '\\114\\063\\103\\075%s\\012' \"$(cat "+o.marker+" 2>/dev/null | wc -c | tr -d ' ')\"; rm -f "+o.marker+"\n")); e != nil {
		return e
	}
	m, e := t.await(ctx, &cursor, count)
	if e != nil {
		return e
	}
	n, e := strconv.Atoi(m[0])
	if e != nil {
		return fail("marker_count_invalid")
	}
	status, k, e := t.closeTerminal(ctx)
	if e != nil {
		return e
	}
	emit(out, map[string]any{"stage": "l3_result", "outcome": "replayed", "replay_next_sequence": f.NextSequence, "marker_count": n, "terminal_status": status, "close": k.record()})
	return nil
}

// u1: make the guest's PTY write unresolvable (raw tty, no reader), so the
// guest answers UNKNOWN (internal/guestprotocol/pty_linux.go:266-322), then
// show the answer is final: same shell and epoch on reattach, the sequence is
// consumed, and an exact retry is answered UNKNOWN again, never re-written.
func u1(ctx context.Context, c *client, o options, out io.Writer) error {
	id, e := createTerminal(ctx, c, o, "lw2-u1-"+o.run)
	if e != nil {
		return e
	}
	emit(out, map[string]any{"stage": "terminal_created", "terminal_id": id})
	t, opened, _, _, e := open(ctx, c, o, id, time.Sleep)
	if e != nil {
		return e
	}
	if opened.Status != "running" || opened.SessionID != id || !validEpoch(opened.AgentEpoch) || opened.NextSequence < 1 {
		t.w.CloseNow()
		return fail("shell_unavailable")
	}
	epoch, seq := opened.AgentEpoch, opened.NextSequence
	var cursor uint64
	// The shell is replaced by sleep: the fill bytes are never interpreted, and
	// they are discarded when the terminal closes.
	if e = t.input(ctx, seq, []byte("stty raw -echo && printf '\\125\\061\\122\\012' && exec sleep 900\n")); e != nil {
		t.w.CloseNow()
		return e
	}
	seq++
	if _, e = t.await(ctx, &cursor, regexp.MustCompile(`U1R\n()`)); e != nil {
		t.w.CloseNow()
		return e
	}
	fill := u1Fill()
	accepted := 0
	var answer ptyFrame
	for ; accepted < maxFill; accepted++ {
		f, k, e := t.exchange(ctx, map[string]any{"op": "input", "sequence": seq, "data": fill})
		if e != nil {
			t.w.CloseNow()
			return e
		}
		if k.Code == 0 && f.Status == "running" && f.NextSequence == seq+1 {
			seq++
			continue
		}
		if k.Code != 0 || f.Status != "unknown" {
			t.w.CloseNow()
			emit(out, map[string]any{"stage": "unexpected_fill_answer", "frames_accepted": accepted, "status": f.Status, "error_code": f.ErrorCode, "close": k.record()})
			return fail("unexpected_fill_answer")
		}
		answer = f
		break
	}
	if accepted == maxFill {
		t.w.CloseNow()
		return fail("unknown_not_reached")
	}
	_, k, e := readFrame(ctx, t.w)
	t.w.CloseNow()
	if e != nil {
		return e
	}
	emit(out, map[string]any{"stage": "unknown_answered", "terminal_id": id, "frames_accepted": accepted, "sequence": seq, "status": answer.Status, "error_code": answer.ErrorCode, "same_session": answer.SessionID == id, "same_epoch": answer.AgentEpoch == epoch, "close": k.record()})
	t, opened, _, busy, e := open(ctx, c, o, id, time.Sleep)
	if e != nil {
		return e
	}
	emit(out, map[string]any{"stage": "reattached", "status": opened.Status, "same_session": opened.SessionID == id, "same_epoch": opened.AgentEpoch == epoch, "next_sequence": opened.NextSequence, "sequence_consumed": opened.NextSequence == seq+1, "busy_retries": busy})
	f, k, e := t.exchange(ctx, map[string]any{"op": "input", "sequence": seq, "data": fill})
	if e != nil {
		t.w.CloseNow()
		return e
	}
	if k.Code == 0 {
		_, k, e = readFrame(ctx, t.w)
	}
	t.w.CloseNow()
	if e != nil {
		return e
	}
	emit(out, map[string]any{"stage": "retry_answered", "status": f.Status, "error_code": f.ErrorCode, "same_session": f.SessionID == id, "same_epoch": f.AgentEpoch == epoch, "close": k.record()})
	t, opened, _, busy, e = open(ctx, c, o, id, time.Sleep)
	if e != nil {
		return e
	}
	defer t.w.CloseNow()
	status, k, e := t.closeTerminal(ctx)
	if e != nil {
		return e
	}
	emit(out, map[string]any{"stage": "u1_closed", "same_session": opened.SessionID == id, "same_epoch": opened.AgentEpoch == epoch, "terminal_status": status, "busy_retries": busy, "close": k.record()})
	return nil
}
