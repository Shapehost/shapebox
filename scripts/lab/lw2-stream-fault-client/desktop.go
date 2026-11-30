package main

import (
	"context"
	"io"
	"time"

	"github.com/coder/websocket"
)

const desktopProtocol = "agents-cloud-desktop-v1"

// attempt outcomes
const (
	outAttached  = "attached"
	outBusy      = "busy"
	outClosed    = "closed"
	outRefused   = "refused_before_upgrade"
	outTicket    = "ticket_refused"
	outNoAnswer  = "no_answer"
	outTransport = "transport_failed"
)

// desktopOutcome names one attach attempt's answer: data first means the
// gateway admitted the stream; a close names the refusal.
func desktopOutcome(gotData bool, k closed, readErr error) string {
	switch {
	case gotData:
		return outAttached
	case k.Code == 4409 && k.Reason == "attachment_busy":
		return outBusy
	case k.Code != 0:
		return outClosed
	case readErr != nil:
		return outNoAnswer
	}
	return outTransport
}

// probeDesktop creates its own view-mode desktop session on the machine and
// tries to attach every interval until one attach is admitted or the window
// ends. The control plane allows one live desktop attachment per machine
// across every session and mode, so while the killed browser's attachment is
// live every attach is refused 4409 attachment_busy. A refused ticket stays
// unconsumed for 30 s and a session holds at most two, so the interval is at
// least 16 s. An admitted attach is closed at once (normal closure), and the
// probe's session is revoked at the end.
func probeDesktop(ctx context.Context, c *client, o options, out io.Writer, now func() time.Time, sleep func(time.Duration)) error {
	base := "/v1/projects/" + o.project + "/machines/" + o.machine + "/desktops"
	var created struct {
		Desktop struct {
			ID string `json:"id"`
		} `json:"desktop"`
	}
	if e := c.call(ctx, "POST", base, map[string]string{"key": "lw2-b1-" + o.run, "mode": "view"}, 202, &created); e != nil {
		return e
	}
	id := created.Desktop.ID
	if !hexID.MatchString(id) {
		return fail("desktop_identity_invalid")
	}
	path := base + "/" + id
	emit(out, map[string]any{"stage": "probe_session", "desktop_id": id})
	start := now()
	attached := false
	n := 0
	for !attached && now().Sub(start) < o.deadline {
		n++
		began := now()
		rec := map[string]any{"stage": "attempt", "n": n, "at": began.UTC().Format(time.RFC3339Nano), "after_start_ms": began.Sub(start).Milliseconds()}
		outcome, k := desktopAttempt(ctx, c, path)
		rec["outcome"] = outcome
		for key, v := range k.record() {
			rec[key] = v
		}
		emit(out, rec)
		attached = outcome == outAttached
		if !attached {
			if wait := o.interval - now().Sub(began); wait > 0 {
				sleep(wait)
			}
		}
	}
	revoked := c.call(ctx, "DELETE", path, nil, 200, nil) == nil
	emit(out, map[string]any{"stage": "probe_done", "attached": attached, "attempts": n, "probe_session_revoked": revoked})
	return nil
}

func desktopAttempt(ctx context.Context, c *client, path string) (string, closed) {
	var ticket struct {
		Ticket string `json:"ticket"`
	}
	if e := c.call(ctx, "POST", path+"/tickets", struct{}{}, 201, &ticket); e != nil || ticket.Ticket == "" {
		if a, ok := e.(*apiError); ok {
			return outTicket, closed{HTTP: a.Status, Reason: a.Code}
		}
		return outTicket, closed{}
	}
	w, k, e := c.attach(ctx, path, desktopProtocol, ticket.Ticket)
	if w == nil {
		if e == nil {
			return outRefused, k
		}
		return outTransport, k
	}
	defer w.CloseNow()
	short, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	typ, _, e := w.Read(short)
	if e == nil && typ == websocket.MessageBinary {
		w.Close(websocket.StatusNormalClosure, "")
		return outAttached, closed{}
	}
	k = classify(e, nil)
	return desktopOutcome(false, k, e), k
}
