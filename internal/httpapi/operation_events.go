package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/auth"
)

const operationStreamLifetime = 60 * time.Second
const operationStreamPoll = time.Second
const operationStreamWrite = 5 * time.Second

func eventCursor(project, operation string, revision int64) string {
	return "v1:" + base64.RawURLEncoding.EncodeToString([]byte(project)) + ":" + base64.RawURLEncoding.EncodeToString([]byte(operation)) + ":" + strconv.FormatInt(revision, 10)
}
func parseEventCursor(raw, project, operation string) (int64, error) {
	if raw == "" {
		return -1, nil
	}
	if len(raw) > 512 {
		return 0, errors.New("invalid event cursor")
	}
	parts := strings.Split(raw, ":")
	if len(parts) != 4 || parts[0] != "v1" {
		return 0, errors.New("invalid event cursor")
	}
	revision, e := strconv.ParseInt(parts[3], 10, 64)
	if e != nil || revision < 0 || raw != eventCursor(project, operation, revision) {
		return 0, errors.New("invalid event cursor")
	}
	return revision, nil
}
func operationEventRoute(path string) (string, string, bool) {
	parts := strings.Split(strings.TrimPrefix(path, "/v1/projects/"), "/")
	if !strings.HasPrefix(path, "/v1/projects/") || len(parts) != 4 || parts[1] != "operations" || parts[3] != "events" {
		return "", "", false
	}
	return parts[0], parts[2], true
}
func (h *Handler) acquireOperationStream(token string) bool {
	key := sha256.Sum256([]byte(token))
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.eventStreams >= 32 || h.eventSessions[key] >= 2 {
		return false
	}
	if h.eventSessions == nil {
		h.eventSessions = make(map[[32]byte]int)
	}
	h.eventSessions[key]++
	h.eventStreams++
	return true
}
func (h *Handler) releaseOperationStream(token string) {
	key := sha256.Sum256([]byte(token))
	h.mu.Lock()
	defer h.mu.Unlock()
	h.eventStreams--
	h.eventSessions[key]--
	if h.eventSessions[key] == 0 {
		delete(h.eventSessions, key)
	}
}
func eventStreamError(w http.ResponseWriter, e error) {
	if errors.Is(e, auth.ErrEventCursor) {
		failure(w, 409, "event_cursor_ahead")
	} else if errors.Is(e, auth.ErrEventHistory) {
		failure(w, 409, "event_history_unavailable")
	} else {
		authError(w, e)
	}
}
func (h *Handler) operationEvents(w http.ResponseWriter, r *http.Request, project, operation string) {
	if r.Method != http.MethodGet {
		failure(w, 405, "method_not_allowed")
		return
	}
	if project == "" || len(project) > 128 || operation == "" || len(operation) > 128 {
		failure(w, 404, "not_found")
		return
	}
	cookies := r.CookiesNamed(h.cookie)
	if len(cookies) != 1 {
		failure(w, 401, "unauthorized")
		return
	}
	token := cookies[0].Value
	if len(r.Header.Values("Last-Event-ID")) > 1 {
		failure(w, 400, "invalid_event_cursor")
		return
	}
	after, e := parseEventCursor(r.Header.Get("Last-Event-ID"), project, operation)
	if e != nil {
		failure(w, 400, "invalid_event_cursor")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), operationStreamLifetime)
	defer cancel()
	load := func() (auth.OperationEventBatch, error) {
		poll, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		return h.service.OperationEvents(poll, token, project, operation, after)
	}
	// Authenticate and authorize before taking a slot: forged or foreign
	// requests must never occupy the shared stream pool, even transiently.
	batch, e := load()
	if e != nil {
		eventStreamError(w, e)
		return
	}
	if !h.acquireOperationStream(token) {
		w.Header().Set("Retry-After", "2")
		failure(w, 429, "too_many_streams")
		return
	}
	defer h.releaseOperationStream(token)
	controller := http.NewResponseController(w)
	if e = controller.SetWriteDeadline(time.Now().Add(operationStreamWrite)); e != nil {
		failure(w, 503, "stream_unavailable")
		return
	}
	defer controller.SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	write := func(frame string) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if len(frame) > 2048 {
			return errors.New("event frame exceeds bound")
		}
		if e := controller.SetWriteDeadline(time.Now().Add(operationStreamWrite)); e != nil {
			return e
		}
		if _, e := fmt.Fprint(w, frame); e != nil {
			return e
		}
		return controller.Flush()
	}
	if e = write(": operation lifecycle notifications; refresh the operation snapshot\n\n"); e != nil {
		return
	}
	tick := time.NewTicker(operationStreamPoll)
	defer tick.Stop()
	lastHeartbeat := time.Now()
	for {
		for _, event := range batch.Events {
			data, e := json.Marshal(event)
			if e != nil {
				return
			}
			if e = write("id: " + eventCursor(project, operation, event.Revision) + "\nevent: operation\ndata: " + string(data) + "\n\n"); e != nil {
				return
			}
			after = event.Revision
		}
		if batch.Terminal {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		batch, e = load()
		if e != nil {
			return
		} // Never emit more data after observed auth loss.
		if len(batch.Events) == 0 && time.Since(lastHeartbeat) >= 5*time.Second {
			if e = write(": heartbeat\n\n"); e != nil {
				return
			}
			lastHeartbeat = time.Now()
		}
	}
}
