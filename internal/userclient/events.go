package userclient

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type operationSnapshot struct {
	raw      json.RawMessage
	Status   string
	Revision *int64
}

// A direct read and a watch must agree on what constitutes a valid snapshot.
// Preserve opaque state verbatim, including case-sensitive keys and large numbers.
func (c *Client) readOperationSnapshot(ctx context.Context, project, id string) (operationSnapshot, error) {
	if !identifier.MatchString(project) {
		return operationSnapshot{}, errors.New("project ID required")
	}
	if !identifier.MatchString(id) {
		return operationSnapshot{}, errors.New("operation ID required")
	}
	data, _, err := c.request(ctx, "/v1/projects/"+project+"/operations/"+id, "GET", nil, true)
	if err != nil {
		return operationSnapshot{}, err
	}
	var wire struct {
		ID, ProjectID, Status string
		Revision              json.RawMessage
		ProjectAlias          json.RawMessage `json:"project_id"`
	}
	if !uniqueObjectKeys(data, false) || json.Unmarshal(data, &wire) != nil || wire.ID != id || wire.ProjectID != project || wire.ProjectAlias != nil {
		return operationSnapshot{}, errors.New("operation response does not match request")
	}
	switch wire.Status {
	case "pending", "running", "succeeded", "failed", "canceled":
	default:
		return operationSnapshot{}, errors.New("unknown operation status")
	}
	// Legacy servers can omit the field. An explicit null is not a revision.
	var rev *int64
	if wire.Revision != nil && (json.Unmarshal(wire.Revision, &rev) != nil || rev == nil || *rev < 0) {
		return operationSnapshot{}, errors.New("operation revision could not be verified")
	}
	return operationSnapshot{raw: data, Status: wire.Status, Revision: rev}, nil
}

// Watch consumes lifecycle notifications, but only operation GET determines
// status. A new process starts at revision zero; no history gaps are skipped.
func (c *Client) Watch(ctx context.Context, project, operation string, interval time.Duration, emit func(json.RawMessage) error) error {
	if interval < time.Second || interval > 30*time.Second {
		return errors.New("watch interval must be 1..30 seconds")
	}
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("watch requires a bounded context")
	}
	// Track operation snapshots independently of the replay cursor. The
	// initial GET may already be several transitions ahead of the stream.
	var lastRevision *int64
	var lastStatus string
	refresh := func(minRevision int64) (bool, error) {
		if e := ctx.Err(); e != nil {
			return false, e
		}
		var op operationSnapshot
		var e error
		for {
			op, e = c.readOperationSnapshot(ctx, project, operation)
			if e == nil {
				break
			}
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			var api *APIError
			if !errors.Is(e, errReadTransport) && !(errors.As(e, &api) && (api.Status == 429 || api.Status >= 500)) {
				return false, e
			}
			if e = eventBackoff(ctx, interval); e != nil {
				return false, e
			}
		}
		// Older responses may omit Revision. Once a revision has been
		// observed, a missing or contradictory revision cannot prove success.
		// A delivered notification proves that at least that revision
		// committed. Older numbered replies cannot consume the event.
		if op.Revision != nil && *op.Revision < minRevision ||
			lastRevision != nil && (op.Revision == nil || *op.Revision < *lastRevision ||
				*op.Revision == *lastRevision && op.Status != lastStatus) {
			return false, errors.New("operation revision could not be verified")
		}
		lastRevision, lastStatus = op.Revision, op.Status
		if e = emit(op.raw); e != nil {
			return false, e
		}
		if e = ctx.Err(); e != nil {
			return false, e
		}
		if op.Status == "succeeded" {
			return true, nil
		}
		if op.Status == "failed" || op.Status == "canceled" {
			return true, errors.New("operation ended: " + op.Status)
		}
		return false, nil
	}
	done, e := refresh(-1)
	if done || e != nil {
		return e
	}
	cursor := ""
	revision := int64(-1)
	for {
		done, e = c.consumeEvents(ctx, project, operation, &cursor, &revision, refresh)
		if done {
			return e
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var api *APIError
		if e != nil && (!errors.Is(e, errEventTransport) && !(errors.As(e, &api) && (api.Status == 429 || api.Status >= 500))) {
			return e
		}
		done, e = refresh(revision)
		if done || e != nil {
			return e
		}
		if e = eventBackoff(ctx, interval); e != nil {
			return e
		}
	}
}

var errReadTransport = errors.New("API read transport interrupted")

func eventBackoff(ctx context.Context, interval time.Duration) error {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

var errEventTransport = errors.New("operation event connection interrupted")

func (c *Client) consumeEvents(ctx context.Context, project, operation string, cursor *string, revision *int64, refresh func(int64) (bool, error)) (bool, error) {
	if e := c.authenticated(); e != nil {
		return false, e
	}
	streamCtx, cancel := context.WithTimeout(ctx, 70*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(streamCtx, "GET", c.cfg.Origin+"/v1/projects/"+project+"/operations/"+operation+"/events", nil)
	if e != nil {
		return false, errors.New("invalid event request")
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Origin", c.cfg.Origin)
	if *cursor != "" {
		req.Header.Set("Last-Event-ID", *cursor)
	}
	req.AddCookie(&http.Cookie{Name: c.cookieName(), Value: c.session.Cookie})
	client := *c.http
	client.Timeout = 0
	response, e := client.Do(req)
	if e != nil {
		return false, errEventTransport
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		if response.StatusCode == 401 {
			if e = c.clearSession(); e != nil {
				return false, errors.New("session rejected and local invalidation failed")
			}
		}
		data, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		var result struct {
			Error string `json:"error"`
		}
		json.Unmarshal(data, &result)
		if !codePattern.MatchString(result.Error) {
			result.Error = "event_request_failed"
		}
		if response.StatusCode == 409 {
			return false, fmt.Errorf("operation event history rejected; cursor was not reset: %w", &APIError{Status: response.StatusCode, Code: result.Error})
		}
		return false, &APIError{Status: response.StatusCode, Code: result.Error}
	}
	if strings.TrimSpace(strings.Split(response.Header.Get("Content-Type"), ";")[0]) != "text/event-stream" {
		return false, errors.New("invalid operation event content type")
	}
	return readOperationEvents(response.Body, project, operation, cursor, revision, refresh)
}

func readOperationEvents(body io.Reader, project, operation string, cursor *string, revision *int64, refresh func(int64) (bool, error)) (bool, error) {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 2049), 2049)
	// ScanLines also yields the final fragment on EOF or a read error. Count
	// it against the frame bound, but only parse newline-terminated fields.
	var fragment bool
	var wireBytes int
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		advance, line, err := bufio.ScanLines(data, atEOF)
		// ScanLines strips LF and an optional CR. A final fragment
		// has no terminator. Charge exactly the bytes consumed.
		wireBytes = advance
		fragment = advance > 0 && data[advance-1] != '\n'
		return advance, line, err
	})
	fields := make(map[string]string, 3)
	size, frames := 0, 0
	prefix := "v1:" + base64.RawURLEncoding.EncodeToString([]byte(project)) + ":" + base64.RawURLEncoding.EncodeToString([]byte(operation)) + ":"
	for scanner.Scan() {
		line := scanner.Text()
		size += wireBytes
		if size > 2048 {
			return false, errors.New("operation event frame exceeds bound")
		}
		if fragment {
			continue
		}
		if line == "" {
			if len(fields) != 0 {
				id, event, data := fields["id"], fields["event"], fields["data"]
				frames++
				if frames > 64 {
					return false, errors.New("operation event batch exceeds bound")
				}
				if event != "operation" || !strings.HasPrefix(id, prefix) {
					return false, errors.New("invalid scoped operation event")
				}
				suffix := strings.TrimPrefix(id, prefix)
				rev, e := strconv.ParseInt(suffix, 10, 64)
				if e != nil || rev < 0 || strconv.FormatInt(rev, 10) != suffix {
					return false, errors.New("invalid operation event cursor")
				}
				// The frame budget resets on reconnect. The durable history
				// still starts at zero and cannot contain a 65th revision.
				if rev >= 64 {
					return false, errors.New("operation event history exceeds bound")
				}
				if !validNotification([]byte(data), operation, rev) {
					return false, errors.New("invalid operation notification")
				}
				if id != *cursor {
					if rev != *revision+1 {
						return false, errors.New("operation event history gap; watch stopped without resetting cursor")
					}
					done, e := refresh(rev)
					if e != nil || done {
						return done, e
					}
					*cursor = id
					*revision = rev
				}
			}
			clear(fields)
			size = 0
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, value, found := strings.Cut(line, ":")
		if !found {
			return false, errors.New("invalid operation event field")
		}
		if field != "id" && field != "event" && field != "data" {
			return false, errors.New("unsupported operation event field")
		}
		if _, seen := fields[field]; seen {
			return false, errors.New("duplicate operation event field")
		}
		fields[field] = strings.TrimPrefix(value, " ")
	}
	if scanner.Err() != nil {
		if errors.Is(scanner.Err(), bufio.ErrTooLong) {
			return false, errors.New("operation event line exceeds bound")
		}
		return false, errEventTransport
	}
	// An unfinished frame has not been consumed; reconnect from the last complete one.
	return false, nil
}

// The cursor and payload must name the same committed notification. In
// particular, an absent or null revision must never default to revision zero.
func validNotification(raw []byte, operation string, revision int64) bool {
	var values map[string]json.RawMessage
	if !uniqueKeys(raw) || json.Unmarshal(raw, &values) != nil || len(values) != 4 {
		return false
	}
	var id, kind string
	var at time.Time
	want := "operation.transitioned"
	if revision == 0 {
		want = "operation.requested"
	}
	return json.Unmarshal(values["operation_id"], &id) == nil && id == operation &&
		json.Unmarshal(values["type"], &kind) == nil && kind == want &&
		string(values["revision"]) == strconv.FormatInt(revision, 10) &&
		json.Unmarshal(values["created_at"], &at) == nil && !at.IsZero()
}
