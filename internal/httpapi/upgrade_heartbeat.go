package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Only independent server-side evidence may supply a reviewer. Browser
// input proposes pins and cannot construct or replace the reviewer.
type heartbeatReviewer interface {
	Register(context.Context, auth.Principal, time.Duration, upgradegrant.CoordinationRegistration) (func(context.Context, string) (upgradegrant.CoordinationResult, error), error)
}

var _ heartbeatReviewer = (*machines.UpgradeHeartbeatReviewer)(nil)

// Handles refer to one process only. Losing that process loses confirmation.
// Never re-arm automatically or use a client-supplied registration at poll time.
type heartbeatRegistry struct {
	reviewer     heartbeatReviewer
	offers       map[string]machines.UpgradeHeartbeatReviewer
	reviewedNode func(machines.UpgradeHeartbeatReviewer) string
	mu           sync.Mutex
	slots        map[string]*heartbeatHandle
}
type heartbeatHandle struct {
	reviewer       heartbeatReviewer
	actor, session string
	registration   upgradegrant.CoordinationRegistration
	until          time.Time
	busy           bool
	invocation     string
	wait           func(context.Context, string) (upgradegrant.CoordinationResult, error)
}

func (b *heartbeatRegistry) reserve(p auth.Principal, request upgradegrant.CoordinationRegistration) (string, *heartbeatHandle) {
	var id [16]byte
	rand.Read(id[:])
	key := hex.EncodeToString(id[:])
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if b.slots == nil {
		b.slots = make(map[string]*heartbeatHandle)
	}
	for k, s := range b.slots {
		if !s.busy && !now.Before(s.until) {
			delete(b.slots, k)
			continue
		}
		if s.registration.Node() == request.Node() {
			return "", nil
		}
	}
	if len(b.slots) >= heartbeatCapacity || b.slots[key] != nil || !(upgradegrant.CoordinationPoll{ID: key}).Valid() {
		return "", nil
	}
	until := now.Add(180 * time.Second)
	if p.ExpiresAt.Before(until) {
		until = p.ExpiresAt
	}
	if !now.Before(until) {
		return "", nil
	}
	reviewer := b.reviewer
	if b.offers != nil {
		r, ok := b.offers[request.Node()]
		if !ok || b.reviewedNode(r) == "" {
			return "", nil
		}
		reviewer = r
	}
	s := &heartbeatHandle{reviewer: reviewer, actor: p.User.ID, session: p.SessionID, registration: request, until: until, busy: true}
	b.slots[key] = s
	return key, s
}

func (b *heartbeatRegistry) claim(p auth.Principal, node string, poll upgradegrant.CoordinationPoll) *heartbeatHandle {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.slots[poll.ID]
	if s == nil || s.busy || s.actor != p.User.ID || s.session != p.SessionID || s.registration.Node() != node || !time.Now().Before(s.until) || (s.registration.Rollback != nil) != (poll.Invocation != "") || s.invocation != "" && s.invocation != poll.Invocation {
		return nil
	}
	s.busy = true
	s.invocation = poll.Invocation
	return s
}

func (b *heartbeatRegistry) finish(id string, s *heartbeatHandle, pending bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.offers != nil {
		node := s.registration.Node()
		if r, ok := b.offers[node]; ok && (pending || b.reviewedNode(r) == "") {
			delete(b.offers, node)
		}
	}
	if pending && time.Now().Before(s.until) {
		s.busy = false
	} else {
		delete(b.slots, id)
	}
}

const heartbeatBodyLimit = 16 << 10

func readUpgradeBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	defer r.Body.Close()
	// Keep the exact wire bytes for canonical validation. Leave one byte
	// for MaxBytesReader to detect overflow even at the exact limit.
	body := http.MaxBytesReader(w, r.Body, heartbeatBodyLimit)
	var buf [heartbeatBodyLimit + 1]byte
	raw := buf[:0]
	var err error
	for {
		var n int
		n, err = body.Read(buf[len(raw):])
		raw = buf[:len(raw)+n]
		if err == io.EOF {
			break
		}
		if err != nil || n == 0 {
			failure(w, 400, "invalid_request")
			return nil, false
		}
	}
	return raw, true
}

func (h *Handler) upgradeHeartbeatRequest(w http.ResponseWriter, r *http.Request, p auth.Principal) bool {
	path, ok := strings.CutPrefix(r.URL.Path, "/v1/nodes/")
	if !ok {
		return false
	}
	node, action, ok := strings.Cut(path, "/upgrade-heartbeat/")
	if !ok {
		return false
	}
	if action != "register" && action != "confirm" || node == "" || strings.Contains(node, "/") || r.URL.RawPath != "" {
		failure(w, 404, "not_found")
		return true
	}
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return true
	}
	if !p.User.PlatformAdmin || p.SessionID == "" || p.User.ID == "" || !time.Now().Before(p.ExpiresAt) {
		failure(w, 403, "forbidden")
		return true
	}
	raw, ok := readUpgradeBody(w, r)
	if !ok {
		return true
	}
	var err error
	b := h.upgradeHeartbeats
	var result upgradegrant.CoordinationResult
	var s *heartbeatHandle
	pending := false
	if action == "register" {
		req, ok := upgradegrant.ParseCoordinationRegistration(raw)
		if !ok || req.Node() != node {
			failure(w, 400, "invalid_request")
			return true
		}
		if b == nil || b.reviewer == nil && b.offers == nil {
			failure(w, 404, "not_found")
			return true
		}
		result.ID, s = b.reserve(p, req)
		if s == nil {
			failure(w, 409, "conflict")
			return true
		}
		defer func() { b.finish(result.ID, s, pending) }()
		s.wait, err = s.reviewer.Register(r.Context(), p, h.policy.MaxAuthAge(), req)
		if err != nil || s.wait == nil {
			failure(w, 409, "conflict")
			return true
		}
		pending = true
	} else {
		poll, ok := upgradegrant.ParseCoordinationPoll(raw)
		if !ok {
			failure(w, 400, "invalid_request")
			return true
		}
		if b == nil || b.reviewer == nil && b.offers == nil {
			failure(w, 404, "not_found")
			return true
		}
		s = b.claim(p, node, poll)
		if s == nil {
			failure(w, 409, "conflict")
			return true
		}
		defer func() { b.finish(poll.ID, s, pending) }()
		ctx, cancel := context.WithDeadline(r.Context(), s.until)
		defer cancel()
		got, e := s.wait(enrollment.WithHeartbeatPoll(ctx), poll.Invocation)
		if e == enrollment.ErrHeartbeatPending && got == (upgradegrant.CoordinationResult{}) {
			pending = true
		} else if e != nil || got.ID != "" || !s.matches(got, poll.Invocation) {
			failure(w, 409, "conflict")
			return true
		} else {
			result = got
		}
		result.ID = poll.ID
	}
	data, err := json.Marshal(result)
	if err != nil || !result.Valid() || r.Context().Err() != nil || !time.Now().Before(s.until) {
		pending = false
		failure(w, 409, "conflict")
		return true
	}
	w.Header().Set("Content-Type", "application/json")
	if n, err := w.Write(data); err != nil || n != len(data) {
		pending = false
	}
	return true
}

func (s *heartbeatHandle) matches(got upgradegrant.CoordinationResult, invocation string) bool {
	if r := s.registration.Rollback; r != nil {
		return got.Forward == nil && got.Rollback != nil && got.Rollback.Matches(*r, invocation)
	}
	r := s.registration.Forward
	return got.Rollback == nil && got.Forward != nil && got.Forward.Matches(r.HeartbeatAttempt) && !got.Forward.AcceptedAt.Before(r.Intent)
}
