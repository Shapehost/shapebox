package httpapi

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/streamlimit"
)

func TestOperationCursorExactScopeAndCanonicalRevision(t *testing.T) {
	good := eventCursor("project", "operation", 2)
	if revision, e := parseEventCursor(good, "project", "operation"); e != nil || revision != 2 {
		t.Fatal(revision, e)
	}
	for _, value := range []string{good + ":extra", eventCursor("other", "operation", 2), eventCursor("project", "other", 2), strings.TrimSuffix(good, "2") + "02", strings.TrimSuffix(good, "2") + "+2", strings.TrimSuffix(good, "2") + "-1", strings.TrimSuffix(good, "2") + "9223372036854775808", strings.Repeat("x", 513)} {
		if _, e := parseEventCursor(value, "project", "operation"); e == nil {
			t.Fatal("invalid cursor accepted", value)
		}
	}
	if after, e := parseEventCursor("", "p", "o"); e != nil || after != -1 {
		t.Fatal("initial cursor must include revision zero")
	}
}
func TestOperationStreamLimitsAndRelease(t *testing.T) {
	h := &Handler{eventPool: streamlimit.New(operationStreamCapacity, streamlimit.DefaultShares())}
	a1, _, ok1 := h.acquireOperationStream("a", "user-a", "project-a")
	a2, _, ok2 := h.acquireOperationStream("a", "user-a", "project-a")
	_, scope, ok3 := h.acquireOperationStream("a", "user-a", "project-a")
	if !ok1 || !ok2 || ok3 || scope != scopeSession {
		t.Fatal("session limit not enforced", scope)
	}
	a1()
	a1() // idempotent release
	if a3, _, ok := h.acquireOperationStream("a", "user-a", "project-a"); !ok {
		t.Fatal("slot not released")
	} else {
		a1 = a3
	}
	// One user is capped at a quarter of the pool across sessions and projects.
	var held []func()
	for i := 0; i < 6; i++ {
		release, scope, ok := h.acquireOperationStream(fmt.Sprint("ua", i), "user-a", fmt.Sprint("project-", i))
		if !ok {
			t.Fatal("user share early", i, scope)
		}
		held = append(held, release)
	}
	if _, scope, ok := h.acquireOperationStream("ua-extra", "user-a", "project-z"); ok || scope != streamlimit.ScopeUser {
		t.Fatal("user share missing", scope)
	}
	// One project is capped at half of the pool across users.
	for i := 0; i < 16; i++ {
		release, scope, ok := h.acquireOperationStream(fmt.Sprint("pb", i), fmt.Sprint("user-b", i/2), "project-b")
		if !ok {
			t.Fatal("project share early", i, scope)
		}
		held = append(held, release)
	}
	if _, scope, ok := h.acquireOperationStream("pb-extra", "user-c", "project-b"); ok || scope != streamlimit.ScopeProject {
		t.Fatal("project share missing", scope)
	}
	// 2 + 6 + 16 = 24 held; fill the global pool with distinct principals.
	for i := 0; i < 8; i++ {
		release, scope, ok := h.acquireOperationStream(fmt.Sprint("g", i), fmt.Sprint("user-g", i), fmt.Sprint("project-g", i))
		if !ok {
			t.Fatal("global capacity early", i, scope)
		}
		held = append(held, release)
	}
	if _, scope, ok := h.acquireOperationStream("overflow", "user-o", "project-o"); ok || scope != streamlimit.ScopeGlobal {
		t.Fatal("global limit missing", scope)
	}
	// A refused acquisition must not leave a session count behind.
	if _, found := h.eventSessions[sha256.Sum256([]byte("overflow"))]; found {
		t.Fatal("refused acquisition leaked a session count")
	}
	a1()
	a2()
	for _, release := range held {
		release()
	}
	if slots, users, projects := h.eventPool.InUse(); slots != 0 || users != 0 || projects != 0 || len(h.eventSessions) != 0 {
		t.Fatal("leak", slots, users, projects, len(h.eventSessions))
	}
}

// These are the exact wire examples consumed by the JavaScript tests.
// Large values exercise cursor syntax only. A durable history has at most
// 64 events, starting at revision zero.
func TestOperationCursorBrowserVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/operation_cursors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct{ ID, Data string }
	revs := []int64{0, 1, 63, 64, 1<<53 - 1, 1 << 53, 1<<53 + 1, math.MaxInt64}
	if err = json.Unmarshal(raw, &vectors); err != nil || len(vectors) != len(revs) {
		t.Fatal("cursor fixture", err)
	}
	for i, v := range vectors {
		rev := revs[i]
		kind := "operation.transitioned"
		if rev == 0 {
			kind = "operation.requested"
		}
		event := auth.OperationNotification{OperationID: "op1", Type: kind, Revision: rev, CreatedAt: time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)}
		data, err := json.Marshal(event)
		if err != nil || string(data) != v.Data || eventCursor("p1", "op1", rev) != v.ID {
			t.Fatalf("wire mismatch at %d: %v", rev, err)
		}
		if got, err := parseEventCursor(v.ID, "p1", "op1"); err != nil || got != rev {
			t.Fatal("cursor round trip", got, err)
		}
	}
}
