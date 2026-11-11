package httpapi

import (
	"strings"
	"testing"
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
	h := &Handler{}
	if !h.acquireOperationStream("a") || !h.acquireOperationStream("a") || h.acquireOperationStream("a") {
		t.Fatal("session limit not enforced")
	}
	h.releaseOperationStream("a")
	if !h.acquireOperationStream("a") {
		t.Fatal("slot not released")
	}
	for i := 0; i < 30; i++ {
		if !h.acquireOperationStream(string(rune(i + 100))) {
			t.Fatal("global capacity early")
		}
	}
	if h.acquireOperationStream("overflow") {
		t.Fatal("global limit missing")
	}
	h.releaseOperationStream("a")
	h.releaseOperationStream("a")
	if _, found := h.eventSessions[[32]byte{}]; found {
		t.Fatal("unexpected empty session")
	}
	if !h.acquireOperationStream("overflow") {
		t.Fatal("global slot leaked")
	}
}
