package localhelper

import (
	"context"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http/httptest"
	"strings"
	"testing"
)

func limitsFixture() hostruntime.CandidateLimits {
	return hostruntime.CandidateLimits{Version: 1, Scope: hostruntime.CandidateLimitsScope, Stack: stoppedStackFixture(), ProfileSHA256: strings.Repeat("b", 64), Challenge: strings.Repeat("c", 64), MemoryMax: "805306368", CPUMax: "100000 100000", PidsMax: "64"}
}
func TestCandidateLimitsRoute(t *testing.T) {
	c := limitsFixture()
	url := limitsPrefix + c.Challenge
	calls := 0
	op := func(ctx context.Context, q string) (hostruntime.CandidateLimits, error) {
		calls++
		if _, ok := ctx.Deadline(); !ok || q != c.Challenge {
			t.Fatal("unbound observation")
		}
		return c, nil
	}
	for _, path := range []string{candidateLimitsPath, url + "&shape=1", url + "&challenge=" + c.Challenge, limitsPrefix + strings.Repeat("0", 64), strings.Replace(url, "candidate", "%63andidate", 1)} {
		w := httptest.NewRecorder()
		serveCandidateLimits(w, httptest.NewRequest("GET", path, nil), op)
		if w.Code != 400 || calls != 0 {
			t.Fatal(path)
		}
	}
	for _, status := range []int{404, 200, 200, 503} {
		w := httptest.NewRecorder()
		observe := candidateLimitsOperation(op)
		if status == 404 {
			observe = nil
		}
		if status == 503 {
			observe = func(context.Context, string) (hostruntime.CandidateLimits, error) { return c, context.Canceled }
		}
		serveCandidateLimits(w, httptest.NewRequest("GET", url, nil), observe)
		var got hostruntime.CandidateLimits
		if w.Code != status || status == 200 && (decodeHelperResponse(w.Body.Bytes(), &got) != nil || got != c) || status != 200 && strings.Contains(w.Body.String(), c.Challenge) {
			t.Fatal(status, w.Code)
		}
	}
	if calls != 2 {
		t.Fatal(calls)
	}
}
