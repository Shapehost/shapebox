package userclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRetirementNonAdmissionSameDurableKey(t *testing.T) {
	p, m := strings.Repeat("a", 32), strings.Repeat("b", 32)
	calls := 0
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if r.Method == "GET" {
			io.WriteString(w, `{"can_manage":true}`)
			return
		}
		calls++
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(raw))
		if calls == 1 {
			w.WriteHeader(409)
			io.WriteString(w, `{"error":"exec_retirement_pending","admission_status":"not_admitted","retryable":true}`)
			return
		}
		io.WriteString(w, strings.NewReplacer("project1", p, "target1", m).Replace(checkpointAdmissionFixture("suspend")))
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	ctx := context.Background()
	if e := c.Login(ctx, "a@example.com", "password123"); e != nil {
		t.Fatal(e)
	}
	_, e := c.Mutate(ctx, "same-lifecycle", p, "suspend", m)
	var pending *AdmissionPendingError
	if !errors.As(e, &pending) || calls != 1 {
		t.Fatal("not typed or retried automatically", e, calls)
	}
	c.Close()
	c = openTest(t, server.URL, dir)
	got, e := c.Mutate(ctx, "same-lifecycle", p, "suspend", m)
	if e != nil || calls != 2 || bodies[0] != bodies[1] {
		t.Fatal("identity changed", e, calls)
	}
	again, e := c.Mutate(ctx, "same-lifecycle", p, "suspend", m)
	if e != nil || calls != 2 || string(got) != string(again) {
		t.Fatal("replay changed", e)
	}
}
func TestRetirementNonAdmissionRejectsAmbiguousProof(t *testing.T) {
	for _, body := range []string{`{"error":"conflict"}`, `{"error":"exec_retirement_pending"}`, `{"error":"exec_retirement_pending","admission_status":"admitted","retryable":true}`, `{"error":"exec_retirement_pending","admission_status":"not_admitted","retryable":false}`, `{"error":"exec_retirement_pending","admission_status":"not_admitted","retryable":true,"extra":1}`, `{"error":"other","error":"exec_retirement_pending","admission_status":"not_admitted","retryable":true}`, `{"error":"exec_retirement_pending","admission_status":"not_admitted","retryable":true} {}`, `invalid`} {
		if retirementNonAdmission([]byte(body)) {
			t.Fatal("ambiguous proof accepted", body)
		}
	}
	for _, status := range []int{409, 500, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				w.WriteHeader(status)
				if status == 409 {
					io.WriteString(w, `{"error":"exec_retirement_pending"}`)
				} else {
					io.WriteString(w, `{"error":"exec_retirement_pending","admission_status":"not_admitted","retryable":true}`)
				}
			}))
			defer server.Close()
			c := openTest(t, server.URL, privateDir(t))
			_, _, e := c.request(context.Background(), "/test", "POST", nil, false)
			var pending *AdmissionPendingError
			if errors.As(e, &pending) || e == nil || calls != 1 {
				t.Fatal("generic failure became retry proof", e)
			}
		})
	}
}

func TestRetirementTransportLossRemainsUncertain(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		connection, _, e := w.(http.Hijacker).Hijack()
		if e != nil {
			t.Error(e)
			return
		}
		connection.Close()
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	_, _, e := c.request(context.Background(), "/test", "POST", []byte(`{"key":"same"}`), false)
	var pending *AdmissionPendingError
	if e == nil || errors.As(e, &pending) || calls.Load() != 1 {
		t.Fatal("transport uncertainty became non-admission proof", e, calls.Load())
	}
}
