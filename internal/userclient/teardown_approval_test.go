package userclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type rejectApprovalTransport struct{ t *testing.T }

func (r rejectApprovalTransport) RoundTrip(*http.Request) (*http.Response, error) {
	r.t.Error("invalid input reached the transport")
	return nil, errTeardownApproval
}

func TestSubmitTeardownApprovalPreflight(t *testing.T) {
	const origin = "https://control.example.test"
	c, err := Open(Config{Origin: origin, StateDirectory: privateDir(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.http.Transport = rejectApprovalTransport{t}
	for _, name := range []string{"http", "signed_out", "expired", "other_origin", "canceled", "uppercase", "nonhex", "short_digest", "long_digest", "short_signature", "long_signature"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			digest, signature := strings.Repeat("a", 64), bytes.Repeat([]byte{1}, 64)
			c.cfg.Origin, c.cfg.DevLoopback = origin, false
			c.session = session{Version: 1, Origin: origin, UserID: "u", Cookie: "cookie", CSRF: "csrf", ExpiresAt: time.Now().Add(time.Hour)}
			switch name {
			case "http":
				c.cfg.Origin = "http://127.0.0.1:1"
				c.cfg.DevLoopback = true
				c.session.Origin = c.cfg.Origin
			case "signed_out":
				c.session.Cookie = ""
			case "expired":
				c.session.ExpiresAt = time.Now().Add(-time.Minute)
			case "other_origin":
				c.session.Origin = "https://other.invalid"
			case "canceled":
				cancel()
			case "uppercase":
				digest = strings.ToUpper(digest)
			case "nonhex":
				digest = digest[1:] + "z"
			case "short_digest":
				digest = digest[1:]
			case "long_digest":
				digest += "0"
			case "short_signature":
				signature = signature[1:]
			case "long_signature":
				signature = append(signature, 0)
			}
			if err := c.SubmitTeardownApproval(ctx, digest, signature); err != errTeardownApproval {
				t.Fatal("expected local refusal")
			}
		})
	}
}

func TestSubmitTeardownApproval(t *testing.T) {
	digest, signature := strings.Repeat("ab", 32), bytes.Repeat([]byte{0xff}, 64)
	want := `{"statement_sha256":"` + digest + `","signature":"` + base64.StdEncoding.EncodeToString(signature) + `"}`
	for _, name := range []string{"accepted", "not_admin", "other_user", "changed_csrf", "unauthorized", "redirect", "wrong_status", "rejected", "wrong_digest", "duplicate", "missing_newline", "trailing", "lost_reply"} {
		t.Run(name, func(t *testing.T) {
			var sessions, posts atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "POST" && r.RequestURI == "/v1/login" {
					http.SetCookie(w, &http.Cookie{Name: "__Host-shapebox", Value: "test-cookie", Path: "/", HttpOnly: true, Secure: true})
					json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "u"}, "csrf": "test-csrf", "expires_at": time.Now().Add(time.Hour)})
					return
				}
				if cookie, err := r.Cookie("__Host-shapebox"); err != nil || cookie.Value != "test-cookie" || r.TLS == nil {
					t.Error("missing HTTPS session")
				}
				if r.Method == "GET" && r.RequestURI == "/v1/session" {
					sessions.Add(1)
					user, csrf := "u", "test-csrf"
					if name == "other_user" {
						user = "other"
					}
					if name == "changed_csrf" {
						csrf = "changed"
					}
					json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"id": user, "platform_admin": name != "not_admin"}, "csrf": csrf, "expires_at": time.Now().Add(time.Hour)})
					return
				}
				if posts.Add(1) != 1 || sessions.Load() != 1 || r.Method != "POST" || r.RequestURI != "/v1/admin/teardown-approval" ||
					r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("X-CSRF-Token") != "test-csrf" ||
					r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "application/json" {
					t.Error("unexpected approval request")
					w.WriteHeader(400)
					return
				}
				if body, err := io.ReadAll(r.Body); err != nil || string(body) != want {
					t.Error("unexpected approval body")
				}
				reply := `{"accepted":true,"statement_sha256":"` + digest + `"}` + "\n"
				switch name {
				case "unauthorized":
					w.WriteHeader(401)
					io.WriteString(w, "test-cookie test-csrf "+want)
					return
				case "redirect":
					http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
					return
				case "wrong_status":
					w.WriteHeader(http.StatusAccepted)
				case "rejected":
					reply = strings.Replace(reply, "true", "false", 1)
				case "wrong_digest":
					reply = strings.Replace(reply, digest, strings.Repeat("c", 64), 1)
				case "duplicate":
					reply = `{"accepted":false,` + reply[1:]
				case "missing_newline":
					reply = strings.TrimSuffix(reply, "\n")
				case "trailing":
					reply += " "
				case "lost_reply":
					panic(http.ErrAbortHandler)
				}
				io.WriteString(w, reply)
			}))
			defer server.Close()
			c, err := Open(Config{Origin: server.URL, StateDirectory: privateDir(t)})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.http.Transport = server.Client().Transport
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := c.Login(ctx, "admin@example.test", "password"); err != nil {
				t.Fatal(err)
			}
			err = c.SubmitTeardownApproval(ctx, digest, signature)
			if name == "accepted" && err != nil || name != "accepted" && err != errTeardownApproval {
				t.Fatal("unexpected approval result")
			}
			wantPosts := int32(1)
			if name == "not_admin" || name == "other_user" || name == "changed_csrf" {
				wantPosts = 0
			}
			if ctx.Err() != nil || sessions.Load() != 1 || posts.Load() != wantPosts || (c.session.Cookie == "") != (name == "unauthorized") {
				t.Fatal("unexpected request count or session state", sessions.Load(), posts.Load())
			}
		})
	}
}
