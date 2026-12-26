package userclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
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

// Construct the v2 wire statement independently of the issuer.
func approvalStatement(t *testing.T, key [32]byte) []byte {
	t.Helper()
	var wire struct {
		Pins struct {
			Scope struct {
				Installation struct {
					PlanFile, Intent, Complete, DataIdentity, Enrollment [32]byte
				}
				Schema, Actor, NodeID, GenerationSHA256, InstallPlanSHA256, Challenge, QualificationChallengeID string
				Snapshot                                                                                        uint64
				Key                                                                                             [32]byte
			}
			SecondAdmin string
			Keys        [2][32]byte
			Tip         teardownproof.AssignmentAnchor
		}
		AssignmentsSHA256                string
		InventorySHA256, SignatureSHA256 [32]byte
	}
	s := &wire.Pins.Scope
	i := &s.Installation
	i.PlanFile, i.Intent, i.Complete, i.DataIdentity, i.Enrollment = [32]byte{1}, [32]byte{2}, [32]byte{3}, [32]byte{4}, [32]byte{5}
	s.Schema, s.Actor, s.NodeID, s.Snapshot, s.Key = "public", "admin", "node", 1, [32]byte{6}
	s.GenerationSHA256, s.InstallPlanSHA256 = strings.Repeat("a", 64), strings.Repeat("b", 64)
	s.Challenge, s.QualificationChallengeID = strings.Repeat("c", 64), strings.Repeat("d", 32)
	wire.Pins.SecondAdmin, wire.Pins.Keys = "second", [2][32]byte{{7}, key}
	wire.Pins.Tip = teardownproof.AssignmentAnchor{NodeID: s.NodeID, InstallPlanSHA256: s.InstallPlanSHA256, GenerationSHA256: s.GenerationSHA256, Seq: 2, Hash: [32]byte{8}}
	wire.InventorySHA256, wire.SignatureSHA256 = [32]byte{9}, [32]byte{10}
	b, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte("shapebox/teardown-export-approval/v2\x00"), b...)
}

func TestApproveTeardownExport(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	statement := approvalStatement(t, [32]byte(pub))
	sum := sha256.Sum256(statement)
	digest := hex.EncodeToString(sum[:])
	want := `{"statement_sha256":"` + digest + `","signature":"` + base64.StdEncoding.EncodeToString(ed25519.Sign(private, statement)) + `"}`
	for _, tc := range []struct {
		name                 string
		checks, signs, posts int32
	}{
		{"accepted", 2, 1, 1},
		{"lost_reply", 2, 1, 1},
		{"not_admin", 1, 0, 0},
		{"wrong_review", 1, 0, 0},
		{"other_actor", 1, 0, 0},
		{"changed_cookie", 1, 1, 0},
		{"canceled", 1, 1, 0},
		{"revoked", 2, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var checks, signs, posts atomic.Int32
			user := "second"
			if tc.name == "other_actor" {
				user = "admin"
			}
			expires := time.Now().Add(time.Minute)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" && r.RequestURI == "/v1/session" {
					n := checks.Add(1)
					if signs.Load() != n-1 {
						t.Error("session checks must bracket signing")
					}
					admin := tc.name != "not_admin" && !(tc.name == "revoked" && n == 2)
					json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"id": user, "platform_admin": admin}, "csrf": "csrf", "expires_at": expires})
					return
				}
				if posts.Add(1) != 1 || checks.Load() != 2 || r.Method != "POST" || r.RequestURI != "/v1/admin/teardown-approval" {
					t.Error("unexpected submission")
				}
				if body, err := io.ReadAll(r.Body); err != nil || string(body) != want {
					t.Error("unexpected approval body")
				}
				if tc.name == "lost_reply" {
					panic(http.ErrAbortHandler)
				}
				io.WriteString(w, `{"accepted":true,"statement_sha256":"`+digest+`"}`+"\n")
			}))
			defer server.Close()
			c, err := Open(Config{Origin: server.URL, StateDirectory: privateDir(t)})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.http.Transport = server.Client().Transport
			c.session = session{Version: 1, Origin: server.URL, UserID: user, Cookie: "cookie", CSRF: "csrf", ExpiresAt: expires.Add(time.Hour)}
			review := digest
			if tc.name == "wrong_review" {
				review = strings.Repeat("0", 64)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			err = c.ApproveTeardownExport(ctx, statement, review, [32]byte(pub), func(step context.Context, b []byte) ([]byte, error) {
				signs.Add(1)
				if deadline, ok := step.Deadline(); !ok || deadline.After(expires) || checks.Load() != 1 || !bytes.Equal(b, statement) {
					t.Fatal("signing outside the checked session or review")
				}
				switch tc.name {
				case "changed_cookie":
					c.session.Cookie = "replacement"
				case "canceled":
					cancel()
				}
				return ed25519.Sign(private, b), nil
			})
			if tc.name == "accepted" && err != nil || tc.name != "accepted" && err != errTeardownApproval {
				t.Fatal("unexpected approval result")
			}
			if checks.Load() != tc.checks || signs.Load() != tc.signs || posts.Load() != tc.posts {
				t.Fatal("unexpected session checks, signatures or submissions", checks.Load(), signs.Load(), posts.Load())
			}
		})
	}
}
