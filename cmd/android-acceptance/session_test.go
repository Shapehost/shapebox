package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/androidacceptance"
	"github.com/shapehost/shapebox/internal/userclient"
)

func TestManagedSessionCleanup(t *testing.T) {
	for _, fault := range []string{"success", "partial_login", "partial_and_logout", "operator_logout", "foreign_logout", "both_logout", "accepted", "json", "partial_store"} {
		t.Run(fault, func(t *testing.T) {
			partial := strings.HasPrefix(fault, "partial")
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			state := filepath.Join(dir, "state")
			storeFailure := fault == "partial_store"
			var mu sync.Mutex
			var seen []string
			reject := func(role string) bool {
				return role == "operator" && (fault == "accepted" || fault == "json") || fault == "both_logout" || fault == role+"_logout" || fault == "partial_and_logout"
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" {
					t.Error("wrong method")
					w.WriteHeader(400)
					return
				}
				switch r.URL.Path {
				case "/v1/login":
					var body map[string]string
					if json.NewDecoder(r.Body).Decode(&body) != nil {
						w.WriteHeader(400)
						return
					}
					role := "operator"
					if body["email"] == "foreign@example.test" {
						role = "foreign"
						if partial {
							w.WriteHeader(403)
							return
						}
					}
					if storeFailure {
						if e := os.Mkdir(filepath.Join(state, role, "session.json"), 0700); e != nil {
							t.Error(e)
						}
					}
					http.SetCookie(w, &http.Cookie{Name: "__Host-shapebox", Value: "private-" + role, Path: "/", Secure: true, HttpOnly: true})
					fmt.Fprintf(w, `{"user":{"id":%q},"csrf":%q,"expires_at":%q}`, role, "csrf-"+role, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
				case "/v1/logout":
					cookie, err := r.Cookie("__Host-shapebox")
					if err != nil {
						t.Error("missing cookie")
						w.WriteHeader(400)
						return
					}
					role := strings.TrimPrefix(cookie.Value, "private-")
					if r.Header.Get("X-CSRF-Token") != "csrf-"+role {
						t.Error("missing CSRF")
					}
					mu.Lock()
					seen = append(seen, role)
					mu.Unlock()
					if storeFailure {
						if e := os.Remove(filepath.Join(state, role, "session.json")); e != nil {
							t.Error(e)
						}
					}
					if reject(role) {
						if fault == "json" || fault == "accepted" {
							if fault == "accepted" {
								w.WriteHeader(202)
							}
							io.WriteString(w, "{}")
							return
						}
						w.WriteHeader(503)
						io.WriteString(w, `{"error":"private_error"}`)
						return
					}
					w.WriteHeader(204)
				default:
					t.Error("unexpected route")
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			ca := filepath.Join(dir, "ca.pem")
			if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}

			if partial {
				cfg := fixture(t, func(c map[string]any) { c["origin"] = srv.URL; c["ca_file"] = ca })
				in, err := os.CreateTemp(dir, "stdin")
				if err != nil {
					t.Fatal(err)
				}
				defer in.Close()
				if _, err = in.WriteString("one\ntwo\n"); err != nil {
					t.Fatal(err)
				}
				if _, err = in.Seek(0, 0); err != nil {
					t.Fatal(err)
				}
				err = run([]string{"--config", cfg, "--state-dir", state, "--output", filepath.Join(dir, "out")}, in, io.Discard)
				if err == nil || !strings.Contains(err.Error(), map[bool]string{true: "operator login", false: "foreign login"}[storeFailure]) || strings.Contains(err.Error(), "private_error") || strings.Contains(err.Error(), "logout_operator") != reject("operator") {
					t.Fatal(err)
				}
			} else {
				var sessions []acceptanceSession
				for _, role := range []string{"operator", "foreign"} {
					c, e := userclient.Open(userclient.Config{Origin: srv.URL, CAFile: ca, StateDirectory: filepath.Join(state, role)})
					if e != nil {
						t.Fatal(e)
					}
					if e = c.Login(t.Context(), role+"@example.test", "synthetic"); e != nil {
						t.Fatal(e)
					}
					sessions = append(sessions, acceptanceSession{role, c})
				}
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				report := &androidacceptance.Report{StartedAt: time.Now(), Passed: true}
				err = endSessions(ctx, sessions, report)
				if (err == nil) != (fault == "success") || report.Passed != (err == nil) || len(report.Assertions) != 2 || strings.Contains(fmt.Sprint(err, report), "private_error") {
					t.Fatal("incorrect session result", err)
				}
				failed := 0
				for i, s := range sessions {
					if reject(s.role) {
						failed++
					}
					if report.Assertions[i].ID != "logout_"+s.role || report.Assertions[i].Passed == reject(s.role) {
						t.Fatal(report.Assertions)
					}
				}
				if len(report.Failures) != failed {
					t.Fatal(report.Failures)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if strings.Join(seen, ",") != map[bool]string{true: "operator", false: "operator,foreign"}[partial] {
				t.Fatal(seen)
			}
			for _, role := range seen {
				data, e := os.ReadFile(filepath.Join(state, role, "session.json"))
				if e != nil || strings.Contains(string(data), "private-"+role) != reject(role) {
					t.Fatal("unexpected session state", role, e)
				}
			}
		})
	}
}
