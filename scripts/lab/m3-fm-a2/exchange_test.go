//go:build integration && (darwin || linux)

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
)

func id(s string) string { return strings.Repeat(s, 32) }
func fixture(surface string) plan {
	return plan{"disposable-membership-rehearsal-v1", time.Now().UTC().Add(10 * time.Minute), id("5"), id("e") + id("e"), id("f") + id("f"), id("6"), id("7"),
		request{"https://control.test:8443", id("1"), id("2"), 9, id("3"), surface, id("4"), 10}}
}

// The digests are independent vectors from the browser's JSON.stringify.
func observation(r request, at time.Time, removed auth.ProvisionReceipt) evidence {
	hash, mode := "3b7bf5e1b655403340dcf5d41105422ee72b0c36e5e3627d0bba679a87f4042d", "control"
	if r.Surface == "desktop" {
		hash, mode = "d8d7308e6989fae6e28bc2ea0391d15ae6a0cee2e4fe5464243b9a74ecd3749d", "view"
	}
	elapsed := time.Now().UnixMilli() - at.UnixMilli()
	return evidence{1, r.Surface, mode, hash, at.UTC().Format(milliseconds), removed.CreatedAt.UTC().Format(milliseconds), r.ClockErrorMS, elapsed, at.UnixMilli() + elapsed - removed.CreatedAt.UnixMilli(), 4401, "unauthorized", 403, true}
}

func TestExchange(t *testing.T) {
	for _, test := range []struct {
		name        string
		writes      int
		proof, pass bool
	}{
		{"terminal", 2, true, true}, {"desktop", 2, true, true},
		{"wrong_admin", 0, false, false}, {"expired_session", 0, false, false},
		{"administrator_target", 0, false, false}, {"disabled_target", 0, false, false},
		{"duplicate", 0, false, false}, {"old_challenge", 0, false, false}, {"target_override", 0, false, false},
		{"admin_changed", 0, false, false}, {"lost_removal", 2, true, false}, {"lost_restore", 2, true, false},
		{"missing_lookup", 1, false, false}, {"conflicting_inventory", 1, false, false},
		{"disconnect", 2, true, false}, {"cancel", 2, true, false}, {"failed", 2, true, false},
		{"wrong_login", 2, true, false}, {"wrong_correlation", 2, true, false}, {"timeout", 2, true, false},
		{"old_verification", 2, true, false}, {"lost_verification", 2, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := fixture("terminal")
			if test.name == "desktop" {
				p = fixture("desktop")
			}
			r := p.Request
			current := r.role()
			var removed, restored auth.ProvisionReceipt
			sessions, writes := 0, 0
			cli := func(ctx context.Context, action string, _ []byte, _ ...string) ([]byte, error) {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				switch action {
				case "session":
					sessions++
					admin, expires := p.Admin, p.Expires.Add(time.Hour)
					if test.name == "wrong_admin" || (test.name == "admin_changed" && sessions == 2) {
						admin = r.User
					}
					if test.name == "expired_session" {
						expires = time.Now().Add(-time.Hour)
					}
					raw, err := json.MarshalIndent(map[string]any{"expires_at": expires, "user": map[string]any{"email": "private@example.test", "id": admin, "platform_admin": true}}, "", "  ")
					return append(raw, '\n'), err
				case "project-members":
					list := auth.ProvisionInventory{Entries: []auth.ProvisionEntry{{ID: id("0"), Role: "owner"}}}
					if current != "" {
						list.Entries = append(list.Entries, auth.ProvisionEntry{
							ID: r.User, Role: current,
							PlatformAdmin: test.name == "administrator_target", Disabled: test.name == "disabled_target",
						})
					}
					if test.name == "conflicting_inventory" && writes == 1 {
						list.Entries[0].Disabled = true
					}
					return json.Marshal(list)
				case "member-remove":
					writes++
					current = ""
					removed = auth.ProvisionReceipt{ID: id("9"), Action: "member.remove", ProjectID: r.Project, UserID: r.User, CreatedAt: time.Now().UTC()}
					if test.name == "lost_removal" {
						return nil, io.EOF
					}
					return json.Marshal(removed)
				case "member-remove-receipt":
					if test.name == "missing_lookup" {
						return nil, io.EOF
					}
					return json.Marshal(removed)
				case "member-set":
					writes++
					current = r.role()
					restored = auth.ProvisionReceipt{ID: id("a"), Action: "member.set", ProjectID: r.Project, UserID: r.User, Role: current, CreatedAt: time.Now().UTC()}
					if test.name == "lost_restore" {
						return nil, io.EOF
					}
					return json.Marshal(restored)
				case "member-set-receipt":
					return json.Marshal(restored)
				}
				t.Errorf("unknown command")
				return nil, refused
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			server, peer := net.Pipe()
			defer peer.Close()
			var result outcome
			done := make(chan bool, 1)
			go func() { ok := p.exchange(ctx, server, cli, &result); server.Close(); done <- ok }()
			func() {
				defer peer.Close()
				reader := bufio.NewReader(peer)
				var start struct {
					Stage     string  `json:"stage"`
					Request   request `json:"request"`
					Challenge string  `json:"challenge"`
				}
				if !receive(reader, &start) {
					return
				}
				if start.Stage != "ready" || start.Request != r || !hexID.MatchString(start.Challenge) {
					t.Error("wrong arm scope")
					return
				}
				send := json.NewEncoder(peer)
				at := time.Now()
				switch test.name {
				case "duplicate":
					fmt.Fprintf(peer, "{\"stage\":\"remove\",\"stage\":\"remove\",\"challenge\":%q}\n", start.Challenge)
					return
				case "old_challenge":
					send.Encode(stage{"remove", id("e")})
					return
				case "target_override":
					fmt.Fprintf(peer, "{\"stage\":\"remove\",\"challenge\":%q,\"user_id\":%q}\n", start.Challenge, p.Admin)
					return
				}
				if send.Encode(stage{"remove", start.Challenge}) != nil {
					return
				}
				var removal struct {
					Stage   string                `json:"stage"`
					Receipt auth.ProvisionReceipt `json:"receipt"`
				}
				if !receive(reader, &removal) {
					return
				}
				if removal.Stage != "removed" || removal.Receipt.UserID != r.User || removal.Receipt.ID != id("9") {
					t.Error("wrong removal")
					return
				}
				e := observation(r, at, removal.Receipt)
				switch test.name {
				case "disconnect":
					return
				case "cancel":
					cancel()
					return
				case "failed":
					fmt.Fprintln(peer, `{"stage":"failed"}`)
					return
				case "wrong_login":
					e.SameLogin = false
				case "wrong_correlation":
					e.Digest = id("f") + id("f")
				case "timeout":
					e.Elapsed = 10001
				}
				if send.Encode(struct {
					Stage    string   `json:"stage"`
					Evidence evidence `json:"evidence"`
				}{"observed", e}) != nil {
					return
				}
				var restored stage
				if !receive(reader, &restored) {
					return
				}
				if restored.Name != "restored" || !hexID.MatchString(restored.Challenge) || restored.Challenge == start.Challenge {
					t.Error("invalid restoration message")
					return
				}
				if test.name == "lost_verification" {
					return
				}
				if test.name == "old_verification" {
					restored.Challenge = start.Challenge
				}
				send.Encode(stage{"verified", restored.Challenge})
			}()
			ok := <-done
			if ok != test.pass || writes != test.writes || (result.Restoration != nil) != test.proof || (test.proof && (result.Removal == nil || current != r.role())) ||
				(ok && result.Observation == nil) {
				t.Fatalf("verified=%t writes=%d confirmed=%t", ok, writes, result.Restoration != nil)
			}
			raw, _ := json.Marshal(result)
			for _, secret := range []string{"private@example.test", p.Admin, p.RemoveName, p.RestoreName} {
				if bytes.Contains(raw, []byte(secret)) {
					t.Error("administrator detail in report")
				}
			}
		})
	}
}

func TestRejectMismatchedObservation(t *testing.T) {
	r := fixture("terminal").Request
	at := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Second)
	receipt := auth.ProvisionReceipt{ID: id("9"), CreatedAt: at.Add(20 * time.Millisecond)}
	good := observation(r, at, receipt)
	good.Elapsed, good.Difference = 12, -8
	valid := func(e evidence) bool {
		return e.valid(r, receipt, at.UnixMilli(), at.UnixMilli()+5, at.UnixMilli()+100)
	}
	if !valid(good) {
		t.Fatal("valid signed difference within error bound rejected")
	}
	for i, change := range []func(*evidence){
		func(e *evidence) { e.Code = 1000 }, func(e *evidence) { e.Reason = "closed" }, func(e *evidence) { e.Ticket = 401 },
		func(e *evidence) { e.Surface = "desktop" }, func(e *evidence) { e.Mode = "view" }, func(e *evidence) { e.Clock++ },
		func(e *evidence) { e.Started = e.ReceiptAt }, func(e *evidence) { e.ReceiptAt = e.Started }, func(e *evidence) { e.Difference++ },
		func(e *evidence) { e.Elapsed = 9; e.Difference = -11 }, func(e *evidence) { e.Elapsed = 101; e.Difference = 81 },
	} {
		changed := good
		change(&changed)
		if valid(changed) {
			t.Errorf("accepted change %d", i)
		}
	}
}
