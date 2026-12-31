//go:build integration && (darwin || linux)

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPlanBounds(t *testing.T) {
	good := fixture("desktop")
	now := time.Now()
	if !good.valid(now) {
		t.Fatal("valid fixture rejected")
	}
	for i, change := range []func(*plan){
		func(p *plan) { p.Scope = "production" }, func(p *plan) { p.Expires = now }, func(p *plan) { p.Expires = now.Add(time.Hour) },
		func(p *plan) { p.Admin = p.Request.User }, func(p *plan) { p.RemoveName = p.RestoreName }, func(p *plan) { p.Request.Receipt = p.Request.Project },
		func(p *plan) { p.CAHash = p.CLIHash }, func(p *plan) { p.Request.User = "" }, func(p *plan) { p.Request.Surface = "control" },
		func(p *plan) { p.Request.ClockErrorMS = -1 }, func(p *plan) { p.Request.ClockErrorMS = 1001 },
		func(p *plan) { p.Request.Generation = 1 << 53 }, func(p *plan) { p.Request.Generation = 0 },
	} {
		p := good
		change(&p)
		if p.valid(now) {
			t.Errorf("accepted change %d", i)
		}
	}
	for _, origin := range []string{"http://control.test", "https://user@control.test", "https://Control.test", "https://control.test:443", "https://control.test:", "https://control.test:0001", "https://control.test?", "https://control.test/", "https://control.test#host", "https://cont%20rol.test", "https://control.test:65536"} {
		if originOK(origin) {
			t.Error("accepted a noncanonical origin")
		}
	}
}

func testRoot(t *testing.T) (string, plan) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(root, 0700) != nil || os.Mkdir(filepath.Join(root, "admin"), 0700) != nil {
		t.Fatal("private kit")
	}
	p := fixture("terminal")
	p.CAHash = writeInput(t, root, "ca.pem", []byte("test only"), 0600)
	p.CLIHash = writeInput(t, root, "shapebox", []byte("#!/bin/sh\nexit 1\n"), 0700)
	return root, p
}
func writeInput(t *testing.T, root, file string, data []byte, mode os.FileMode) string {
	t.Helper()
	if os.WriteFile(filepath.Join(root, file), data, mode) != nil {
		t.Fatal("test kit write")
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestPrivateClaim(t *testing.T) {
	for _, name := range []string{"refused_session", "wrong_pin", "duplicate", "extra", "missing_bound", "reused_request", "public_directory", "symlink", "claimed", "result"} {
		t.Run(name, func(t *testing.T) {
			root, p := testRoot(t)
			raw, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "duplicate":
				raw = []byte(`{"scope":"disposable-membership-rehearsal-v1",` + string(raw[1:]))
			case "extra":
				raw = []byte(`{"target":"elsewhere",` + string(raw[1:]))
			case "missing_bound":
				raw = []byte(strings.Replace(string(raw), `,"clock_error_ms":10`, "", 1))
			case "public_directory":
				if os.Chmod(root, 0755) != nil {
					t.Fatal("mode")
				}
			case "reused_request":
				writeInput(t, root, "admin/request-operator-"+p.RestoreName+".json", []byte("{}"), 0600)
			case "claimed", "result":
				writeInput(t, root, name+".json", []byte("original"), 0600)
			}
			pin := writeInput(t, root, "plan.json", raw, 0600)
			if name == "wrong_pin" {
				pin = p.CAHash
			}
			if name == "symlink" {
				link := filepath.Join(filepath.Dir(root), "alias")
				if os.Symlink(root, link) != nil {
					t.Fatal("link")
				}
				root = link
			}
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			if rehearse(ctx, a, root, pin) {
				t.Fatal("unapproved CLI session passed")
			}
			claim, _ := os.ReadFile(filepath.Join(root, "claimed.json"))
			report, _ := os.ReadFile(filepath.Join(root, "result.json"))
			if name == "refused_session" {
				var result outcome
				if len(claim) == 0 || json.Unmarshal(report, &result) != nil || result.Plan != pin || result.Attempt || result.Verified {
					t.Fatal("expected durable refusal")
				}
				if rehearse(ctx, a, root, pin) {
					t.Fatal("replayed claim")
				}
			} else if name == "claimed" {
				if string(claim) != "original" || len(report) != 0 {
					t.Fatal("claim overwritten")
				}
			} else if name == "result" {
				if string(report) != "original" || len(claim) != 0 {
					t.Fatal("result overwritten")
				}
			} else if len(claim) != 0 || len(report) != 0 {
				t.Fatal("claimed invalid inputs")
			}
		})
	}
}

func TestPinsRechecked(t *testing.T) {
	root, p := testRoot(t)
	p.CLIHash = writeInput(t, root, "shapebox", []byte("#!/bin/sh\n[ -z \"$SHAPEBOX_PRIVATE_CANARY\" ] && [ \"$1 $2\" = \"user session\" ] && printf ok\n"), 0700)
	t.Setenv("SHAPEBOX_PRIVATE_CANARY", "do not inherit")
	state, _ := private(filepath.Join(root, "admin"), os.ModeDir|0700)
	cli := p.administrator(root, state)
	raw, err := cli(t.Context(), "session", nil)
	if err != nil || string(raw) != "ok" {
		t.Fatal("private command failed")
	}
	writeInput(t, root, "ca.pem", []byte("changed"), 0600)
	if _, err := cli(t.Context(), "session", nil); err == nil {
		t.Fatal("accepted changed CA")
	}
	writeInput(t, root, "ca.pem", []byte("test only"), 0600)
	writeInput(t, root, "shapebox", []byte("#!/bin/sh\nexit 0\n"), 0700)
	if _, err := cli(t.Context(), "session", nil); err == nil {
		t.Fatal("accepted changed executable")
	}
}
