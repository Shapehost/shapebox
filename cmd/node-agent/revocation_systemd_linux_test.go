package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

// The hosted runner and local KVM probe have separate admission checks.
func TestRevokedAgentSystemd(t *testing.T) {
	const opt = "SHAPEBOX_TEST_REVOKED_SERVICE"
	if os.Getenv(opt) == "" {
		t.Skip("requires disposable GitHub-hosted systemd")
	}
	comm, err := os.ReadFile("/proc/1/comm")
	if os.Getenv(opt) != "github-hosted-ubuntu-24.04" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("ImageOS") != "ubuntu24" || os.Geteuid() == 0 || os.Getegid() == 0 || err != nil || string(comm) != "systemd\n" {
		t.Fatal("expected an unprivileged disposable Ubuntu runner")
	}
	checkRevokedAgentSystemd(t)
}

// Keep the observations identical in both disposable environments.
func checkRevokedAgentSystemd(t *testing.T) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(filepath.Dir(self), "node-agent")
	cp := newAgentCP(t)
	cp.answer(403, `{"error":"node_revoked","node_id":"`+agentTestNode+`"}`)
	var prior []byte
	var identity os.FileInfo
	var firstInvocation string

	var token [16]byte
	rand.Read(token[:])
	name := "shapebox-revocation-" + hex.EncodeToString(token[:]) + ".service"
	for attempt := 1; attempt <= 2; attempt++ {
		// The stop observer inherits only this transient unit's unprivileged
		// credentials. One record per invocation detects unexpected restarts.
		ctx, cancel := context.WithTimeout(t.Context(), 80*time.Second)
		cmd := exec.CommandContext(ctx, "/usr/bin/sudo", "-n", "/usr/bin/systemd-run", "--unit="+name, "--wait", "--collect", "--pipe", "--quiet",
			"--uid="+strconv.Itoa(os.Geteuid()), "--gid="+strconv.Itoa(os.Getegid()),
			"-p", "Type=simple", "-p", "Restart=on-failure", "-p", "RestartSec=10s",
			"-p", "SuccessExitStatus=77", "-p", "RestartPreventExitStatus=77",
			"-p", "NoNewPrivileges=yes", "-p", "UMask=0077", "-p", "RuntimeMaxSec=15s",
			"-p", "StartLimitIntervalSec=300", "-p", "StartLimitBurst=2", "-p", "TimeoutStopSec=5s",
			"-p", "ExecStopPost=/usr/bin/printenv SERVICE_RESULT EXIT_CODE EXIT_STATUS INVOCATION_ID",
			"--", binary, "run", "--ensure-enrolled", "--config", cp.config)
		cmd.WaitDelay = 2 * time.Second
		var log bytes.Buffer
		cmd.Stderr = &log
		out, err := cmd.Output()
		cancel()
		if err != nil {
			t.Fatalf("systemd invocation %d: %v (stdout=%d bytes, stderr=%d bytes)", attempt, err, len(out), log.Len())
		}
		fields := strings.Split(string(out), "\n")
		if len(fields) != 5 || fields[0] != "success" || fields[1] != "exited" || fields[2] != "77" || !regexp.MustCompile("^[0-9a-f]{32}$").MatchString(fields[3]) || fields[3] == firstInvocation || fields[4] != "" || log.String() != nodeclient.RevokedMessage+"\n" {
			t.Fatalf("invocation %d lacks one clean exit 77 and one revocation message (lines=%d, stderr bytes=%d)", attempt, strings.Count(string(out), "\n"), log.Len())
		}
		firstInvocation = fields[3]
		path := filepath.Join(cp.state, "revoked.json")
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
			t.Fatal("unexpected marker owner or mode")
		}
		raw, err := os.ReadFile(path)
		var marker struct {
			Node string `json:"node_id"`
		}
		if err != nil || json.Unmarshal(raw, &marker) != nil || marker.Node != agentTestNode {
			t.Fatal("missing node-bound marker")
		}
		if attempt == 1 {
			prior, identity = raw, info
			// A second explicit start must stop locally even if the server would
			// now accept heartbeats. Do not retry either command.
			cp.answer(200, "{}")
		} else if !os.SameFile(identity, info) || !bytes.Equal(raw, prior) {
			t.Fatal("revocation marker replaced or changed")
		}
		// Reuse the name only after the transient unit has been collected.
		// The request counters also span three restart delays.
		time.Sleep(30 * time.Second)
		check, finish := context.WithTimeout(t.Context(), 5*time.Second)
		units, err := exec.CommandContext(check, "/usr/bin/systemctl", "list-units", "--all", "--output=json", "--no-pager", name).Output()
		finish()
		var rows []json.RawMessage
		if err != nil || json.Unmarshal(units, &rows) != nil || rows == nil || len(rows) != 0 {
			t.Fatal("transient unit collection unconfirmed")
		}
		if cp.redeemed.Load() != 1 || cp.heartbeats.Load() != 1 {
			t.Fatal("unexpected enrollment or heartbeat count")
		}
		t.Logf("start %d: systemd success, exit 77, one enrollment and heartbeat in total", attempt)
	}
}
