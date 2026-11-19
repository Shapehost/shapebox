// Command m5_fake_node_agent is a synthetic node-agent for the disposable
// systemd container test of the M5 delivery and handoff payloads
// (scripts/lab/test_m5_delivery_systemd.py). It is never a lab or production
// binary: it creates no VM, opens no network connection and holds no secret.
//
// It models only what the wrappers depend on:
//   - `run`: the long-running daemon. It holds the exclusive node state lock
//     (flock on the state binding), as the real agent does, so a CLI started
//     while the daemon still runs fails. If the state binding holds a
//     `crash-once` file, it removes it and exits 1 half a second later instead.
//   - `helper`: the Type=notify root helper. It sends READY=1. When
//     /run/m5-fake/kvm-hold exists it first starts a child that keeps a
//     descriptor of /dev/kvm open (the synthetic device of the test), which is
//     what the handoff's frozen no-KVM inventory must refuse.
//   - `network-prepare`: the oneshot forwarding preparation; exits 0.
//   - every allowlisted CLI: reads its credential config and the state binding
//     as UID/GID 61002, takes the state lock without waiting, prints one JSON
//     line and exits. A selector that starts with "77" exits 77 (the revoked
//     exit status, #472), "17" exits 17, "55" first sleeps 6 s, and "0e"
//     exits 0 without printing anything (a zero exit with no typed receipt).
//     Besides its own fields, the line carries the real node-agent's typed
//     receipt fields for the command (cmd/node-agent: phase, operation_id,
//     command_sha256, checkpoint_id, preparation.id, evidence_sha256,
//     policy_sha256, execution_authorized), which deliver.sh checks.
//
// Build: CGO_ENABLED=0 go build -trimpath -ldflags "-X main.revision=A" .
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

var revision = "unset"

const (
	credentialConfig = "/run/credentials/agents-cloud-node.service/node.json"
	stateDir         = "/var/lib/agents-cloud-node"
	kvmHoldMarker    = "/run/m5-fake/kvm-hold"
)

func main() {
	if len(os.Args) < 2 {
		os.Exit(64)
	}
	switch os.Args[1] {
	case "run":
		daemon(os.Args[2:])
	case "helper":
		helper(os.Args[2:])
	case "kvm-hold":
		f, e := os.Open("/dev/kvm")
		if e != nil {
			os.Exit(65)
		}
		defer f.Close()
		waitForTerm()
	case "network-prepare":
		if len(os.Args) != 4 || os.Args[2] != "--config" || os.Args[3] != "/etc/agents-cloud-services/network.json" {
			os.Exit(66)
		}
	default:
		cli(os.Args[1], os.Args[2:])
	}
}

func waitForTerm() {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM, syscall.SIGINT)
	<-c
}

func stateLock() (*os.File, error) {
	f, e := os.OpenFile(stateDir+"/fake-state.lock", os.O_RDWR|os.O_CREATE, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}

func daemon(args []string) {
	if strings.Join(args, " ") != "--ensure-enrolled --config "+credentialConfig {
		os.Exit(67)
	}
	if _, e := os.ReadFile(credentialConfig); e != nil {
		os.Exit(68)
	}
	// A daemon start that fails once (the marker is consumed), as a crash would.
	if os.Remove(stateDir+"/crash-once") == nil {
		fmt.Fprintln(os.Stderr, "fake daemon: crash-once marker consumed, exiting 1")
		// Past the exec check, inside the wrapper's settle window.
		time.Sleep(500 * time.Millisecond)
		os.Exit(1)
	}
	lock, e := stateLock()
	if e != nil {
		fmt.Fprintln(os.Stderr, "fake daemon: node state lock held")
		os.Exit(69)
	}
	defer lock.Close()
	waitForTerm()
}

func helper(args []string) {
	if len(args) != 2 || args[0] != "--config" {
		os.Exit(70)
	}
	if _, e := os.ReadFile(args[1]); e != nil {
		os.Exit(71)
	}
	if _, e := os.Stat(kvmHoldMarker); e == nil {
		child := exec.Command("/proc/self/exe", "kvm-hold")
		if child.Start() != nil {
			os.Exit(72)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if socket := os.Getenv("NOTIFY_SOCKET"); socket != "" {
		conn, e := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socket, Net: "unixgram"})
		if e != nil {
			os.Exit(73)
		}
		if _, e = conn.Write([]byte("READY=1")); e != nil {
			os.Exit(74)
		}
		conn.Close()
	}
	waitForTerm()
}

var selectorFlags = map[string]bool{"--operation": true, "--checkpoint": true, "--preparation": true}

func cli(command string, args []string) {
	allowed := map[string]bool{
		"checkpoint-recovery-deliver": true, "checkpoint-transition-deliver": true,
		"checkpoint-transition-evidence": true, "checkpoint-transition-accept": true,
		"checkpoint-transition-resume": true, "ordinary-resume-recovery-deliver": true,
	}
	if !allowed[command] || len(args)%2 != 0 {
		os.Exit(75)
	}
	flags := map[string]string{}
	for i := 0; i < len(args); i += 2 {
		if !strings.HasPrefix(args[i], "--") {
			os.Exit(76)
		}
		flags[args[i]] = args[i+1]
	}
	if flags["--config"] != credentialConfig {
		os.Exit(78)
	}
	out := map[string]any{"version": 1, "fake": true, "revision": revision, "command": command,
		"uid": os.Geteuid(), "gid": os.Getegid(), "flags": flags}
	_, e := os.ReadFile(credentialConfig)
	out["credential_read"] = e == nil
	marker, e := os.ReadFile(stateDir + "/marker")
	out["state_binding_read"] = e == nil && string(marker) == "installed-state"
	if path, ok := flags["--input-file"]; ok {
		raw, e := os.ReadFile(path)
		if e != nil {
			fmt.Fprintln(os.Stderr, "fake cli: input credential unreadable:", e)
			os.Exit(79)
		}
		sum := sha256.Sum256(raw)
		out["input_sha256"] = hex.EncodeToString(sum[:])
	}
	lock, e := stateLock()
	if e != nil {
		fmt.Fprintln(os.Stderr, "fake cli: node state lock held by the daemon")
		os.Exit(80)
	}
	defer lock.Close()
	selector := ""
	for name := range selectorFlags {
		if v, ok := flags[name]; ok {
			selector = v
		}
	}
	if strings.HasPrefix(selector, "55") {
		time.Sleep(6 * time.Second)
	}
	if strings.HasPrefix(selector, "0e") {
		return
	}
	out["delivery_completed"] = !strings.HasPrefix(selector, "77") && !strings.HasPrefix(selector, "17")
	switch command {
	case "checkpoint-transition-evidence":
		policy := sha256.Sum256([]byte("fake policy"))
		out["evidence"] = map[string]any{"fake": true}
		out["evidence_sha256"] = out["input_sha256"]
		out["policy_sha256"] = hex.EncodeToString(policy[:])
		out["execution_authorized"] = false
	case "checkpoint-transition-accept":
		out["preparation"] = map[string]any{"id": flags["--preparation"]}
		out["execution_authorized"] = false
	case "checkpoint-transition-resume":
		out["checkpoint_id"] = flags["--checkpoint"]
		out["command_sha256"] = flags["--command-sha256"]
	case "ordinary-resume-recovery-deliver":
		out["phase"] = "ordinary-resume-recovery"
		out["operation_id"] = flags["--operation"]
		out["command_sha256"] = flags["--command-sha256"]
	default:
		out["phase"] = flags["--phase"]
		out["operation_id"] = flags["--operation"]
		out["command_sha256"] = flags["--command-sha256"]
	}
	json.NewEncoder(os.Stdout).Encode(out)
	switch {
	case strings.HasPrefix(selector, "77"):
		lock.Close()
		os.Exit(77)
	case strings.HasPrefix(selector, "17"):
		lock.Close()
		os.Exit(17)
	}
}
