package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/ccycv/agents-cloud/internal/vmm/firecracker"
)

const failureSecret = "GUEST_SECRET \x1b[31m /private/path token=abc"

// Every stage family keeps its typed cause through wrapping, joining and
// cleanup errors, and no error text reaches the cause.
func TestCheckpointResumeFailureCausePerStage(t *testing.T) {
	guest := fmt.Errorf("guest said %s", failureSecret)
	cases := []struct {
		name string
		err  error
		want FailureCause
	}{
		{"manager_claim busy", checkpointResumeFailure("manager_claim", fmt.Errorf("claim %s: %w", failureSecret, ErrBusy)),
			FailureCause{Version: 1, Stage: "manager_claim", Class: "busy"}},
		{"runtime_cgroup errno", checkpointResumeFailure("runtime_cgroup", &os.PathError{Op: "open", Path: "/sys/fs/cgroup/" + failureSecret, Err: syscall.EACCES}),
			FailureCause{Version: 1, Stage: "runtime_cgroup", Class: "permission", Errno: int(syscall.EACCES), ErrnoName: errnoName(syscall.EACCES)}},
		{"runtime_network command", checkpointResumeFailure("runtime_network", withHostDetail("network setup interface-configuration", fmt.Errorf("persistent network setup interface-configuration: %w", &hostCommandError{text: "bounded network command failed", program: "ip", exit: 2}))),
			FailureCause{Version: 1, Stage: "runtime_network", Class: "unknown", Message: "network setup interface-configuration: ip exit 2"}},
		{"snapshot_load firecracker", checkpointResumeFailure("snapshot_load", fmt.Errorf("load: %w", &firecracker.APIError{Method: "PUT", Path: "/snapshot/load", StatusCode: 400, Fault: failureSecret})),
			FailureCause{Version: 1, Stage: "snapshot_load", Class: "unknown", Message: "firecracker put snapshot load http 400"}},
		{"network_rebind gate", errors.Join(checkpointResumeFailure("network_rebind", withHostDetail("restore gate guest route", &hostCommandError{text: "bounded network command failed", program: "ip", exit: 2})), ErrRecoveryRequired),
			FailureCause{Version: 1, Stage: "network_rebind", Class: "unknown", Message: "restore gate guest route: ip exit 2"}},
		{"network_probe guest output", errors.Join(&CheckpointResumeFailure{Stage: "network_probe", Probe: "http-allow", Err: fmt.Errorf("%w: %w", guest, context.DeadlineExceeded)}, ErrRecoveryRequired),
			FailureCause{Version: 1, Stage: "network_probe", Class: "deadline_exceeded", Probe: "http-allow"}},
		{"guest_ready timeout", checkpointResumeFailure("guest_ready", context.DeadlineExceeded),
			FailureCause{Version: 1, Stage: "guest_ready", Class: "deadline_exceeded"}},
		{"unknown opaque", errors.New(failureSecret),
			FailureCause{Version: 1, Stage: "unknown", Class: "unknown"}},
		{"invalid result", nil,
			FailureCause{Version: 1, Stage: "response_validation", Class: "invalid_result"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := CheckpointResumeFailureCause(tc.err)
			if runtime.GOOS != "linux" && tc.want.Errno != 0 {
				tc.want.Errno, tc.want.ErrnoName = 0, ""
			}
			if got != tc.want {
				t.Fatalf("cause\n got %+v\nwant %+v", got, tc.want)
			}
			if !got.Valid() {
				t.Fatal("projected cause is invalid", got)
			}
			raw, _ := json.Marshal(got)
			for _, leak := range []string{"GUEST_SECRET", "private", "token", "\x1b", "\\u001b"} {
				if strings.Contains(string(raw), leak) {
					t.Fatalf("cause leaked %q: %s", leak, raw)
				}
			}
		})
	}
	if runtime.GOOS == "linux" && errnoName(syscall.EACCES) != "EACCES" {
		t.Fatal("errno name table changed", errnoName(syscall.EACCES))
	}
}

// Wrappers keep the historical error text and errors.Is behavior.
func TestFailureCauseWrappersKeepErrorContract(t *testing.T) {
	inner := fmt.Errorf("x: %w", ErrRecoveryRequired)
	wrapped := withHostDetail("network setup veth-creation", inner)
	if wrapped.Error() != inner.Error() || !errors.Is(wrapped, ErrRecoveryRequired) {
		t.Fatal("host detail changed the error contract")
	}
	if withHostDetail("x", nil) != nil {
		t.Fatal("nil error gained a detail")
	}
	command := &hostCommandError{text: "bounded network command failed", program: "nft", exit: 1}
	if command.Error() != "bounded network command failed" {
		t.Fatal("command text changed")
	}
}

// Untrusted or oversized details never reach the message; the message is cut
// on a detail boundary at MaxFailureCauseMessage.
func TestFailureCauseMessageRedactionAndBounds(t *testing.T) {
	for _, bad := range []string{"/etc/passwd", "Upper case", "guest \x1b[2J", "a.b", strings.Repeat("a", MaxFailureCauseMessage+1), "", " leading", "token=abc"} {
		c := CheckpointResumeFailureCause(checkpointResumeFailure("runtime_api", withHostDetail(bad, errors.New(failureSecret))))
		if c.Message != "" || !c.Valid() {
			t.Fatalf("detail %q escaped: %+v", bad, c)
		}
	}
	for _, program := range []string{"../ip", "IP", "ip exit", strings.Repeat("p", 40)} {
		c := CheckpointResumeFailureCause(&hostCommandError{text: "x", program: program, exit: 1})
		if c.Message != "" {
			t.Fatalf("program %q escaped: %q", program, c.Message)
		}
	}
	if c := CheckpointResumeFailureCause(&hostCommandError{text: "x", program: "ip", exit: -1}); c.Message != "ip did not exit" {
		t.Fatal("signaled command", c.Message)
	}
	if c := CheckpointResumeFailureCause(&firecracker.APIError{Method: "PUT", Path: "/snap shot/../" + failureSecret, StatusCode: 400}); c.Message != "" {
		t.Fatal("untrusted endpoint escaped", c.Message)
	}
	var err error = errors.New("base")
	for i := 0; i < 20; i++ {
		err = withHostDetail(fmt.Sprintf("detail number %02d", i), err)
	}
	c := CheckpointResumeFailureCause(err)
	if len(c.Message) > MaxFailureCauseMessage || !strings.HasPrefix(c.Message, "detail number 19: detail number 18") || !c.Valid() {
		t.Fatalf("unbounded message %d %q", len(c.Message), c.Message)
	}
	if c := CheckpointResumeFailureCause(syscall.Errno(5000)); c.Errno != 0 || c.ErrnoName != "" {
		t.Fatal("out-of-range errno projected", c)
	}
}

func TestFailureCauseValidRejectsOutOfSetValues(t *testing.T) {
	good := FailureCause{Version: 1, Stage: "network_probe", Class: "deadline_exceeded", Probe: "dns-allow", Errno: 22, ErrnoName: "EINVAL", Message: "network setup routes: ip exit 2"}
	if !good.Valid() {
		t.Fatal("valid cause refused")
	}
	for name, mutate := range map[string]func(*FailureCause){
		"version":         func(c *FailureCause) { c.Version = 2 },
		"stage":           func(c *FailureCause) { c.Stage = "guest_said_so" },
		"class":           func(c *FailureCause) { c.Class = "exit_status" },
		"probe":           func(c *FailureCause) { c.Probe = "anything" },
		"probe stage":     func(c *FailureCause) { c.Stage = "guest_ready" },
		"errno no name":   func(c *FailureCause) { c.ErrnoName = "" },
		"name no errno":   func(c *FailureCause) { c.Errno = 0 },
		"errno range":     func(c *FailureCause) { c.Errno = 4096 },
		"errno negative":  func(c *FailureCause) { c.Errno = -1 },
		"errno name form": func(c *FailureCause) { c.ErrnoName = "einval" },
		"message path":    func(c *FailureCause) { c.Message = "open /etc/shadow" },
		"message length":  func(c *FailureCause) { c.Message = strings.Repeat("a", MaxFailureCauseMessage+1) },
		"message ctrl":    func(c *FailureCause) { c.Message = "a\nb" },
		"message space":   func(c *FailureCause) { c.Message = "trailing " },
		"message upper":   func(c *FailureCause) { c.Message = "Guest" },
	} {
		c := good
		mutate(&c)
		if c.Valid() {
			t.Fatalf("%s accepted: %+v", name, c)
		}
	}
	if c := (FailureCause{Version: 1, Stage: "unknown", Class: "unknown"}); !c.Valid() {
		t.Fatal("minimal cause refused")
	}
	if c := (FailureCause{Version: 1, Stage: "response_validation", Class: "invalid_result"}); !c.Valid() {
		t.Fatal("response validation cause refused")
	}
}

type testCauser struct{ cause FailureCause }

func (e testCauser) Error() string                      { return "rejected" }
func (e testCauser) FailureCause() (FailureCause, bool) { return e.cause, true }

func TestFailureCauseOfRequiresValidCarrier(t *testing.T) {
	valid := FailureCause{Version: 1, Stage: "guest_ready", Class: "deadline_exceeded"}
	if c, ok := FailureCauseOf(fmt.Errorf("wrapped: %w", testCauser{valid})); !ok || c != valid {
		t.Fatal("wrapped carrier lost", c, ok)
	}
	if _, ok := FailureCauseOf(testCauser{FailureCause{Version: 1, Stage: "SECRET", Class: "unknown"}}); ok {
		t.Fatal("invalid carried cause accepted")
	}
	if _, ok := FailureCauseOf(errors.New("plain")); ok {
		t.Fatal("plain error has a cause")
	}
}
