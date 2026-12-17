//go:build linux || darwin

package guestprotocol

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Run only the offline host observer. Its Popen status is synthetic even
// when the Linux caller is sampling a real, blocked PTY manager.
func checkProbePipe(t *testing.T, boot, digest, id string, sample func(string) map[string]string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-I", "-B", "../../scripts/lab/test_m3_pending_write_pipe.py", "--go-probe")
	requests, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	replies, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		replies.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("offline host refused observation: %v", err)
		}
	}()
	// Send test expectations privately before starting the wire protocol.
	if _, err = fmt.Fprintln(replies, boot, digest, id); err != nil {
		t.Fatal(err)
	}
	if !serveProbePair(requests, replies, sample) {
		t.Fatal("pending-write sample unavailable")
	}
}

func serveProbePair(requests io.Reader, replies io.Writer, sample func(string) map[string]string) bool {
	var previous string
	for range 2 {
		var line [65]byte
		if _, err := io.ReadFull(requests, line[:]); err != nil || line[64] != '\n' {
			return false
		}
		challenge := string(line[:64])
		decoded, err := hex.DecodeString(challenge)
		if err != nil || hex.EncodeToString(decoded) != challenge || previous == challenge {
			return false
		}
		row := sample(challenge)
		if row == nil || json.NewEncoder(replies).Encode(row) != nil {
			return false
		}
		previous = challenge
	}
	return true
}

func TestPTYProbePipeRefusals(t *testing.T) {
	first := strings.Repeat("a", 64) + "\n"
	for _, tc := range []struct {
		name, input string
		calls       int
	}{
		{"partial", first[:64], 0}, {"uppercase", strings.ToUpper(first), 0}, {"separator", first[:64] + " ", 0},
		{"duplicate", first + first, 1}, {"unavailable", first + strings.Repeat("b", 64) + "\n", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			ok := serveProbePair(strings.NewReader(tc.input), io.Discard, func(challenge string) map[string]string {
				calls++
				if calls == 2 {
					return nil
				}
				return map[string]string{"challenge": challenge}
			})
			if ok || calls != tc.calls {
				t.Fatal("unexpected response", ok, calls)
			}
		})
	}
}

func TestPTYProbePipeSynthetic(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_PTY_WRITE_PROBE") != "pipe" {
		t.Skip("opt in to Python pipe observation")
	}
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	digest, id := strings.Repeat("c", 64), strings.Repeat("d", 32)
	checkProbePipe(t, boot, digest, id, func(challenge string) map[string]string {
		return map[string]string{"challenge": challenge, "guest_boot_id": boot, "request_sha256": digest, "write_id": id, "state": "pty_write_pending"}
	})
}
