//go:build integration && unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

// Each fixture administrator generates a one-use key in a separate process.
// Only the public key and one signature leave it. The fixture coordinator
// still selects the review inputs, so this does not prove operator custody.
func TestDetachedApprovalChild(t *testing.T) {
	slot, err := strconv.Atoi(os.Getenv("SHAPEBOX_TEST_APPROVER_SLOT"))
	if err != nil || slot < 0 || slot > 1 {
		t.Skip("approval child only")
	}
	out := os.NewFile(3, "approval")
	defer out.Close()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	if _, err := out.Write(pub); err != nil {
		t.Fatal(err)
	}
	var expected [32]byte
	if _, err := io.ReadFull(os.Stdin, expected[:]); err != nil {
		t.Fatal(err)
	}
	statement, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	if err != nil || len(statement) > 16384 {
		t.Fatal("invalid statement size")
	}
	payload, ok := bytes.CutPrefix(statement, []byte(teardownExportDomain))
	var request struct{ Pins teardownExportPins }
	if !ok || json.Unmarshal(payload, &request) != nil || !request.Pins.valid() ||
		request.Pins.Keys[slot] != [32]byte(pub) || bytes.Contains(payload, []byte(`"Machines"`)) {
		t.Fatal("unexpected approval scope")
	}
	if sha256.Sum256(statement) != expected || os.Getenv("SHAPEBOX_TEST_APPROVAL_REFUSE") == "1" {
		return // clean refusal, no signature
	}
	if _, err := out.Write(ed25519.Sign(key, statement)); err != nil {
		t.Fatal(err)
	}
}

func detachedExportApprovals(t *testing.T, owner, pool *sql.DB, scope teardownReviewScope, tip teardownAssignmentAnchor, review func(teardownAssignmentAnchor) teardownAssignmentReview, refuseSlot int) (teardownExportPins, teardownExportApprover) {
	t.Helper()
	registerSecondAdmin(t, owner)
	pins := teardownExportPins{Scope: scope, Tip: tip, SecondAdmin: "second"}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	type signer struct {
		cmd *exec.Cmd
		in  io.WriteCloser
		out *os.File
	}
	var pair [2]signer
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	t.Cleanup(cancel)
	for i := range pair {
		child := &pair[i]
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestDetachedApprovalChild$")
		cmd.Dir = t.TempDir()
		cmd.Env = []string{"SHAPEBOX_TEST_APPROVER_SLOT=" + strconv.Itoa(i), "GORACE=atexit_sleep_ms=0"}
		if i == refuseSlot {
			cmd.Env = append(cmd.Env, "SHAPEBOX_TEST_APPROVAL_REFUSE=1")
		}
		child.in, err = cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		child.out = read
		cmd.ExtraFiles = []*os.File{write}
		t.Cleanup(func() {
			child.in.Close()
			read.Close()
			if child.cmd != nil && child.cmd.ProcessState == nil {
				cancel()
				_ = child.cmd.Wait()
			}
		})
		err = cmd.Start()
		write.Close()
		if err != nil {
			t.Fatal(err)
		}
		child.cmd = cmd
		if _, err = io.ReadFull(read, pins.Keys[i][:]); err != nil {
			t.Fatal("approval public key", err)
		}
	}
	if !pins.valid() || pair[0].cmd.Process.Pid == pair[1].cmd.Process.Pid {
		t.Fatal("invalid approval pair")
	}
	used := false
	return pins, func(step context.Context, statement []byte) ([2][]byte, error) {
		var none, signatures [2][]byte
		if used || step.Err() != nil || len(statement) > 16384 {
			return none, ErrConflict
		}
		used = true
		defer cancel()
		stop := context.AfterFunc(step, cancel)
		defer stop()
		if owner.Stats().InUse != 0 || pool.Stats().InUse != 0 {
			t.Fatal("database connection held during approval")
		}
		// Rebuild from the independently retained review, never from the
		// statement passed by the release callback.
		expected, err := pins.statement(review(tip))
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(expected)
		for i, child := range pair {
			if _, err := child.in.Write(digest[:]); err != nil {
				t.Fatal(err)
			}
			if _, err := child.in.Write(statement); err != nil {
				t.Fatal(err)
			}
			if err := child.in.Close(); err != nil {
				t.Fatal(err)
			}
			sig, err := io.ReadAll(io.LimitReader(child.out, ed25519.SignatureSize+1))
			waitErr := child.cmd.Wait()
			if err != nil || waitErr != nil {
				t.Fatal("approval child failed", i, err, waitErr)
			}
			if len(sig) == 0 {
				if bytes.Equal(statement, expected) && i != refuseSlot {
					t.Fatal("unexpected refusal", i)
				}
				continue
			}
			if !ed25519.Verify(pins.Keys[i][:], expected, sig) || i == refuseSlot {
				t.Fatal("invalid detached approval", i)
			}
			signatures[i] = sig
		}
		if signatures[0] == nil || signatures[1] == nil || step.Err() != nil {
			return none, ErrConflict
		}
		return signatures, nil
	}
}
