//go:build integration && unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

const firstApprovalUID = 61004

// The joint runner starts fresh processes under two numeric accounts.
// Refuse before key generation unless the kernel reports the expected role.
func checkApprovalRole(t *testing.T, slot int) {
	t.Helper()
	uid := firstApprovalUID + slot
	if os.Getuid() != uid || os.Geteuid() != uid || os.Getgid() != uid || os.Getegid() != uid {
		t.Fatal("wrong approval account")
	}
	groups, err := os.Getgroups()
	if err != nil || len(groups) > 1 || len(groups) == 1 && groups[0] != uid {
		t.Fatal("unexpected approval groups")
	}
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		switch name {
		case "SHAPEBOX_TEST_APPROVER_SLOT", "SHAPEBOX_TEST_APPROVAL_REFUSE", "SHAPEBOX_TEST_ISOLATED_APPROVAL":
		default:
			t.Fatal("unexpected approval environment", name)
		}
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil || !bytes.Contains(status, []byte("\nNoNewPrivs:\t1\n")) {
		t.Fatal("missing approval process restrictions")
	}
	for _, label := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		if !bytes.Contains(status, []byte("\n"+label+":\t0000000000000000\n")) {
			t.Fatal("unexpected approval capabilities", label)
		}
	}
}

// A receipt binds the pinned digest to this one-use public key and slot.
// It is a pipe acknowledgement, never an approval or a signature.
func approvalReceipt(slot int, pub []byte, digest [32]byte) [32]byte {
	msg := append([]byte("shapebox/test/approval-ready/v1\x00"), byte(slot))
	msg = append(msg, pub...)
	return sha256.Sum256(append(msg, digest[:]...))
}

// Each fixture administrator generates a one-use key in a separate process.
// It returns its public key, at most one signature and, on Linux CI, its UID. The fixture coordinator
// still selects the review inputs, so this does not prove operator custody.
func TestDetachedApprovalChild(t *testing.T) {
	slot, err := strconv.Atoi(os.Getenv("SHAPEBOX_TEST_APPROVER_SLOT"))
	if err != nil || slot < 0 || slot > 1 {
		t.Skip("approval child only")
	}
	isolated := os.Getenv("SHAPEBOX_TEST_ISOLATED_APPROVAL") == "1"
	if isolated {
		checkApprovalRole(t, slot)
	}
	out := os.NewFile(3, "approval")
	defer out.Close()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	if isolated {
		if err := binary.Write(out, binary.BigEndian, uint32(os.Geteuid())); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := out.Write(pub); err != nil {
		t.Fatal(err)
	}
	var expected [32]byte
	if _, err := io.ReadFull(os.Stdin, expected[:]); err != nil {
		t.Fatal(err)
	}
	receipt := approvalReceipt(slot, pub, expected)
	if _, err := out.Write(receipt[:]); err != nil {
		t.Fatal(err)
	}
	statement, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	if err != nil || len(statement) > 16384 {
		t.Fatal("invalid statement size")
	}
	payload, ok := bytes.CutPrefix(statement, []byte(teardownExportDomain))
	var request struct {
		Pins                             teardownExportPins
		AssignmentsSHA256                string
		InventorySHA256, SignatureSHA256 [32]byte
	}
	if !ok || json.Unmarshal(payload, &request) != nil || !request.Pins.valid() ||
		request.Pins.Keys[slot] != [32]byte(pub) || (request.AssignmentsSHA256 != "" && !commandHash.MatchString(request.AssignmentsSHA256)) {
		t.Fatal("unexpected approval scope")
	}
	canonical, err := json.Marshal(request)
	if err != nil || !bytes.Equal(canonical, payload) {
		t.Fatal("noncanonical approval fields")
	}
	if sha256.Sum256(statement) != expected || os.Getenv("SHAPEBOX_TEST_APPROVAL_REFUSE") == "1" {
		return // clean refusal, no signature
	}
	actor := [2]string{request.Pins.Scope.Actor, request.Pins.SecondAdmin}[slot]
	sig, err := SignTeardownApproval(t.Context(), statement, hex.EncodeToString(expected[:]), actor, [32]byte(pub), func(_ context.Context, message []byte) ([]byte, error) {
		return ed25519.Sign(key, message), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := out.Write(sig); err != nil {
		t.Fatal(err)
	}
}

func detachedExportApprovals(t *testing.T, owner, pool *sql.DB, scope teardownReviewScope, tip teardownAssignmentAnchor, review func(teardownAssignmentAnchor) teardownAssignmentReview, refuseSlot int) (teardownExportPins, func(), teardownExportApprover) {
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
	isolated := os.Getenv("SHAPEBOX_TEST_INVENTORY_CHILD") != ""
	for i := range pair {
		child := &pair[i]
		var cmd *exec.Cmd
		if isolated {
			mode := "approval-" + strconv.Itoa(i)
			if i == refuseSlot {
				mode += "-refuse"
			}
			cmd = exec.CommandContext(ctx, jointInventoryChild(t), mode)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
			cmd.Stderr = os.Stderr
		} else {
			cmd = exec.CommandContext(ctx, exe, "-test.run=^TestDetachedApprovalChild$")
			cmd.Env = []string{"SHAPEBOX_TEST_APPROVER_SLOT=" + strconv.Itoa(i), "GORACE=atexit_sleep_ms=0"}
			if i == refuseSlot {
				cmd.Env = append(cmd.Env, "SHAPEBOX_TEST_APPROVAL_REFUSE=1")
			}
		}
		cmd.Dir = t.TempDir()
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
		if isolated {
			var uid uint32
			if err := binary.Read(read, binary.BigEndian, &uid); err != nil || uid != uint32(firstApprovalUID+i) {
				t.Fatal("unexpected approval role", i, uid, err)
			}
		}
		if _, err = io.ReadFull(read, pins.Keys[i][:]); err != nil {
			t.Fatal("approval public key", err)
		}
	}
	if !pins.valid() || pair[0].cmd.Process.Pid == pair[1].cmd.Process.Pid {
		t.Fatal("invalid approval pair")
	}
	// Freeze the full binding at signing time. Only after the database
	// eligibility checks may the approval callback send its digest.
	var expected []byte
	used := false
	freeze := func() {
		t.Helper()
		candidate := review(tip)
		inv := candidate.inventory
		if used || expected != nil || len(inv.Body) > 4<<20 || !ed25519.Verify(scope.Key[:], inv.Body, inv.Signature) {
			t.Fatal("invalid or repeated signed inventory")
		}
		statement, err := pins.statement(candidate)
		if err != nil || len(statement) > 16384 {
			t.Fatal("invalid retained approval", err)
		}
		expected = statement
	}
	return pins, freeze, func(step context.Context, statement []byte) ([2][]byte, error) {
		var none, signatures [2][]byte
		if used || expected == nil || step.Err() != nil || len(statement) > 16384 {
			return none, ErrConflict
		}
		used = true
		defer cancel()
		stop := context.AfterFunc(step, cancel)
		defer stop()
		if owner.Stats().InUse != 0 || pool.Stats().InUse != 0 {
			t.Fatal("database connection held during approval")
		}
		// Both children must retain the original digest before either sees
		// a statement from the release callback.
		digest := sha256.Sum256(expected)
		for i, child := range pair {
			if _, err := child.in.Write(digest[:]); err != nil {
				t.Fatal(err)
			}
			var receipt [32]byte
			if _, err := io.ReadFull(child.out, receipt[:]); err != nil || receipt != approvalReceipt(i, pins.Keys[i][:], digest) {
				t.Fatal("missing approval commitment", i, err)
			}
		}
		for i, child := range pair {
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
			if !bytes.Equal(statement, expected) || !ed25519.Verify(pins.Keys[i][:], expected, sig) || i == refuseSlot {
				t.Fatal("invalid detached approval", i)
			}
			signatures[i] = sig
		}
		if signatures[0] == nil || signatures[1] == nil || step.Err() != nil {
			return none, ErrConflict
		}
		if isolated {
			t.Log("detached approval pair verified under Linux UIDs 61004 and 61005")
		}
		return signatures, nil
	}
}
