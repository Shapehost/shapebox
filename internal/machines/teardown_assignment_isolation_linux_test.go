//go:build integration && linux

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

type isolatedAssignmentRequest struct {
	Tip     teardownAssignmentAnchor
	Witness [32]byte
}

// The issuer chooses the nonce. Custody sends the current pin only to
// the witness, and holds it until the witness exits.
func TestAssignmentIsolationChild(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	switch os.Getenv("SHAPEBOX_TEST_ASSIGNMENT_TASK") {
	case "setup":
		key, err := io.ReadAll(io.LimitReader(os.Stdin, 33))
		if err != nil || len(key) != 32 || initAssignmentReplay(ctx, filepath.Join(dir, "replay"), [32]byte(key)) != nil {
			t.Fatal("replay provisioning")
		}
	case "hold", "hold-successor":
		err := withAssignmentPin(ctx, dir, os.Getenv("SHAPEBOX_TEST_ASSIGNMENT_TASK") == "hold-successor", func(pin [32]byte) error {
			pipe := os.NewFile(3, "pin")
			if pipe == nil {
				return ErrConflict
			}
			_, err := pipe.Write(pin[:])
			if pipe.Close() != nil || err != nil {
				return ErrConflict
			}
			ack, err := io.ReadAll(io.LimitReader(os.Stdin, 2))
			if err != nil || !bytes.Equal(ack, []byte{1}) {
				return ErrConflict
			}
			return nil
		})
		if err != nil {
			t.Fatal("pin changed during signing")
		}
	case "issue":
		raw, err := os.ReadFile("request")
		var r isolatedAssignmentRequest
		if err != nil || json.Unmarshal(raw, &r) != nil {
			t.Fatal("missing issuer request")
		}
		a := teardownAssignmentAuthority{Retained: r.Tip, Witness: r.Witness[:]}
		a.Fetch = func(_ context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
			var head teardownAssignmentAnchor
			if _, err := os.Stderr.Write(append(nonce[:], node...)); err != nil {
				return head, nil, err
			}
			reply, err := io.ReadAll(io.LimitReader(os.Stdin, 1025))
			if err != nil || len(reply) <= ed25519.SignatureSize || len(reply) > 1024 || json.Unmarshal(reply[ed25519.SignatureSize:], &head) != nil {
				return head, nil, ErrConflict
			}
			return head, reply[:ed25519.SignatureSize], nil
		}
		if head, err := a.current(ctx); err != nil || head != r.Tip {
			t.Fatal("issuer rejected response")
		}
	default:
		t.Skip("requires isolated assignment task")
	}
}

func TestAssignmentIsolation(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" || os.Geteuid() != 0 {
		t.Skip("requires disposable Linux container")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.MkdirTemp("/tmp", "assignment-")
	must(err)
	defer func() { must(os.RemoveAll(root)) }()
	must(os.Chmod(root, 0711))
	private := func(path string, uid uint32) string {
		must(os.Mkdir(path, 0700))
		must(os.Chown(path, int(uid), int(uid)))
		return path
	}
	write := func(path string, raw []byte, uid uint32) {
		must(os.WriteFile(path, raw, 0600))
		must(os.Chown(path, int(uid), int(uid)))
	}
	issuer := private(filepath.Join(root, "issuer"), assignmentIssuerUID)
	custody := private(filepath.Join(root, "custody"), assignmentCustodyUID)
	witness := private(filepath.Join(root, "witness"), assignmentWitnessUID)
	phase := private(filepath.Join(witness, "phase"), assignmentWitnessUID)
	private(filepath.Join(witness, "replay"), assignmentWitnessUID)
	task := func(uid uint32, dir, mode string) *exec.Cmd {
		cmd := assignmentRoleCommand(t, ctx, uid, dir, "TestAssignmentIsolationChild")
		cmd.Env = append(cmd.Env, "SHAPEBOX_TEST_ASSIGNMENT_TASK="+mode)
		return cmd
	}
	init := assignmentRoleCommand(t, ctx, assignmentWitnessUID, witness, "TestColdCustodianChild")
	init.Env = append(init.Env, "SHAPEBOX_TEST_COLD_CHILD=init")
	var pub bytes.Buffer
	init.Stderr = &pub
	must(init.Run())
	if pub.Len() != 32 {
		t.Fatal("missing witness public key")
	}
	setup := task(assignmentWitnessUID, witness, "setup")
	setup.Stdin = bytes.NewReader(pub.Bytes())
	must(setup.Run())
	before, after, rows := assignmentIsolationHistory(t)
	provision := func(dir string, tip teardownAssignmentAnchor, prior [32]byte) [32]byte {
		t.Helper()
		raw, err := encodeAssignmentSnapshot(ctx, tip, rows[:tip.Seq])
		must(err)
		pins := assignmentJSON(t, assignmentWitnessPins{Retained: before, Latest: tip, Inventory: [32]byte{1}, Execution: [32]byte{2}, Witness: [32]byte(pub.Bytes()), Digest: sha256.Sum256(raw)})
		write(filepath.Join(dir, "pins"), pins, assignmentWitnessUID)
		write(filepath.Join(dir, "snapshot"), raw, assignmentWitnessUID)
		write(filepath.Join(issuer, "request"), assignmentJSON(t, isolatedAssignmentRequest{tip, [32]byte(pub.Bytes())}), assignmentIssuerUID)
		pin := sha256.Sum256(pins)
		retain := assignmentRoleCommand(t, ctx, assignmentCustodyUID, custody, "TestAssignmentRetentionChild")
		retain.Env = append(retain.Env, "SHAPEBOX_TEST_RETAIN_CHILD=1")
		retain.Stdin = bytes.NewReader(append(prior[:], pin[:]...))
		must(retain.Run())
		return pin
	}
	first := provision(phase, before, [32]byte{})
	checkRoles := func(prefix, stage string) {
		t.Helper()
		for name, uid := range map[string]uint32{"issuer": assignmentIssuerUID, "custodian": assignmentCustodyUID, "witness": assignmentWitnessUID} {
			if !t.Run(prefix+name, func(t *testing.T) {
				cmd := assignmentRoleCommand(t, ctx, uid, root, "TestAssignmentRoleChild")
				cmd.Env = append(cmd.Env, "SHAPEBOX_TEST_ASSIGNMENT_ROLE="+stage)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("role check: %v %s", err, out)
				}
			}) {
				t.FailNow()
			}
		}
	}
	checkRoles("", "predecessor")
	holdMode := "hold"
	exchange := func(t *testing.T, dir, mode string, nonce [32]byte, wantExit int) (teardownAssignmentAnchor, []byte) {
		t.Helper()
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		hold := task(assignmentCustodyUID, custody, holdMode)
		r, w, err := os.Pipe()
		must(err)
		defer r.Close()
		hold.ExtraFiles = []*os.File{w}
		ack, err := hold.StdinPipe()
		must(err)
		must(hold.Start())
		defer func() {
			if hold.ProcessState == nil {
				ack.Close()
				hold.Wait()
			}
		}()
		must(w.Close())
		sign := assignmentRoleCommand(t, ctx, assignmentWitnessUID, dir, "TestAssignmentWitnessChild")
		sign.Env = append(sign.Env, "SHAPEBOX_TEST_WITNESS_CHILD="+mode)
		sign.ExtraFiles = []*os.File{r}
		head, sig, err := assignmentChildExchange(t, ctx, sign, before.NodeID, nonce, [32]byte(pub.Bytes()), wantExit != 0)
		if wantExit != 0 {
			if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != wantExit {
				t.Fatalf("%s: expected exit %d, got %v", mode, wantExit, err)
			}
		} else {
			must(err)
		}
		_, err = ack.Write([]byte{1})
		must(err)
		must(ack.Close())
		must(hold.Wait())
		return head, sig
	}
	var last []byte
	run := func(name, dir string, tip teardownAssignmentAnchor) {
		if !t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			issue := task(assignmentIssuerUID, issuer, "issue")
			request, err := issue.StderrPipe()
			must(err)
			response, err := issue.StdinPipe()
			must(err)
			must(issue.Start())
			defer func() {
				if issue.ProcessState == nil {
					response.Close()
					issue.Wait()
				}
			}()
			challenge := make([]byte, 32+len(tip.NodeID))
			_, err = io.ReadFull(request, challenge)
			must(err)
			if string(challenge[32:]) != tip.NodeID || bytes.Equal(last, challenge) {
				t.Fatal("invalid challenge")
			}
			if name == "successor" {
				// The current custodian must withhold the old history. A rejected
				// snapshot must leave this fresh issuer challenge usable.
				exchange(t, phase, "stale_phase", [32]byte(challenge), 29)
				exchange(t, dir, "replay", [32]byte(last), 30)
			}
			last = challenge
			head, sig := exchange(t, dir, "serve", [32]byte(challenge), 0)
			if head != tip {
				t.Fatal("wrong signed phase")
			}
			_, err = response.Write(append(sig, assignmentJSON(t, head)...))
			must(err)
			must(response.Close())
			must(issue.Wait())
		}) {
			t.FailNow()
		}
	}
	run("initial", phase, before)
	run("restart", phase, before)
	successor := private(filepath.Join(witness, "successor"), assignmentWitnessUID)
	provision(successor, after, first)
	checkRoles("after_", "successor")
	holdMode = "hold-successor"
	run("successor", successor, after)
	run("successor_restart", successor, after)
}
