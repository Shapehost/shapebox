//go:build integration && unix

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

// The supervisor provisions two fixture phases under one account. It never
// loads the signing seed. A fresh process sees only the node and nonce on
// stdin, with no inherited database settings or connection.
func newAssignmentChild(t *testing.T, ctx context.Context) (
	[32]byte,
	func(context.Context, string, [32]byte) (teardownAssignmentAnchor, []byte, error),
	func(context.Context, teardownAssignmentAnchor, teardownAssignmentAnchor, [32]byte, [32]byte, []byte),
	func(string),
) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(root, 0700) != nil {
		t.Fatal("private witness directory")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	init := exec.CommandContext(ctx, exe, "-test.run=^TestColdCustodianChild$")
	init.Dir = root
	init.Env = []string{"SHAPEBOX_TEST_COLD_CHILD=init", "GORACE=atexit_sleep_ms=0"}
	var pub bytes.Buffer
	init.Stderr = &pub
	if err := init.Run(); err != nil || pub.Len() != ed25519.PublicKeySize {
		t.Fatal("witness setup", err)
	}

	replay := filepath.Join(root, "replay")
	if err := os.Mkdir(replay, 0700); err != nil {
		t.Fatal(err)
	}
	if err := initAssignmentReplay(ctx, replay, [32]byte(pub.Bytes())); err != nil {
		t.Fatal("witness replay setup", err)
	}

	var phase, previous, next string
	custody := filepath.Join(root, "custody")
	if err := os.Mkdir(custody, 0700); err != nil {
		t.Fatal(err)
	}
	var prior [32]byte
	provision := func(step context.Context, retained, latest teardownAssignmentAnchor, inventory, execution [32]byte, snapshot []byte) {
		t.Helper()
		dir, err := os.MkdirTemp(root, "phase-")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(assignmentWitnessPins{Retained: retained, Latest: latest, Inventory: inventory, Execution: execution, Witness: [32]byte(pub.Bytes()), Digest: sha256.Sum256(snapshot)})
		if err != nil || os.WriteFile(filepath.Join(dir, "pins"), raw, 0600) != nil ||
			os.WriteFile(filepath.Join(dir, "snapshot"), snapshot, 0600) != nil {
			t.Fatal("provision witness phase")
		}
		// Only the retention writer receives the reviewed pair. Wait for it
		// to exit before allowing a fresh reader to answer any challenge.
		current := sha256.Sum256(raw)
		writer := exec.CommandContext(step, exe, "-test.run=^TestAssignmentRetentionChild$")
		writer.Dir = custody
		writer.Env = []string{"SHAPEBOX_TEST_RETAIN_CHILD=1", "GORACE=atexit_sleep_ms=0"}
		writer.Stdin = bytes.NewReader(append(prior[:], current[:]...))
		if err := writer.Run(); err != nil {
			t.Fatal("retention writer", err)
		}
		if phase == "" {
			prior = current
		} else {
			prior = [32]byte{}
		}
		previous, phase = phase, dir
	}
	run := func(step context.Context, node string, nonce [32]byte, mode string) (teardownAssignmentAnchor, []byte, error) {
		t.Helper()
		var zero teardownAssignmentAnchor
		if phase == "" || !pairedCustodyLive(step) || !reviewIdentity.MatchString(node) || nonce == [32]byte{} {
			if mode != "" {
				t.Fatal("fault did not reach witness process", mode)
			}
			return zero, nil, ErrConflict
		}
		cmd := exec.CommandContext(step, exe, "-test.run=^TestAssignmentWitnessChild$")
		cmd.Dir = phase
		if mode == "stale_phase" {
			if previous == "" || previous == phase {
				t.Fatal("missing previous phase")
			}
			cmd.Dir = previous
		}
		// Supply the supervisor's current digest independently of the request
		// and the selected directory, even when testing a restored directory.
		var result bytes.Buffer
		var runErr error
		held := withAssignmentPin(step, custody, previous != "", func(current [32]byte) error {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			n, err := w.Write(current[:])
			if w.Close() != nil || err != nil || n != len(current) {
				t.Fatal("send current pin")
			}
			cmd.ExtraFiles = []*os.File{r}
			cmd.Env = []string{"SHAPEBOX_TEST_WITNESS_CHILD=serve", "GORACE=atexit_sleep_ms=0"}
			if mode != "" {
				cmd.Env[0] = "SHAPEBOX_TEST_WITNESS_CHILD=" + mode
			}
			cmd.Stdin = bytes.NewReader(append(nonce[:], node...))
			cmd.Stderr = &result
			runErr = cmd.Run()
			return nil
		})
		if mode == "late_retention" {
			if held != ErrConflict || runErr != nil || result.Len() <= ed25519.SignatureSize {
				t.Fatal("expected buffered reply and failed custody recheck", held, runErr)
			}
			return zero, nil, ErrConflict
		}
		if held != nil {
			t.Fatal("retained witness pin unavailable", held)
		}
		err := runErr
		if mode != "" {
			want := map[string]int{"interrupt": 27, "late_snapshot": 28, "stale_phase": 29, "replay": 30}[mode]
			if want == 0 || err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want || result.Len() != 0 {
				t.Fatal("unexpected witness fault", mode, err)
			}
			return zero, nil, ErrConflict
		}
		if err != nil || !pairedCustodyLive(step) || result.Len() <= ed25519.SignatureSize || result.Len() > 1024 {
			t.Fatal("missing witness reply", err)
		}
		sig := result.Next(ed25519.SignatureSize)
		var head teardownAssignmentAnchor
		if json.Unmarshal(result.Bytes(), &head) != nil || head.NodeID != node {
			t.Fatal("invalid witness head")
		}
		body, err := json.Marshal(head)
		if err != nil || !bytes.Equal(body, result.Bytes()) {
			t.Fatal("noncanonical witness head")
		}
		// The authority verifies the signature over its nonce and this head.
		return head, sig, nil
	}
	// Inject duplicates below the supervisor's own nonce check. Each run
	// uses a new witness process and reopens the current custody pin.
	var predecessorNonce [32]byte
	fetch := func(step context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
		t.Helper()
		mode := next
		next = ""
		if mode == "cross_phase_replay" {
			if previous == "" || predecessorNonce == [32]byte{} || nonce == predecessorNonce {
				t.Fatal("missing distinct predecessor challenge")
			}
			return run(step, node, predecessorNonce, "replay")
		}
		head, sig, err := run(step, node, nonce, mode)
		if mode == "interrupt" {
			return run(step, node, nonce, "replay")
		}
		if previous == "" && err == nil {
			predecessorNonce = nonce
		}
		return head, sig, err
	}
	return [32]byte(pub.Bytes()), fetch, provision, func(mode string) { next = mode }
}

func TestAssignmentRetentionChild(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_RETAIN_CHILD") != "1" {
		t.Skip("requires private retention fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	input, err := io.ReadAll(io.LimitReader(os.Stdin, 65))
	if err != nil || len(input) != 64 {
		t.Fatal("invalid retention pair")
	}
	dir, err := os.Getwd()
	if err != nil || retainAssignmentPin(ctx, dir, [32]byte(input), [32]byte(input[32:])) != nil {
		t.Fatal("retention failed")
	}
}

func TestAssignmentWitnessChild(t *testing.T) {
	mode := os.Getenv("SHAPEBOX_TEST_WITNESS_CHILD")
	if mode == "" {
		t.Skip("requires private witness fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := io.ReadAll(io.LimitReader(os.Stdin, 32+128+1))
	if err != nil || len(req) <= 32 || len(req) > 32+128 {
		t.Fatal("invalid challenge")
	}
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	seedFile, err := openPairedPrivate(ctx, filepath.Join(filepath.Dir(dir), "seed"), 32, 32)
	if err != nil {
		t.Fatal(err)
	}
	defer seedFile.close()
	var seed [32]byte
	defer clear(seed[:])
	if readColdInput(ctx, seedFile, &seed) != nil {
		t.Fatal("invalid witness seed")
	}
	key := ed25519.NewKeyFromSeed(seed[:])
	defer clear(key)
	source := os.NewFile(3, "current")
	if source == nil {
		t.Fatal("missing current pin")
	}
	pin, err := io.ReadAll(io.LimitReader(source, 33))
	if source.Close() != nil || err != nil || len(pin) != 32 {
		t.Fatal("invalid current pin")
	}
	path := filepath.Join(dir, "snapshot")
	exchanged, called := false, false
	sign := func(step context.Context, message []byte) ([]byte, error) {
		called = true
		if mode == "stale_phase" || mode == "replay" {
			t.Fatal("unsafe challenge reached signer", mode)
		}
		if !coldInputMatches(step, seedFile, &seed) {
			return nil, ErrConflict
		}
		sig := ed25519.Sign(key, message)
		switch mode {
		case "serve":
		case "late_retention":
			// A same-byte replacement outside the snapshot directory is visible
			// only to the supervisor holding the retained descriptors.
			target := filepath.Join(filepath.Dir(dir), "custody", "successor")
			if os.WriteFile(target+".new", pin, 0600) != nil || os.Rename(target+".new", target) != nil {
				t.Fatal("replace retained pin")
			}
		case "interrupt":
			os.Exit(27)
		case "late_snapshot":
			snapshot, err := os.ReadFile(path)
			defer clear(snapshot)
			if err != nil || os.WriteFile(path+".new", snapshot, 0600) != nil || os.Rename(path+".new", path) != nil {
				t.Fatal("exchange witness snapshot")
			}
			exchanged = true
		default:
			t.Fatal("unknown witness mode")
		}
		return sig, nil
	}
	replay := filepath.Join(filepath.Dir(dir), "replay")
	pub := [32]byte(key.Public().(ed25519.PublicKey))
	head, sig, err := replyAssignmentOnce(ctx, path, filepath.Join(dir, "pins"), replay, [32]byte(pin), pub, sign, string(req[32:]), [32]byte(req))
	if err == ErrConflict && head == (teardownAssignmentAnchor{}) && sig == nil && pairedCustodyLive(ctx) {
		if exchanged {
			os.Exit(28)
		}
		if mode == "stale_phase" && !called {
			os.Exit(29)
		}
		if mode == "replay" && !called {
			os.Exit(30)
		}
	}
	if err != nil || (mode != "serve" && mode != "late_retention") || !coldInputMatches(ctx, seedFile, &seed) {
		t.Fatal("witness refused challenge")
	}
	body, err := json.Marshal(head)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stderr.Write(append(sig, body...)); err != nil {
		t.Fatal(err)
	}
}
