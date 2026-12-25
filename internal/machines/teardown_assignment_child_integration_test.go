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
	func(teardownAssignmentAnchor, teardownAssignmentAnchor, [32]byte, [32]byte, []byte),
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

	var phase, previous, next string
	var current [32]byte
	provision := func(retained, latest teardownAssignmentAnchor, inventory, execution [32]byte, snapshot []byte) {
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
		previous, phase = phase, dir
		current = sha256.Sum256(raw)
	}
	fetch := func(step context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
		t.Helper()
		var zero teardownAssignmentAnchor
		mode := next
		next = ""
		if phase == "" || !pairedCustodyLive(step) || !reviewIdentity.MatchString(node) || nonce == [32]byte{} {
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
		var result bytes.Buffer
		cmd.Stderr = &result
		err = cmd.Run()
		if mode != "" {
			want := map[string]int{"interrupt": 27, "late_snapshot": 28, "stale_phase": 29}[mode]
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
	return [32]byte(pub.Bytes()), fetch, provision, func(mode string) { next = mode }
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
		if mode == "stale_phase" {
			t.Fatal("stale phase reached signer")
		}
		if !coldInputMatches(step, seedFile, &seed) {
			return nil, ErrConflict
		}
		sig := ed25519.Sign(key, message)
		switch mode {
		case "serve":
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
	head, sig, err := replyAssignmentInputs(ctx, path, filepath.Join(dir, "pins"), [32]byte(pin), sign, string(req[32:]), [32]byte(req))
	if err == ErrConflict && head == (teardownAssignmentAnchor{}) && sig == nil && pairedCustodyLive(ctx) {
		if exchanged {
			os.Exit(28)
		}
		if mode == "stale_phase" && !called {
			os.Exit(29)
		}
	}
	if err != nil || mode != "serve" || !coldInputMatches(ctx, seedFile, &seed) {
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
